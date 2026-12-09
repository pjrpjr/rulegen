import {
  CreemApiError,
  createCreemCheckout,
  isValidSha256Hex,
  isValidSlug,
  validateCheckoutMetadata,
  verifyAndParseCreemWebhook,
} from "./creem";
import {
  type CertificatePayload,
  type SignedCertificateBundle,
  canonicalJson,
  sha256Hex,
  signHmacSha256Hex,
  timingSafeEqualHex,
  verifySignedCertificate,
} from "./crypto";
import {
  BPS_DENOMINATOR,
  GatewayLedger,
  PROTOCOL_RECIPIENT_ID,
  parseProtocolFeeBps,
} from "./ledger";

export interface Env {
  DB: D1Database;
  PROTOCOL_FEE_BPS: string;
  CREEM_API_BASE: string;
  PUBLIC_BASE_URL: string;
  CREEM_API_KEY: string;
  CREEM_WEBHOOK_SECRET: string;
  RULEGEN_SIGNING_SECRET: string;
}

const SERVICE_VERSION = "0.1.0";
const MAX_BODY_BYTES = 262_144; // 256 KiB bounded request body limit

const VALID_ARTERIES = new Set([
  "cloud_egress",
  "ai_inference",
  "cross_artery_glue",
]);

interface NormalizedCartridgeMorph {
  id: string;
  vendor: string;
  artery: string;
  tos_compliant: true;
  baseline_microusd: number;
  optimized_microusd: number;
  official_url: string;
  snapshot_sha256: string;
}

interface NormalizedCartridgeManifest {
  cartridge_id: string;
  author_id: string;
  version: string;
  morphs: NormalizedCartridgeMorph[];
}

function logEvent(
  level: "info" | "warn" | "error",
  event: string,
  fields: Record<string, unknown>,
): void {
  const line = JSON.stringify({
    level,
    event,
    service: "rulegen-gateway",
    ts: new Date().toISOString(),
    ...fields,
  });
  if (level === "error") {
    console.error(line);
  } else {
    console.log(line);
  }
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function errorResponse(
  status: number,
  code: string,
  message: string,
  details?: Record<string, unknown>,
): Response {
  return jsonResponse(
    {
      error: code,
      message,
      ...(details ? { details } : {}),
    },
    status,
  );
}

async function readBoundedText(
  request: Request,
  maxBytes = MAX_BODY_BYTES,
): Promise<{ ok: true; text: string } | { ok: false; response: Response }> {
  const declaredLen = request.headers.get("content-length");
  if (declaredLen !== null) {
    const parsedLen = Number(declaredLen);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return {
        ok: false,
        response: errorResponse(
          413,
          "payload_too_large",
          `Request body exceeds ${maxBytes} bytes`,
        ),
      };
    }
  }

  if (!request.body) {
    return { ok: true, text: "" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        return {
          ok: false,
          response: errorResponse(
            413,
            "payload_too_large",
            `Request body exceeds ${maxBytes} bytes`,
          ),
        };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return { ok: true, text: new TextDecoder().decode(combined) };
}

async function readBoundedJson(
  request: Request,
): Promise<
  { ok: true; data: Record<string, unknown> } | { ok: false; response: Response }
> {
  const raw = await readBoundedText(request);
  if (!raw.ok) {
    return raw;
  }
  if (raw.text.trim().length === 0) {
    return {
      ok: false,
      response: errorResponse(400, "empty_body", "JSON request body is required"),
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.text);
  } catch {
    return {
      ok: false,
      response: errorResponse(400, "invalid_json", "Request body must be valid JSON"),
    };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return {
      ok: false,
      response: errorResponse(
        400,
        "invalid_json_object",
        "Request body must be a JSON object",
      ),
    };
  }
  return { ok: true, data: parsed as Record<string, unknown> };
}

function requireSecret(value: string | undefined, name: string): string | null {
  if (!value || value.trim().length === 0) {
    return null;
  }
  return value;
}

function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get("authorization");
  if (!auth) {
    return null;
  }
  const match = /^Bearer\s+([^\s]+)$/i.exec(auth.trim());
  return match?.[1] ?? null;
}

function validateCartridgeManifestPayload(
  data: Record<string, unknown>,
):
  | {
      ok: true;
      manifest: NormalizedCartridgeManifest;
      expectedSha256: string | null;
    }
  | { ok: false; error: string } {
  const rawCartridgeId = data.cartridge_id ?? data.id;
  if (!isValidSlug(rawCartridgeId)) {
    return {
      ok: false,
      error: "cartridge_id must match ^[a-z0-9][a-z0-9_-]{1,63}$",
    };
  }
  if (!isValidSlug(data.author_id)) {
    return {
      ok: false,
      error: "author_id must match ^[a-z0-9][a-z0-9_-]{1,63}$",
    };
  }
  if (
    typeof data.version !== "string" ||
    !/^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$/.test(data.version.trim())
  ) {
    return {
      ok: false,
      error: "version must be a valid semantic version (e.g. 1.0.0)",
    };
  }
  if (!Array.isArray(data.morphs) || data.morphs.length === 0) {
    return {
      ok: false,
      error: "morphs must be a non-empty array",
    };
  }

  let expectedSha256: string | null = null;
  if (data.expected_manifest_sha256 !== undefined) {
    if (!isValidSha256Hex(data.expected_manifest_sha256)) {
      return {
        ok: false,
        error:
          "expected_manifest_sha256 must be a 64-character lowercase hex SHA-256",
      };
    }
    expectedSha256 = data.expected_manifest_sha256;
  }

  const seenMorphIds = new Set<string>();
  const normalizedMorphs: NormalizedCartridgeMorph[] = [];

  for (let i = 0; i < data.morphs.length; i += 1) {
    const item = data.morphs[i];
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      return { ok: false, error: `morphs[${i}] must be an object` };
    }
    const m = item as Record<string, unknown>;

    if (!isValidSlug(m.id)) {
      return {
        ok: false,
        error: `morphs[${i}].id must match ^[a-z0-9][a-z0-9_-]{1,63}$`,
      };
    }
    if (seenMorphIds.has(m.id)) {
      return { ok: false, error: `Duplicate morph id '${m.id}' in manifest` };
    }
    seenMorphIds.add(m.id);

    if (typeof m.vendor !== "string" || m.vendor.trim().length === 0) {
      return { ok: false, error: `morphs[${i}].vendor must be a non-empty string` };
    }
    if (typeof m.artery !== "string" || !VALID_ARTERIES.has(m.artery)) {
      return {
        ok: false,
        error: `morphs[${i}].artery must be one of cloud_egress | ai_inference | cross_artery_glue`,
      };
    }
    if (m.tos_compliant !== true) {
      return {
        ok: false,
        error: `morphs[${i}].tos_compliant MUST be strictly true`,
      };
    }
    if (
      typeof m.baseline_microusd !== "number" ||
      !Number.isSafeInteger(m.baseline_microusd) ||
      m.baseline_microusd < 0
    ) {
      return {
        ok: false,
        error: `morphs[${i}].baseline_microusd must be a non-negative safe integer`,
      };
    }
    if (
      typeof m.optimized_microusd !== "number" ||
      !Number.isSafeInteger(m.optimized_microusd) ||
      m.optimized_microusd < 0
    ) {
      return {
        ok: false,
        error: `morphs[${i}].optimized_microusd must be a non-negative safe integer`,
      };
    }
    if (m.optimized_microusd > m.baseline_microusd) {
      return {
        ok: false,
        error: `morphs[${i}] violates monotone cost invariant: optimized_microusd (${m.optimized_microusd}) > baseline_microusd (${m.baseline_microusd})`,
      };
    }
    if (
      typeof m.official_url !== "string" ||
      !m.official_url.startsWith("https://")
    ) {
      return {
        ok: false,
        error: `morphs[${i}].official_url must start with https://`,
      };
    }
    if (!isValidSha256Hex(m.snapshot_sha256)) {
      return {
        ok: false,
        error: `morphs[${i}].snapshot_sha256 must be a 64-character lowercase hex SHA-256`,
      };
    }

    normalizedMorphs.push({
      id: m.id,
      vendor: m.vendor.trim(),
      artery: m.artery,
      tos_compliant: true,
      baseline_microusd: m.baseline_microusd,
      optimized_microusd: m.optimized_microusd,
      official_url: m.official_url.trim(),
      snapshot_sha256: m.snapshot_sha256,
    });
  }

  // Sort morphs deterministically by id so manifest hash is order-independent.
  normalizedMorphs.sort((a, b) => a.id.localeCompare(b.id));

  return {
    ok: true,
    manifest: {
      cartridge_id: rawCartridgeId,
      author_id: data.author_id,
      version: data.version.trim(),
      morphs: normalizedMorphs,
    },
    expectedSha256,
  };
}

async function handleHealth(env: Env, ledger: GatewayLedger): Promise<Response> {
  const protocolFeeBps = parseProtocolFeeBps(env.PROTOCOL_FEE_BPS);
  const dbOk = await ledger.healthCheck();
  return jsonResponse(
    {
      status: dbOk ? "ok" : "degraded",
      service: "rulegen-gateway",
      version: SERVICE_VERSION,
      db: dbOk ? "ok" : "error",
      protocol_recipient_id: PROTOCOL_RECIPIENT_ID,
      protocol_fee_bps: protocolFeeBps,
      author_fee_bps: BPS_DENOMINATOR - protocolFeeBps,
      timestamp: new Date().toISOString(),
    },
    dbOk ? 200 : 503,
  );
}

async function handleCreateCheckout(
  request: Request,
  env: Env,
): Promise<Response> {
  const apiKey = requireSecret(env.CREEM_API_KEY, "CREEM_API_KEY");
  if (!apiKey) {
    return errorResponse(
      500,
      "misconfigured_secret",
      "CREEM_API_KEY is not configured",
    );
  }

  const parsed = await readBoundedJson(request);
  if (!parsed.ok) {
    return parsed.response;
  }
  const body = parsed.data;

  const productId =
    typeof body.product_id === "string" ? body.product_id.trim() : "";
  if (!productId) {
    return errorResponse(400, "invalid_request", "product_id is required");
  }

  const metaInput =
    typeof body.metadata === "object" && body.metadata !== null
      ? body.metadata
      : {
          cartridge_id: body.cartridge_id,
          author_id: body.author_id,
          scan_hash: body.scan_hash,
          lean_cert_sha256: body.lean_cert_sha256,
        };
  const metaCheck = validateCheckoutMetadata(metaInput);
  if (!metaCheck.ok) {
    return errorResponse(400, "invalid_metadata", metaCheck.error);
  }

  const requestId =
    typeof body.request_id === "string" && body.request_id.trim().length > 0
      ? body.request_id.trim()
      : `req_${crypto.randomUUID().replace(/-/g, "")}`;

  const customerEmail =
    typeof body.customer_email === "string" &&
    body.customer_email.trim().length > 0
      ? body.customer_email.trim()
      : undefined;

  const successUrl =
    typeof body.success_url === "string" && body.success_url.trim().length > 0
      ? body.success_url.trim()
      : undefined;

  const protocolFeeBps = parseProtocolFeeBps(env.PROTOCOL_FEE_BPS);

  try {
    const checkout = await createCreemCheckout({
      apiBase: env.CREEM_API_BASE || "https://api.creem.io/v1",
      apiKey,
      productId,
      requestId,
      metadata: metaCheck.value,
      customerEmail,
      successUrl,
    });

    logEvent("info", "checkout.created", {
      checkout_id: checkout.id,
      request_id: requestId,
      cartridge_id: metaCheck.value.cartridge_id,
      author_id: metaCheck.value.author_id,
    });

    return jsonResponse(
      {
        checkout_id: checkout.id,
        checkout_url: checkout.checkout_url,
        request_id: checkout.request_id ?? requestId,
        product_id: productId,
        metadata: metaCheck.value,
        split_policy: {
          author_id: metaCheck.value.author_id,
          author_bps: BPS_DENOMINATOR - protocolFeeBps,
          protocol_id: PROTOCOL_RECIPIENT_ID,
          protocol_bps: protocolFeeBps,
        },
      },
      201,
    );
  } catch (err) {
    if (err instanceof CreemApiError) {
      logEvent("error", "checkout.creem_error", {
        upstream_status: err.status,
        request_id: requestId,
      });
      return errorResponse(502, "creem_api_error", err.message, {
        upstream_status: err.status,
      });
    }
    throw err;
  }
}

async function handleCreemWebhook(
  request: Request,
  env: Env,
  ledger: GatewayLedger,
): Promise<Response> {
  const webhookSecret = requireSecret(
    env.CREEM_WEBHOOK_SECRET,
    "CREEM_WEBHOOK_SECRET",
  );
  const signingSecret = requireSecret(
    env.RULEGEN_SIGNING_SECRET,
    "RULEGEN_SIGNING_SECRET",
  );
  if (!webhookSecret || !signingSecret) {
    return errorResponse(
      500,
      "misconfigured_secret",
      "Webhook or certificate signing secrets are not configured",
    );
  }

  const rawBodyResult = await readBoundedText(request);
  if (!rawBodyResult.ok) {
    return rawBodyResult.response;
  }

  const signatureHeader = request.headers.get("creem-signature");
  const parsed = await verifyAndParseCreemWebhook(
    webhookSecret,
    rawBodyResult.text,
    signatureHeader,
  );

  if (!parsed.ok) {
    logEvent("warn", "webhook.rejected", {
      status: parsed.status,
      reason: parsed.error,
    });
    return errorResponse(
      parsed.status,
      parsed.status === 401 ? "invalid_signature" : "invalid_webhook_payload",
      parsed.error,
    );
  }

  if (parsed.ignored) {
    logEvent("info", "webhook.ignored", {
      event_id: parsed.eventId,
      event_type: parsed.eventType,
    });
    return jsonResponse({
      ok: true,
      ignored: true,
      event_id: parsed.eventId,
      event_type: parsed.eventType,
    });
  }

  const protocolFeeBps = parseProtocolFeeBps(env.PROTOCOL_FEE_BPS);
  const issued = await ledger.recordCompletedCheckoutAndIssue({
    event: parsed.event,
    protocolFeeBps,
    signingSecret,
    publicBaseUrl: env.PUBLIC_BASE_URL || "https://api.rulegen.dev",
  });

  logEvent("info", "webhook.checkout_completed", {
    creem_order_id: issued.order.creem_order_id,
    order_id: issued.order.order_id,
    cert_id: issued.certificate.payload.cert_id,
    cartridge_id: issued.order.cartridge_id,
    author_id: issued.order.author_id,
    gross_amount_cents: issued.split.totalCents,
    author_cents: issued.split.authorCents,
    protocol_cents: issued.split.protocolCents,
    idempotent_replay: issued.idempotentReplay,
  });

  return jsonResponse({
    ok: true,
    idempotent_replay: issued.idempotentReplay,
    order_id: issued.order.order_id,
    creem_order_id: issued.order.creem_order_id,
    cert_id: issued.certificate.payload.cert_id,
    download_token: issued.downloadToken,
    download_url: issued.downloadUrl,
    verify_url: issued.verifyUrl,
    split: {
      total_cents: issued.split.totalCents,
      currency: issued.order.currency,
      author_id: issued.order.author_id,
      author_bps: issued.split.authorFeeBps,
      author_cents: issued.split.authorCents,
      protocol_id: PROTOCOL_RECIPIENT_ID,
      protocol_bps: issued.split.protocolFeeBps,
      protocol_cents: issued.split.protocolCents,
    },
    certificate: issued.certificate,
  });
}

function parseStoredCertificateBundle(
  payloadJson: string,
  payloadSha256: string,
  signatureHex: string,
): SignedCertificateBundle | null {
  try {
    const payload = JSON.parse(payloadJson) as CertificatePayload;
    return {
      payload,
      payload_sha256: payloadSha256,
      signature_alg: "HMAC-SHA256",
      signature_hex: signatureHex,
    };
  } catch {
    return null;
  }
}

async function handleGetCertificate(
  request: Request,
  env: Env,
  ledger: GatewayLedger,
  certId: string,
): Promise<Response> {
  const signingSecret = requireSecret(
    env.RULEGEN_SIGNING_SECRET,
    "RULEGEN_SIGNING_SECRET",
  );
  if (!signingSecret) {
    return errorResponse(
      500,
      "misconfigured_secret",
      "RULEGEN_SIGNING_SECRET is not configured",
    );
  }

  const bearerToken = extractBearerToken(request);
  if (!bearerToken) {
    return errorResponse(
      401,
      "unauthorized",
      "Missing or malformed Authorization: Bearer <token> header",
    );
  }

  const certRow = await ledger.getCertificateById(certId);
  if (!certRow) {
    return errorResponse(404, "certificate_not_found", "Certificate not found");
  }

  const providedHash = await sha256Hex(bearerToken);
  if (!timingSafeEqualHex(providedHash, certRow.download_token_sha256)) {
    return errorResponse(401, "invalid_token", "Invalid certificate download token");
  }

  const bundle = parseStoredCertificateBundle(
    certRow.payload_json,
    certRow.payload_sha256,
    certRow.signature_hex,
  );
  if (!bundle) {
    return errorResponse(
      500,
      "corrupt_certificate",
      "Stored certificate payload is corrupted",
    );
  }

  const verification = await verifySignedCertificate(signingSecret, bundle);
  if (!verification.valid) {
    return errorResponse(
      409,
      "certificate_integrity_failed",
      `Stored certificate failed cryptographic verification: ${verification.reason}`,
    );
  }

  const order = await ledger.getOrderById(certRow.order_id);

  return jsonResponse({
    cert_id: certRow.cert_id,
    verified: true,
    certificate: bundle,
    order: order
      ? {
          order_id: order.order_id,
          creem_order_id: order.creem_order_id,
          cartridge_id: order.cartridge_id,
          author_id: order.author_id,
          gross_amount_cents: order.gross_amount_cents,
          currency: order.currency,
          status: order.status,
        }
      : null,
  });
}

async function handleVerifyCertificate(
  request: Request,
  env: Env,
  ledger: GatewayLedger,
  certId: string,
): Promise<Response> {
  const signingSecret = requireSecret(
    env.RULEGEN_SIGNING_SECRET,
    "RULEGEN_SIGNING_SECRET",
  );
  if (!signingSecret) {
    return errorResponse(
      500,
      "misconfigured_secret",
      "RULEGEN_SIGNING_SECRET is not configured",
    );
  }

  const certRow = await ledger.getCertificateById(certId);
  if (!certRow) {
    return errorResponse(404, "certificate_not_found", "Certificate not found");
  }

  let targetBundle: SignedCertificateBundle | null;
  let source: "stored" | "submitted" = "stored";

  if (request.method === "POST") {
    source = "submitted";
    const parsed = await readBoundedJson(request);
    if (!parsed.ok) {
      return parsed.response;
    }
    const candidate = (parsed.data.certificate ??
      parsed.data) as Partial<SignedCertificateBundle>;
    if (
      !candidate.payload ||
      typeof candidate.payload_sha256 !== "string" ||
      typeof candidate.signature_hex !== "string" ||
      typeof candidate.signature_alg !== "string"
    ) {
      return errorResponse(
        400,
        "invalid_bundle",
        "Submitted certificate bundle is missing required fields",
      );
    }
    targetBundle = candidate as SignedCertificateBundle;
  } else {
    targetBundle = parseStoredCertificateBundle(
      certRow.payload_json,
      certRow.payload_sha256,
      certRow.signature_hex,
    );
  }

  if (!targetBundle) {
    return jsonResponse({
      cert_id: certId,
      source,
      valid: false,
      tampered: true,
      reason: "corrupt_payload_json",
    });
  }

  const cryptoCheck = await verifySignedCertificate(signingSecret, targetBundle);
  const pinnedHashMatches = timingSafeEqualHex(
    cryptoCheck.computed_payload_sha256,
    certRow.payload_sha256,
  );
  const certIdMatches = targetBundle.payload.cert_id === certRow.cert_id;

  const url = new URL(request.url);
  const expectedLeanHash = url.searchParams.get("lean_cert_sha256");
  const leanHashMatches =
    expectedLeanHash === null
      ? true
      : timingSafeEqualHex(
          expectedLeanHash,
          targetBundle.payload.lean_cert_sha256,
        );

  const valid =
    cryptoCheck.valid && pinnedHashMatches && certIdMatches && leanHashMatches;

  let reason = cryptoCheck.reason;
  if (!reason && !certIdMatches) {
    reason = "cert_id_mismatch";
  } else if (!reason && !pinnedHashMatches) {
    reason = "pinned_payload_hash_mismatch";
  } else if (!reason && !leanHashMatches) {
    reason = "lean_cert_sha256_mismatch";
  }

  return jsonResponse({
    cert_id: certRow.cert_id,
    source,
    valid,
    tampered: !valid,
    reason: reason ?? null,
    cartridge_id: certRow.cartridge_id,
    author_id: certRow.author_id,
    scan_hash: certRow.scan_hash,
    lean_cert_sha256: certRow.lean_cert_sha256,
    payload_sha256: certRow.payload_sha256,
    computed_payload_sha256: cryptoCheck.computed_payload_sha256,
    issued_at: certRow.issued_at,
  });
}

async function handleGetLedgerSplits(
  request: Request,
  ledger: GatewayLedger,
): Promise<Response> {
  const url = new URL(request.url);
  const recipientFilter =
    url.searchParams.get("recipient_id") ??
    url.searchParams.get("author_id") ??
    undefined;
  const summary = await ledger.getLedgerSplitsSummary(recipientFilter);
  return jsonResponse(summary);
}

async function handleVerifyCartridgeManifest(
  request: Request,
  env: Env,
  ledger: GatewayLedger,
): Promise<Response> {
  const signingSecret = requireSecret(
    env.RULEGEN_SIGNING_SECRET,
    "RULEGEN_SIGNING_SECRET",
  );
  if (!signingSecret) {
    return errorResponse(
      500,
      "misconfigured_secret",
      "RULEGEN_SIGNING_SECRET is not configured",
    );
  }

  const parsed = await readBoundedJson(request);
  if (!parsed.ok) {
    return parsed.response;
  }

  const validation = validateCartridgeManifestPayload(parsed.data);
  if (!validation.ok) {
    return errorResponse(422, "invalid_cartridge_manifest", validation.error);
  }

  const manifestJson = canonicalJson(validation.manifest);
  const manifestSha256 = await sha256Hex(manifestJson);

  if (
    validation.expectedSha256 &&
    !timingSafeEqualHex(manifestSha256, validation.expectedSha256)
  ) {
    return errorResponse(
      422,
      "manifest_sha256_mismatch",
      "Computed manifest SHA-256 does not match expected_manifest_sha256",
      {
        expected_manifest_sha256: validation.expectedSha256,
        computed_manifest_sha256: manifestSha256,
      },
    );
  }

  const outcome = await ledger.registerOrVerifyCartridge({
    cartridgeId: validation.manifest.cartridge_id,
    authorId: validation.manifest.author_id,
    version: validation.manifest.version,
    manifestSha256,
    morphCount: validation.manifest.morphs.length,
    manifestJson,
  });

  if (outcome.status === "conflict") {
    return errorResponse(409, "cartridge_manifest_conflict", outcome.reason, {
      cartridge_id: outcome.existing.cartridge_id,
      pinned_author_id: outcome.existing.author_id,
      pinned_version: outcome.existing.version,
      pinned_manifest_sha256: outcome.existing.manifest_sha256,
    });
  }

  const attestationMessage = canonicalJson({
    cartridge_id: outcome.record.cartridge_id,
    author_id: outcome.record.author_id,
    version: outcome.record.version,
    manifest_sha256: outcome.record.manifest_sha256,
    morph_count: outcome.record.morph_count,
  });
  const attestationSignatureHex = await signHmacSha256Hex(
    signingSecret,
    attestationMessage,
  );

  logEvent("info", "cartridge.manifest_verified", {
    status: outcome.status,
    cartridge_id: outcome.record.cartridge_id,
    author_id: outcome.record.author_id,
    version: outcome.record.version,
    morph_count: outcome.record.morph_count,
    manifest_sha256: outcome.record.manifest_sha256,
  });

  return jsonResponse(
    {
      verified: true,
      registered: true,
      status: outcome.status,
      cartridge_id: outcome.record.cartridge_id,
      author_id: outcome.record.author_id,
      version: outcome.record.version,
      morph_count: outcome.record.morph_count,
      tos_all_compliant: outcome.record.tos_all_compliant === 1,
      manifest_sha256: outcome.record.manifest_sha256,
      attestation_signature_alg: "HMAC-SHA256",
      attestation_signature_hex: attestationSignatureHex,
      registered_at: outcome.record.registered_at,
      updated_at: outcome.record.updated_at,
    },
    outcome.status === "registered" ? 201 : 200,
  );
}

export async function handleRequest(
  request: Request,
  env: Env,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();
  const ledger = new GatewayLedger(env.DB);

  try {
    if (path === "/health") {
      if (method !== "GET") {
        return errorResponse(405, "method_not_allowed", "Use GET /health");
      }
      return await handleHealth(env, ledger);
    }

    if (path === "/v1/checkout") {
      if (method !== "POST") {
        return errorResponse(405, "method_not_allowed", "Use POST /v1/checkout");
      }
      return await handleCreateCheckout(request, env);
    }

    if (path === "/v1/webhooks/creem") {
      if (method !== "POST") {
        return errorResponse(
          405,
          "method_not_allowed",
          "Use POST /v1/webhooks/creem",
        );
      }
      return await handleCreemWebhook(request, env, ledger);
    }

    if (path === "/v1/ledger/splits") {
      if (method !== "GET") {
        return errorResponse(
          405,
          "method_not_allowed",
          "Use GET /v1/ledger/splits",
        );
      }
      return await handleGetLedgerSplits(request, ledger);
    }

    if (path === "/v1/cartridges/verify-manifest") {
      if (method !== "POST") {
        return errorResponse(
          405,
          "method_not_allowed",
          "Use POST /v1/cartridges/verify-manifest",
        );
      }
      return await handleVerifyCartridgeManifest(request, env, ledger);
    }

    const verifyMatch = /^\/v1\/certificates\/([a-zA-Z0-9_-]+)\/verify$/.exec(
      path,
    );
    if (verifyMatch?.[1]) {
      if (method !== "GET" && method !== "POST") {
        return errorResponse(
          405,
          "method_not_allowed",
          "Use GET or POST /v1/certificates/:certId/verify",
        );
      }
      return await handleVerifyCertificate(request, env, ledger, verifyMatch[1]);
    }

    const certMatch = /^\/v1\/certificates\/([a-zA-Z0-9_-]+)$/.exec(path);
    if (certMatch?.[1]) {
      if (method !== "GET") {
        return errorResponse(
          405,
          "method_not_allowed",
          "Use GET /v1/certificates/:certId",
        );
      }
      return await handleGetCertificate(request, env, ledger, certMatch[1]);
    }

    return errorResponse(404, "not_found", `Route ${method} ${path} not found`);
  } catch (err) {
    logEvent("error", "request.unhandled_error", {
      method,
      path,
      error: err instanceof Error ? err.message : String(err),
    });
    return errorResponse(500, "internal_error", "Internal gateway error");
  }
}

export default {
  async fetch(
    request: Request,
    env: Env,
    _ctx: ExecutionContext,
  ): Promise<Response> {
    return handleRequest(request, env);
  },
} satisfies ExportedHandler<Env>;
