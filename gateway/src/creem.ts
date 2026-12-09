import { SHA256_HEX_REGEX, verifyHmacSha256Hex } from "./crypto";

export interface CreemCheckoutMetadata {
  cartridge_id: string;
  author_id: string;
  scan_hash: string;
  lean_cert_sha256: string;
}

export interface CreateCreemCheckoutInput {
  apiBase: string;
  apiKey: string;
  productId: string;
  requestId: string;
  metadata: CreemCheckoutMetadata;
  customerEmail?: string;
  successUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface CreemCheckoutResponse {
  id: string;
  checkout_url: string;
  status?: string;
  request_id?: string;
  metadata?: Record<string, unknown>;
}

export class CreemApiError extends Error {
  readonly status: number;
  readonly responseBody: string;

  constructor(message: string, status: number, responseBody: string) {
    super(message);
    this.name = "CreemApiError";
    this.status = status;
    this.responseBody = responseBody;
  }
}

export interface ParsedCreemCheckoutCompleted {
  eventId: string;
  eventType: "checkout.completed";
  creemOrderId: string;
  creemCheckoutId: string | null;
  requestId: string | null;
  productId: string;
  grossAmountCents: number;
  currency: string;
  customerEmail: string | null;
  metadata: CreemCheckoutMetadata;
}

export type CreemWebhookParseResult =
  | { ok: true; ignored: false; event: ParsedCreemCheckoutCompleted }
  | { ok: true; ignored: true; eventId: string; eventType: string }
  | { ok: false; status: 400 | 401; error: string };

const SLUG_REGEX = /^[a-z0-9][a-z0-9_-]{1,63}$/;

export function isValidSlug(value: unknown): value is string {
  return typeof value === "string" && SLUG_REGEX.test(value);
}

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === "string" && SHA256_HEX_REGEX.test(value);
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  return value as Record<string, unknown>;
}

function asNonEmptyString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function validateCheckoutMetadata(
  raw: unknown,
): { ok: true; value: CreemCheckoutMetadata } | { ok: false; error: string } {
  const rec = asRecord(raw);
  if (!rec) {
    return { ok: false, error: "metadata must be an object" };
  }
  const cartridgeId = rec.cartridge_id;
  const authorId = rec.author_id;
  const scanHash = rec.scan_hash;
  const leanCertSha256 = rec.lean_cert_sha256;

  if (!isValidSlug(cartridgeId)) {
    return {
      ok: false,
      error: "metadata.cartridge_id must match ^[a-z0-9][a-z0-9_-]{1,63}$",
    };
  }
  if (!isValidSlug(authorId)) {
    return {
      ok: false,
      error: "metadata.author_id must match ^[a-z0-9][a-z0-9_-]{1,63}$",
    };
  }
  if (!isValidSha256Hex(scanHash)) {
    return {
      ok: false,
      error: "metadata.scan_hash must be a 64-character lowercase hex SHA-256",
    };
  }
  if (!isValidSha256Hex(leanCertSha256)) {
    return {
      ok: false,
      error:
        "metadata.lean_cert_sha256 must be a 64-character lowercase hex SHA-256",
    };
  }

  return {
    ok: true,
    value: {
      cartridge_id: cartridgeId,
      author_id: authorId,
      scan_hash: scanHash,
      lean_cert_sha256: leanCertSha256,
    },
  };
}

export async function createCreemCheckout(
  input: CreateCreemCheckoutInput,
): Promise<CreemCheckoutResponse> {
  if (!input.apiKey || input.apiKey.trim().length === 0) {
    throw new Error("CREEM_API_KEY is not configured");
  }
  const baseUrl = input.apiBase.replace(/\/+$/, "");
  const endpoint = `${baseUrl}/checkouts`;

  const body: Record<string, unknown> = {
    product_id: input.productId,
    request_id: input.requestId,
    metadata: input.metadata,
  };
  if (input.successUrl) {
    body.success_url = input.successUrl;
  }
  if (input.customerEmail) {
    body.customer = { email: input.customerEmail };
  }

  const doFetch = input.fetchImpl ?? fetch;
  const response = await doFetch(endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": input.apiKey,
    },
    body: JSON.stringify(body),
  });

  const text = await response.text();
  if (!response.ok) {
    throw new CreemApiError(
      `Creem checkout request failed with HTTP ${response.status}`,
      response.status,
      text.slice(0, 512),
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new CreemApiError(
      "Creem checkout API returned invalid JSON",
      502,
      text.slice(0, 256),
    );
  }

  const rec = asRecord(parsed);
  const id = asNonEmptyString(rec?.id);
  const checkoutUrl = asNonEmptyString(rec?.checkout_url);
  if (!id || !checkoutUrl) {
    throw new CreemApiError(
      "Creem checkout response missing id or checkout_url",
      502,
      text.slice(0, 256),
    );
  }

  return {
    id,
    checkout_url: checkoutUrl,
    status: asNonEmptyString(rec?.status) ?? undefined,
    request_id: asNonEmptyString(rec?.request_id) ?? input.requestId,
    metadata: asRecord(rec?.metadata) ?? undefined,
  };
}

export async function verifyAndParseCreemWebhook(
  webhookSecret: string,
  rawBody: string,
  signatureHeader: string | null,
): Promise<CreemWebhookParseResult> {
  if (!webhookSecret || webhookSecret.trim().length === 0) {
    return {
      ok: false,
      status: 401,
      error: "Webhook verification secret is not configured",
    };
  }

  if (!signatureHeader || signatureHeader.trim().length === 0) {
    return {
      ok: false,
      status: 401,
      error: "Missing creem-signature header",
    };
  }

  const isValidSig = await verifyHmacSha256Hex(
    webhookSecret,
    rawBody,
    signatureHeader,
  );
  if (!isValidSig) {
    return {
      ok: false,
      status: 401,
      error: "Invalid creem-signature",
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return {
      ok: false,
      status: 400,
      error: "Invalid JSON webhook payload",
    };
  }

  const root = asRecord(parsed);
  if (!root) {
    return { ok: false, status: 400, error: "Webhook payload must be a JSON object" };
  }

  const eventId = asNonEmptyString(root.id) ?? "evt_unknown";
  const eventType =
    asNonEmptyString(root.eventType) ?? asNonEmptyString(root.event_type);
  if (!eventType) {
    return { ok: false, status: 400, error: "Missing eventType in webhook payload" };
  }

  if (eventType !== "checkout.completed") {
    return { ok: true, ignored: true, eventId, eventType };
  }

  const obj = asRecord(root.object);
  if (!obj) {
    return { ok: false, status: 400, error: "Missing object field in checkout.completed webhook" };
  }

  const orderObj = asRecord(obj.order);
  const productObj = asRecord(obj.product);
  const customerObj = asRecord(obj.customer);

  const creemOrderId =
    asNonEmptyString(orderObj?.id) ??
    asNonEmptyString(obj.order_id) ??
    asNonEmptyString(obj.id);
  if (!creemOrderId) {
    return { ok: false, status: 400, error: "Missing Creem order ID" };
  }

  const creemCheckoutId = asNonEmptyString(obj.id);
  const requestId =
    asNonEmptyString(obj.request_id) ?? asNonEmptyString(orderObj?.request_id);

  const productId =
    asNonEmptyString(orderObj?.product) ??
    asNonEmptyString(productObj?.id) ??
    asNonEmptyString(obj.product_id);
  if (!productId) {
    return { ok: false, status: 400, error: "Missing product_id in checkout.completed webhook" };
  }

  const rawAmount =
    orderObj?.amount ?? obj.amount ?? productObj?.price;
  if (
    typeof rawAmount !== "number" ||
    !Number.isSafeInteger(rawAmount) ||
    rawAmount < 0
  ) {
    return {
      ok: false,
      status: 400,
      error: "Order amount must be a non-negative integer in minor units (cents)",
    };
  }

  const currency = (
    asNonEmptyString(orderObj?.currency) ??
    asNonEmptyString(obj.currency) ??
    asNonEmptyString(productObj?.currency) ??
    "USD"
  ).toUpperCase();

  const metaValidation = validateCheckoutMetadata(
    obj.metadata ?? orderObj?.metadata,
  );
  if (!metaValidation.ok) {
    return { ok: false, status: 400, error: metaValidation.error };
  }

  const customerEmail = asNonEmptyString(customerObj?.email);

  return {
    ok: true,
    ignored: false,
    event: {
      eventId,
      eventType: "checkout.completed",
      creemOrderId,
      creemCheckoutId,
      requestId,
      productId,
      grossAmountCents: rawAmount,
      currency,
      customerEmail,
      metadata: metaValidation.value,
    },
  };
}
