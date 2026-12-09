const encoder = new TextEncoder();

export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

export interface CertificateSplitSummary {
  author_id: string;
  author_bps: number;
  author_cents: number;
  protocol_id: string;
  protocol_bps: number;
  protocol_cents: number;
}

export interface CertificatePayload {
  schema_version: "rulegen.certificate.v1";
  cert_id: string;
  order_id: string;
  creem_order_id: string;
  cartridge_id: string;
  author_id: string;
  scan_hash: string;
  lean_cert_sha256: string;
  gross_amount_cents: number;
  currency: string;
  split: CertificateSplitSummary;
  issued_at: string;
  verify_url: string;
}

export interface SignedCertificateBundle {
  payload: CertificatePayload;
  payload_sha256: string;
  signature_alg: "HMAC-SHA256";
  signature_hex: string;
}

export interface CertificateVerificationResult {
  valid: boolean;
  reason?: string;
  computed_payload_sha256: string;
}

function toExactUint8Array(data: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof data === "string") {
    const encoded = encoder.encode(data);
    const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    out.set(encoded);
    return out;
  }
  const out = new Uint8Array(new ArrayBuffer(data.byteLength));
  out.set(data);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i] ?? 0;
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array | null {
  if (typeof hex !== "string" || hex.length === 0 || hex.length % 2 !== 0) {
    return null;
  }
  if (!/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Constant-time byte comparison that never short-circuits on content mismatch.
 */
export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Constant-time comparison of two equal-length hex digests (case-insensitive).
 */
export function timingSafeEqualHex(aHex: string, bHex: string): boolean {
  const aBytes = hexToBytes(aHex);
  const bBytes = hexToBytes(bHex);
  if (!aBytes || !bBytes) {
    return false;
  }
  return timingSafeEqualBytes(aBytes, bBytes);
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = toExactUint8Array(data);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  if (!secret || secret.length === 0) {
    throw new Error("HMAC signing secret must be non-empty");
  }
  const keyBytes = toExactUint8Array(secret);
  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

export async function signHmacSha256Hex(
  secret: string,
  message: string | Uint8Array,
): Promise<string> {
  const key = await importHmacKey(secret);
  const payloadBytes = toExactUint8Array(message);
  const sigBuffer = await crypto.subtle.sign("HMAC", key, payloadBytes);
  return bytesToHex(new Uint8Array(sigBuffer));
}

export async function verifyHmacSha256Hex(
  secret: string,
  message: string | Uint8Array,
  signatureHex: string,
): Promise<boolean> {
  if (!secret || !signatureHex) {
    return false;
  }
  const providedBytes = hexToBytes(signatureHex.trim());
  const expectedHex = await signHmacSha256Hex(secret, message);
  const expectedBytes = hexToBytes(expectedHex);
  if (!expectedBytes) {
    return false;
  }
  // Always run constant-time comparison against expected 32-byte digest even when
  // providedBytes is null/wrong-length, avoiding early-return timing leakage.
  const candidate = providedBytes ?? new Uint8Array(0);
  return timingSafeEqualBytes(expectedBytes, candidate) && providedBytes !== null;
}

export function generateSecureToken(prefix = "rg_cert"): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return `${prefix}_${bytesToHex(bytes)}`;
}

export function generateEntityId(prefix: string): string {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, "")}`;
}

/**
 * Deterministic canonical JSON serialization with sorted object keys.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => record[k] !== undefined)
    .sort();
  const entries = keys.map(
    (key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`,
  );
  return `{${entries.join(",")}}`;
}

export async function issueSignedCertificate(
  secret: string,
  payload: CertificatePayload,
): Promise<SignedCertificateBundle> {
  const canonical = canonicalJson(payload);
  const [payloadSha256, signatureHex] = await Promise.all([
    sha256Hex(canonical),
    signHmacSha256Hex(secret, canonical),
  ]);
  return {
    payload,
    payload_sha256: payloadSha256,
    signature_alg: "HMAC-SHA256",
    signature_hex: signatureHex,
  };
}

export async function verifySignedCertificate(
  secret: string,
  bundle: SignedCertificateBundle,
): Promise<CertificateVerificationResult> {
  const canonical = canonicalJson(bundle.payload);
  const computedPayloadSha256 = await sha256Hex(canonical);

  if (bundle.signature_alg !== "HMAC-SHA256") {
    return {
      valid: false,
      reason: "unsupported_signature_alg",
      computed_payload_sha256: computedPayloadSha256,
    };
  }

  const hashMatches = timingSafeEqualHex(
    computedPayloadSha256,
    bundle.payload_sha256,
  );
  const sigMatches = await verifyHmacSha256Hex(
    secret,
    canonical,
    bundle.signature_hex,
  );

  if (!hashMatches && !sigMatches) {
    return {
      valid: false,
      reason: "payload_hash_and_signature_mismatch",
      computed_payload_sha256: computedPayloadSha256,
    };
  }
  if (!hashMatches) {
    return {
      valid: false,
      reason: "payload_hash_mismatch",
      computed_payload_sha256: computedPayloadSha256,
    };
  }
  if (!sigMatches) {
    return {
      valid: false,
      reason: "signature_mismatch",
      computed_payload_sha256: computedPayloadSha256,
    };
  }

  return {
    valid: true,
    computed_payload_sha256: computedPayloadSha256,
  };
}
