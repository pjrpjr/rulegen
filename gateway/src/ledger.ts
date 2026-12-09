import {
  type CertificatePayload,
  type SignedCertificateBundle,
  canonicalJson,
  generateEntityId,
  generateSecureToken,
  issueSignedCertificate,
  sha256Hex,
} from "./crypto";
import type { ParsedCreemCheckoutCompleted } from "./creem";

export const BPS_DENOMINATOR = 10_000;
export const DEFAULT_PROTOCOL_FEE_BPS = 3_000;
export const PROTOCOL_RECIPIENT_ID = "rulegen-protocol";

export interface RevenueSplit {
  totalCents: number;
  protocolFeeBps: number;
  authorFeeBps: number;
  protocolCents: number;
  authorCents: number;
}

export interface OrderRecord {
  order_id: string;
  creem_order_id: string;
  creem_checkout_id: string | null;
  request_id: string | null;
  product_id: string;
  cartridge_id: string;
  author_id: string;
  buyer_email_sha256: string | null;
  scan_hash: string;
  lean_cert_sha256: string;
  currency: string;
  gross_amount_cents: number;
  protocol_fee_bps: number;
  author_share_cents: number;
  protocol_share_cents: number;
  status: "pending" | "completed" | "refunded";
  created_at: string;
  completed_at: string | null;
}

export interface CertificateRecord {
  cert_id: string;
  order_id: string;
  cartridge_id: string;
  author_id: string;
  scan_hash: string;
  lean_cert_sha256: string;
  download_token_sha256: string;
  payload_json: string;
  payload_sha256: string;
  signature_hex: string;
  issued_at: string;
}

export interface RoyaltyLedgerRow {
  entry_id: string;
  order_id: string;
  cartridge_id: string;
  recipient_id: string;
  role: "author" | "protocol";
  bps: number;
  amount_cents: number;
  currency: string;
  created_at: string;
}

export interface RecipientSplitBalance {
  recipient_id: string;
  role: "author" | "protocol";
  currency: string;
  balance_cents: number;
  entry_count: number;
}

export interface LedgerSplitsSummary {
  protocol_recipient_id: string;
  splits: RecipientSplitBalance[];
  totals: {
    order_count: number;
    ledger_entry_count: number;
    sum_orders_cents: number;
    sum_splits_cents: number;
    conservation_holds: boolean;
  };
}

export interface IssuanceResult {
  idempotentReplay: boolean;
  order: OrderRecord;
  certificate: SignedCertificateBundle;
  downloadToken: string | null;
  downloadUrl: string;
  verifyUrl: string;
  split: RevenueSplit;
}

export interface CartridgeRegistryRecord {
  cartridge_id: string;
  author_id: string;
  version: string;
  manifest_sha256: string;
  morph_count: number;
  manifest_json: string;
  tos_all_compliant: number;
  registered_at: string;
  updated_at: string;
}

export type RegisterCartridgeOutcome =
  | {
      status: "registered" | "already_pinned" | "updated";
      record: CartridgeRegistryRecord;
    }
  | {
      status: "conflict";
      reason: string;
      existing: CartridgeRegistryRecord;
    };

/**
 * Exact integer-cent basis-point revenue split with zero rounding drift.
 *
 * Uses BigInt arithmetic so `protocolCents = floor(totalCents * protocolFeeBps / 10000)`
 * and `authorCents = totalCents - protocolCents`.
 *
 * Invariants guaranteed for all valid inputs:
 * - `authorFeeBps + protocolFeeBps === 10000`
 * - `authorCents + protocolCents === totalCents`
 * - `authorCents >= 0` and `protocolCents >= 0`
 */
export function splitRevenueCents(
  totalCents: number,
  protocolFeeBps = DEFAULT_PROTOCOL_FEE_BPS,
): RevenueSplit {
  if (!Number.isSafeInteger(totalCents) || totalCents < 0) {
    throw new RangeError(
      `totalCents must be a non-negative safe integer, got: ${totalCents}`,
    );
  }
  if (
    !Number.isSafeInteger(protocolFeeBps) ||
    protocolFeeBps < 0 ||
    protocolFeeBps > BPS_DENOMINATOR
  ) {
    throw new RangeError(
      `protocolFeeBps must be an integer in [0, 10000], got: ${protocolFeeBps}`,
    );
  }

  const authorFeeBps = BPS_DENOMINATOR - protocolFeeBps;
  const protocolCents = Number(
    (BigInt(totalCents) * BigInt(protocolFeeBps)) / BigInt(BPS_DENOMINATOR),
  );
  const authorCents = totalCents - protocolCents;

  return {
    totalCents,
    protocolFeeBps,
    authorFeeBps,
    protocolCents,
    authorCents,
  };
}

export function parseProtocolFeeBps(raw: string | undefined): number {
  if (!raw || raw.trim().length === 0) {
    return DEFAULT_PROTOCOL_FEE_BPS;
  }
  const parsed = Number(raw);
  if (
    !Number.isSafeInteger(parsed) ||
    parsed < 0 ||
    parsed > BPS_DENOMINATOR
  ) {
    throw new RangeError(`Invalid PROTOCOL_FEE_BPS value: ${raw}`);
  }
  return parsed;
}

function isUniqueConstraintError(err: unknown): boolean {
  const message = err instanceof Error ? err.message : String(err);
  return (
    message.includes("UNIQUE constraint failed") ||
    message.includes("SQLITE_CONSTRAINT_UNIQUE") ||
    message.includes("SQLITE_CONSTRAINT_PRIMARYKEY")
  );
}

/**
 * Storage layer operating identically against Cloudflare D1 (`D1Database`) in production
 * and real SQLite-backed D1 adapters (`node:sqlite`) in automated tests.
 */
export class GatewayLedger {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async healthCheck(): Promise<boolean> {
    const row = await this.db
      .prepare("SELECT 1 AS ok")
      .first<{ ok: number }>();
    return row?.ok === 1;
  }

  async getOrderByCreemOrderId(
    creemOrderId: string,
  ): Promise<OrderRecord | null> {
    return this.db
      .prepare("SELECT * FROM orders WHERE creem_order_id = ?")
      .bind(creemOrderId)
      .first<OrderRecord>();
  }

  async getOrderById(orderId: string): Promise<OrderRecord | null> {
    return this.db
      .prepare("SELECT * FROM orders WHERE order_id = ?")
      .bind(orderId)
      .first<OrderRecord>();
  }

  async getCertificateByOrderId(
    orderId: string,
  ): Promise<CertificateRecord | null> {
    return this.db
      .prepare("SELECT * FROM certificates WHERE order_id = ?")
      .bind(orderId)
      .first<CertificateRecord>();
  }

  async getCertificateById(certId: string): Promise<CertificateRecord | null> {
    return this.db
      .prepare("SELECT * FROM certificates WHERE cert_id = ?")
      .bind(certId)
      .first<CertificateRecord>();
  }

  private buildReplayResult(
    order: OrderRecord,
    certRow: CertificateRecord,
    publicBaseUrl: string,
  ): IssuanceResult {
    const payload = JSON.parse(certRow.payload_json) as CertificatePayload;
    const bundle: SignedCertificateBundle = {
      payload,
      payload_sha256: certRow.payload_sha256,
      signature_alg: "HMAC-SHA256",
      signature_hex: certRow.signature_hex,
    };
    const base = publicBaseUrl.replace(/\/+$/, "");
    return {
      idempotentReplay: true,
      order,
      certificate: bundle,
      downloadToken: null,
      downloadUrl: `${base}/v1/certificates/${certRow.cert_id}`,
      verifyUrl: `${base}/v1/certificates/${certRow.cert_id}/verify`,
      split: {
        totalCents: order.gross_amount_cents,
        protocolFeeBps: order.protocol_fee_bps,
        authorFeeBps: BPS_DENOMINATOR - order.protocol_fee_bps,
        protocolCents: order.protocol_share_cents,
        authorCents: order.author_share_cents,
      },
    };
  }

  /**
   * Idempotently records a completed Creem order, issues a signed certificate,
   * and writes the exact 70%/30% bilateral double-entry royalty split atomically.
   */
  async recordCompletedCheckoutAndIssue(params: {
    event: ParsedCreemCheckoutCompleted;
    protocolFeeBps: number;
    signingSecret: string;
    publicBaseUrl: string;
    nowIso?: string;
  }): Promise<IssuanceResult> {
    const { event, protocolFeeBps, signingSecret, publicBaseUrl } = params;

    // Fast path: check existing order for strict replay idempotency.
    const existingOrder = await this.getOrderByCreemOrderId(event.creemOrderId);
    if (existingOrder) {
      const existingCert = await this.getCertificateByOrderId(
        existingOrder.order_id,
      );
      if (!existingCert) {
        throw new Error(
          `Inconsistent state: order ${existingOrder.order_id} exists without certificate`,
        );
      }
      return this.buildReplayResult(existingOrder, existingCert, publicBaseUrl);
    }

    const now = params.nowIso ?? new Date().toISOString();
    const split = splitRevenueCents(event.grossAmountCents, protocolFeeBps);
    const orderId = generateEntityId("ord");
    const certId = generateEntityId("cert");
    const authorEntryId = generateEntityId("roy");
    const protocolEntryId = generateEntityId("roy");
    const downloadToken = generateSecureToken("rg_cert");
    const [downloadTokenSha256, buyerEmailSha256] = await Promise.all([
      sha256Hex(downloadToken),
      event.customerEmail
        ? sha256Hex(event.customerEmail.trim().toLowerCase())
        : Promise.resolve(null),
    ]);

    const base = publicBaseUrl.replace(/\/+$/, "");
    const downloadUrl = `${base}/v1/certificates/${certId}`;
    const verifyUrl = `${base}/v1/certificates/${certId}/verify`;

    const payload: CertificatePayload = {
      schema_version: "rulegen.certificate.v1",
      cert_id: certId,
      order_id: orderId,
      creem_order_id: event.creemOrderId,
      cartridge_id: event.metadata.cartridge_id,
      author_id: event.metadata.author_id,
      scan_hash: event.metadata.scan_hash,
      lean_cert_sha256: event.metadata.lean_cert_sha256,
      gross_amount_cents: split.totalCents,
      currency: event.currency,
      split: {
        author_id: event.metadata.author_id,
        author_bps: split.authorFeeBps,
        author_cents: split.authorCents,
        protocol_id: PROTOCOL_RECIPIENT_ID,
        protocol_bps: split.protocolFeeBps,
        protocol_cents: split.protocolCents,
      },
      issued_at: now,
      verify_url: verifyUrl,
    };

    const bundle = await issueSignedCertificate(signingSecret, payload);
    const canonicalPayloadJson = canonicalJson(payload);

    const insertOrder = this.db
      .prepare(
        `INSERT INTO orders (
          order_id, creem_order_id, creem_checkout_id, request_id, product_id,
          cartridge_id, author_id, buyer_email_sha256, scan_hash, lean_cert_sha256,
          currency, gross_amount_cents, protocol_fee_bps, author_share_cents,
          protocol_share_cents, status, created_at, completed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'completed', ?, ?)`,
      )
      .bind(
        orderId,
        event.creemOrderId,
        event.creemCheckoutId,
        event.requestId,
        event.productId,
        event.metadata.cartridge_id,
        event.metadata.author_id,
        buyerEmailSha256,
        event.metadata.scan_hash,
        event.metadata.lean_cert_sha256,
        event.currency,
        split.totalCents,
        split.protocolFeeBps,
        split.authorCents,
        split.protocolCents,
        now,
        now,
      );

    const insertCert = this.db
      .prepare(
        `INSERT INTO certificates (
          cert_id, order_id, cartridge_id, author_id, scan_hash, lean_cert_sha256,
          download_token_sha256, payload_json, payload_sha256, signature_hex, issued_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        certId,
        orderId,
        event.metadata.cartridge_id,
        event.metadata.author_id,
        event.metadata.scan_hash,
        event.metadata.lean_cert_sha256,
        downloadTokenSha256,
        canonicalPayloadJson,
        bundle.payload_sha256,
        bundle.signature_hex,
        now,
      );

    const insertAuthorSplit = this.db
      .prepare(
        `INSERT INTO royalty_ledger (
          entry_id, order_id, cartridge_id, recipient_id, role, bps, amount_cents, currency, created_at
        ) VALUES (?, ?, ?, ?, 'author', ?, ?, ?, ?)`,
      )
      .bind(
        authorEntryId,
        orderId,
        event.metadata.cartridge_id,
        event.metadata.author_id,
        split.authorFeeBps,
        split.authorCents,
        event.currency,
        now,
      );

    const insertProtocolSplit = this.db
      .prepare(
        `INSERT INTO royalty_ledger (
          entry_id, order_id, cartridge_id, recipient_id, role, bps, amount_cents, currency, created_at
        ) VALUES (?, ?, ?, ?, 'protocol', ?, ?, ?, ?)`,
      )
      .bind(
        protocolEntryId,
        orderId,
        event.metadata.cartridge_id,
        PROTOCOL_RECIPIENT_ID,
        split.protocolFeeBps,
        split.protocolCents,
        event.currency,
        now,
      );

    try {
      await this.db.batch([
        insertOrder,
        insertCert,
        insertAuthorSplit,
        insertProtocolSplit,
      ]);
    } catch (err) {
      // Handle concurrent webhook race cleanly via UNIQUE(creem_order_id).
      if (isUniqueConstraintError(err)) {
        const racedOrder = await this.getOrderByCreemOrderId(event.creemOrderId);
        if (racedOrder) {
          const racedCert = await this.getCertificateByOrderId(
            racedOrder.order_id,
          );
          if (racedCert) {
            return this.buildReplayResult(racedOrder, racedCert, publicBaseUrl);
          }
        }
      }
      throw err;
    }

    const order: OrderRecord = {
      order_id: orderId,
      creem_order_id: event.creemOrderId,
      creem_checkout_id: event.creemCheckoutId,
      request_id: event.requestId,
      product_id: event.productId,
      cartridge_id: event.metadata.cartridge_id,
      author_id: event.metadata.author_id,
      buyer_email_sha256: buyerEmailSha256,
      scan_hash: event.metadata.scan_hash,
      lean_cert_sha256: event.metadata.lean_cert_sha256,
      currency: event.currency,
      gross_amount_cents: split.totalCents,
      protocol_fee_bps: split.protocolFeeBps,
      author_share_cents: split.authorCents,
      protocol_share_cents: split.protocolCents,
      status: "completed",
      created_at: now,
      completed_at: now,
    };

    return {
      idempotentReplay: false,
      order,
      certificate: bundle,
      downloadToken,
      downloadUrl,
      verifyUrl,
      split,
    };
  }

  async getLedgerSplitsSummary(
    recipientFilter?: string,
  ): Promise<LedgerSplitsSummary> {
    const splitsResult = recipientFilter
      ? await this.db
          .prepare(
            `SELECT recipient_id, role, currency,
                    CAST(COALESCE(SUM(amount_cents), 0) AS INTEGER) AS balance_cents,
                    CAST(COUNT(*) AS INTEGER) AS entry_count
             FROM royalty_ledger
             WHERE recipient_id = ?
             GROUP BY recipient_id, role, currency
             ORDER BY role DESC, recipient_id ASC`,
          )
          .bind(recipientFilter)
          .all<RecipientSplitBalance>()
      : await this.db
          .prepare(
            `SELECT recipient_id, role, currency,
                    CAST(COALESCE(SUM(amount_cents), 0) AS INTEGER) AS balance_cents,
                    CAST(COUNT(*) AS INTEGER) AS entry_count
             FROM royalty_ledger
             GROUP BY recipient_id, role, currency
             ORDER BY role DESC, recipient_id ASC`,
          )
          .all<RecipientSplitBalance>();

    const orderTotals = await this.db
      .prepare(
        `SELECT CAST(COUNT(*) AS INTEGER) AS order_count,
                CAST(COALESCE(SUM(gross_amount_cents), 0) AS INTEGER) AS sum_orders_cents
         FROM orders
         WHERE status = 'completed'`,
      )
      .first<{ order_count: number; sum_orders_cents: number }>();

    const splitTotals = await this.db
      .prepare(
        `SELECT CAST(COUNT(*) AS INTEGER) AS ledger_entry_count,
                CAST(COALESCE(SUM(amount_cents), 0) AS INTEGER) AS sum_splits_cents
         FROM royalty_ledger`,
      )
      .first<{ ledger_entry_count: number; sum_splits_cents: number }>();

    const sumOrdersCents = orderTotals?.sum_orders_cents ?? 0;
    const sumSplitsCents = splitTotals?.sum_splits_cents ?? 0;

    return {
      protocol_recipient_id: PROTOCOL_RECIPIENT_ID,
      splits: splitsResult.results ?? [],
      totals: {
        order_count: orderTotals?.order_count ?? 0,
        ledger_entry_count: splitTotals?.ledger_entry_count ?? 0,
        sum_orders_cents: sumOrdersCents,
        sum_splits_cents: sumSplitsCents,
        conservation_holds: sumSplitsCents === sumOrdersCents,
      },
    };
  }

  async registerOrVerifyCartridge(params: {
    cartridgeId: string;
    authorId: string;
    version: string;
    manifestSha256: string;
    morphCount: number;
    manifestJson: string;
    nowIso?: string;
  }): Promise<RegisterCartridgeOutcome> {
    const existing = await this.db
      .prepare("SELECT * FROM cartridge_registry WHERE cartridge_id = ?")
      .bind(params.cartridgeId)
      .first<CartridgeRegistryRecord>();

    const now = params.nowIso ?? new Date().toISOString();

    if (!existing) {
      await this.db
        .prepare(
          `INSERT INTO cartridge_registry (
            cartridge_id, author_id, version, manifest_sha256, morph_count,
            manifest_json, tos_all_compliant, registered_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)`,
        )
        .bind(
          params.cartridgeId,
          params.authorId,
          params.version,
          params.manifestSha256,
          params.morphCount,
          params.manifestJson,
          now,
          now,
        )
        .run();

      const inserted = await this.db
        .prepare("SELECT * FROM cartridge_registry WHERE cartridge_id = ?")
        .bind(params.cartridgeId)
        .first<CartridgeRegistryRecord>();

      if (!inserted) {
        throw new Error("Failed to read back inserted cartridge registry row");
      }
      return { status: "registered", record: inserted };
    }

    if (existing.author_id !== params.authorId) {
      return {
        status: "conflict",
        reason: `cartridge_id '${params.cartridgeId}' is already owned by author '${existing.author_id}'`,
        existing,
      };
    }

    if (existing.version === params.version) {
      if (existing.manifest_sha256 === params.manifestSha256) {
        return { status: "already_pinned", record: existing };
      }
      return {
        status: "conflict",
        reason: `cartridge_id '${params.cartridgeId}' version '${params.version}' is already pinned to a different manifest_sha256`,
        existing,
      };
    }

    await this.db
      .prepare(
        `UPDATE cartridge_registry
         SET version = ?, manifest_sha256 = ?, morph_count = ?, manifest_json = ?, updated_at = ?
         WHERE cartridge_id = ?`,
      )
      .bind(
        params.version,
        params.manifestSha256,
        params.morphCount,
        params.manifestJson,
        now,
        params.cartridgeId,
      )
      .run();

    const updated = await this.db
      .prepare("SELECT * FROM cartridge_registry WHERE cartridge_id = ?")
      .bind(params.cartridgeId)
      .first<CartridgeRegistryRecord>();

    if (!updated) {
      throw new Error("Failed to read back updated cartridge registry row");
    }
    return { status: "updated", record: updated };
  }

  async listCartridges(): Promise<CartridgeRegistryRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT cartridge_id, author_id, version, manifest_sha256, morph_count,
                manifest_json, tos_all_compliant, registered_at, updated_at
         FROM cartridge_registry
         ORDER BY updated_at DESC`,
      )
      .all<CartridgeRegistryRecord>();
    return res.results ?? [];
  }
}
