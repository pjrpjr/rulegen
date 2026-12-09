import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  type SignedCertificateBundle,
  canonicalJson,
  sha256Hex,
  signHmacSha256Hex,
  verifyHmacSha256Hex,
  verifySignedCertificate,
} from "../src/crypto";
import worker, { type Env } from "../src/index";
import { PROTOCOL_RECIPIENT_ID, splitRevenueCents } from "../src/ledger";
import { SqliteD1Database } from "./sqlite-d1";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SCHEMA_SQL = readFileSync(resolve(__dirname, "../schema.sql"), "utf8");

// Test-only ephemeral secrets (never production keys).
const TEST_CREEM_API_KEY = "test_creem_key_ephemeral_0001";
const TEST_WEBHOOK_SECRET = "test_webhook_secret_ephemeral_0002";
const TEST_SIGNING_SECRET = "test_signing_secret_ephemeral_0003";

const SAMPLE_SCAN_HASH = "a".repeat(64);
const SAMPLE_LEAN_SHA256 = "b".repeat(64);

interface CapturedCreemRequest {
  method: string;
  url: string;
  apiKeyHeader: string | undefined;
  body: Record<string, unknown>;
}

const dummyExecutionContext = {
  waitUntil(_promise: Promise<unknown>): void {},
  passThroughOnException(): void {},
  props: {},
} as ExecutionContext;

function makeCreemWebhookPayload(overrides?: {
  eventId?: string;
  eventType?: string;
  creemOrderId?: string;
  creemCheckoutId?: string;
  requestId?: string;
  productId?: string;
  amountCents?: number;
  currency?: string;
  customerEmail?: string;
  cartridgeId?: string;
  authorId?: string;
  scanHash?: string;
  leanCertSha256?: string;
}): Record<string, unknown> {
  return {
    id: overrides?.eventId ?? "evt_01JTEST0001",
    eventType: overrides?.eventType ?? "checkout.completed",
    created_at: 1_765_267_200_000,
    object: {
      id: overrides?.creemCheckoutId ?? "ch_test_0001",
      request_id: overrides?.requestId ?? "req_test_0001",
      status: "completed",
      order: {
        id: overrides?.creemOrderId ?? "ord_creem_0001",
        product: overrides?.productId ?? "prod_rulegen_cert_pro",
        amount: overrides?.amountCents ?? 4999,
        currency: overrides?.currency ?? "USD",
        status: "paid",
      },
      product: {
        id: overrides?.productId ?? "prod_rulegen_cert_pro",
        price: overrides?.amountCents ?? 4999,
        currency: overrides?.currency ?? "USD",
      },
      customer: {
        id: "cust_001",
        email: overrides?.customerEmail ?? "cto@acme-ai.example",
      },
      metadata: {
        cartridge_id: overrides?.cartridgeId ?? "ai-cloud-arteries",
        author_id: overrides?.authorId ?? "rulegen-core",
        scan_hash: overrides?.scanHash ?? SAMPLE_SCAN_HASH,
        lean_cert_sha256: overrides?.leanCertSha256 ?? SAMPLE_LEAN_SHA256,
      },
    },
  };
}

async function sendSignedWebhook(
  env: Env,
  payload: Record<string, unknown>,
  secret = TEST_WEBHOOK_SECRET,
): Promise<Response> {
  const rawBody = JSON.stringify(payload);
  const sig = await signHmacSha256Hex(secret, rawBody);
  const req = new Request("https://api.rulegen.dev/v1/webhooks/creem", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "creem-signature": sig,
    },
    body: rawBody,
  });
  return worker.fetch(req, env, dummyExecutionContext);
}

async function readNodeRequestBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

describe("RuleGen Cloudflare Worker + Creem Bilateral Issuance Gateway", () => {
  let db: SqliteD1Database;
  let env: Env;
  let creemServer: Server;
  let creemBaseUrl: string;
  let capturedCreemRequests: CapturedCreemRequest[] = [];

  beforeAll(async () => {
    creemServer = createServer(async (req, res) => {
      const raw = await readNodeRequestBody(req);
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(raw) as Record<string, unknown>;
      } catch {
        // Handled below
      }

      const apiKeyHeader =
        typeof req.headers["x-api-key"] === "string"
          ? req.headers["x-api-key"]
          : undefined;

      capturedCreemRequests.push({
        method: req.method ?? "GET",
        url: req.url ?? "/",
        apiKeyHeader,
        body: parsed,
      });

      if (apiKeyHeader !== TEST_CREEM_API_KEY) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_api_key" }));
        return;
      }

      if (req.method === "POST" && req.url === "/v1/checkouts") {
        const checkoutId = `ch_live_${capturedCreemRequests.length}`;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            id: checkoutId,
            checkout_url: `https://checkout.creem.io/pay/${checkoutId}`,
            status: "pending",
            request_id: parsed.request_id,
            metadata: parsed.metadata,
          }),
        );
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    });

    await new Promise<void>((resolveListen) => {
      creemServer.listen(0, "127.0.0.1", () => resolveListen());
    });
    const addr = creemServer.address() as AddressInfo;
    creemBaseUrl = `http://127.0.0.1:${addr.port}/v1`;
  });

  afterAll(async () => {
    await new Promise<void>((resolveClose, rejectClose) => {
      creemServer.close((err) => (err ? rejectClose(err) : resolveClose()));
    });
  });

  beforeEach(async () => {
    capturedCreemRequests = [];
    db = new SqliteD1Database(":memory:");
    await db.exec(SCHEMA_SQL);
    env = {
      DB: db,
      PROTOCOL_FEE_BPS: "3000",
      CREEM_API_BASE: creemBaseUrl,
      PUBLIC_BASE_URL: "https://api.rulegen.dev",
      CREEM_API_KEY: TEST_CREEM_API_KEY,
      CREEM_WEBHOOK_SECRET: TEST_WEBHOOK_SECRET,
      RULEGEN_SIGNING_SECRET: TEST_SIGNING_SECRET,
    };
  });

  afterEach(() => {
    db.close();
  });

  describe("Health & Routing", () => {
    it("GET /health reports healthy D1 DB and 70/30 split policy; unknown route returns 404", async () => {
      const healthRes = await worker.fetch(
        new Request("https://api.rulegen.dev/health"),
        env,
        dummyExecutionContext,
      );
      expect(healthRes.status).toBe(200);
      const health = (await healthRes.json()) as Record<string, unknown>;
      expect(health.status).toBe("ok");
      expect(health.db).toBe("ok");
      expect(health.protocol_fee_bps).toBe(3000);
      expect(health.author_fee_bps).toBe(7000);
      expect(health.protocol_recipient_id).toBe(PROTOCOL_RECIPIENT_ID);

      const missingRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/does-not-exist"),
        env,
        dummyExecutionContext,
      );
      expect(missingRes.status).toBe(404);
      const missing = (await missingRes.json()) as Record<string, unknown>;
      expect(missing.error).toBe("not_found");
    });
  });

  describe("Web Crypto HMAC-SHA256 Webhook Verification", () => {
    it("accepts valid signature and rejects missing header, wrong secret, tampered body, and malformed hex with 401", async () => {
      const payload = makeCreemWebhookPayload({ creemOrderId: "ord_sig_ok" });
      const rawBody = JSON.stringify(payload);
      const validSig = await signHmacSha256Hex(TEST_WEBHOOK_SECRET, rawBody);

      expect(
        await verifyHmacSha256Hex(TEST_WEBHOOK_SECRET, rawBody, validSig),
      ).toBe(true);
      expect(
        await verifyHmacSha256Hex("wrong-secret", rawBody, validSig),
      ).toBe(false);

      // Missing header -> 401
      const noHeaderRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/webhooks/creem", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: rawBody,
        }),
        env,
        dummyExecutionContext,
      );
      expect(noHeaderRes.status).toBe(401);

      // Wrong secret -> 401
      const wrongSecretRes = await sendSignedWebhook(
        env,
        payload,
        "completely_different_secret",
      );
      expect(wrongSecretRes.status).toBe(401);

      // Tampered body (amount modified after signing!) -> 401
      const tamperedBody = rawBody.replace("4999", "9999");
      const tamperedRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/webhooks/creem", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "creem-signature": validSig,
          },
          body: tamperedBody,
        }),
        env,
        dummyExecutionContext,
      );
      expect(tamperedRes.status).toBe(401);

      // Malformed non-hex signature -> 401
      const malformedRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/webhooks/creem", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "creem-signature": "not-valid-hex-zzzz",
          },
          body: rawBody,
        }),
        env,
        dummyExecutionContext,
      );
      expect(malformedRes.status).toBe(401);

      // Valid signature -> 200
      const okRes = await sendSignedWebhook(env, payload);
      expect(okRes.status).toBe(200);
      const okJson = (await okRes.json()) as Record<string, unknown>;
      expect(okJson.ok).toBe(true);
    });
  });

  describe("Full Self-Serve Checkout -> Webhook -> Signed Cert -> Bearer Download -> Public Verify -> Tamper Detection", () => {
    it("completes end-to-end issuance against a real local HTTP Creem endpoint and detects tampering", async () => {
      // 1. Checkout hits REAL local Node HTTP server over TCP validating x-api-key & metadata
      const checkoutReq = new Request("https://api.rulegen.dev/v1/checkout", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          product_id: "prod_rulegen_cert_pro",
          request_id: "req_e2e_001",
          customer_email: "vp-eng@startup.example",
          metadata: {
            cartridge_id: "ai-cloud-arteries",
            author_id: "author-alice",
            scan_hash: SAMPLE_SCAN_HASH,
            lean_cert_sha256: SAMPLE_LEAN_SHA256,
          },
        }),
      });

      const checkoutRes = await worker.fetch(
        checkoutReq,
        env,
        dummyExecutionContext,
      );
      expect(checkoutRes.status).toBe(201);
      const checkoutJson = (await checkoutRes.json()) as {
        checkout_id: string;
        checkout_url: string;
        request_id: string;
        split_policy: { author_bps: number; protocol_bps: number };
      };
      expect(checkoutJson.checkout_id).toBe("ch_live_1");
      expect(checkoutJson.checkout_url).toBe(
        "https://checkout.creem.io/pay/ch_live_1",
      );
      expect(checkoutJson.split_policy.author_bps).toBe(7000);
      expect(checkoutJson.split_policy.protocol_bps).toBe(3000);

      // Verify exact HTTP request received by local Creem server
      expect(capturedCreemRequests).toHaveLength(1);
      const sentToCreem = capturedCreemRequests[0]!;
      expect(sentToCreem.method).toBe("POST");
      expect(sentToCreem.url).toBe("/v1/checkouts");
      expect(sentToCreem.apiKeyHeader).toBe(TEST_CREEM_API_KEY);
      expect(sentToCreem.body.product_id).toBe("prod_rulegen_cert_pro");
      expect(sentToCreem.body.request_id).toBe("req_e2e_001");
      expect(sentToCreem.body.metadata).toEqual({
        cartridge_id: "ai-cloud-arteries",
        author_id: "author-alice",
        scan_hash: SAMPLE_SCAN_HASH,
        lean_cert_sha256: SAMPLE_LEAN_SHA256,
      });

      // 2. Signed Creem checkout.completed webhook issues certificate + 70/30 split
      const webhookPayload = makeCreemWebhookPayload({
        creemOrderId: "ord_creem_e2e_001",
        creemCheckoutId: checkoutJson.checkout_id,
        requestId: checkoutJson.request_id,
        amountCents: 19900,
        cartridgeId: "ai-cloud-arteries",
        authorId: "author-alice",
      });
      const whRes = await sendSignedWebhook(env, webhookPayload);
      expect(whRes.status).toBe(200);
      const whJson = (await whRes.json()) as {
        ok: boolean;
        idempotent_replay: boolean;
        cert_id: string;
        download_token: string;
        certificate: SignedCertificateBundle;
        split: { author_cents: number; protocol_cents: number; total_cents: number };
      };
      expect(whJson.ok).toBe(true);
      expect(whJson.idempotent_replay).toBe(false);
      expect(whJson.cert_id).toMatch(/^cert_/);
      expect(whJson.download_token).toMatch(/^rg_cert_[0-9a-f]{64}$/);
      expect(whJson.split.author_cents).toBe(13930);
      expect(whJson.split.protocol_cents).toBe(5970);
      expect(whJson.split.author_cents + whJson.split.protocol_cents).toBe(19900);

      // Verify raw bearer token is NOT persisted in SQLite (only SHA-256 hash is stored)
      const storedTokenRow = db
        .rawSqlite()
        .prepare("SELECT download_token_sha256 FROM certificates WHERE cert_id = ?")
        .get(whJson.cert_id) as { download_token_sha256: string };
      expect(storedTokenRow.download_token_sha256).toBe(
        await sha256Hex(whJson.download_token),
      );
      expect(storedTokenRow.download_token_sha256).not.toBe(whJson.download_token);

      // 3. Bearer download endpoint enforces SHA-256 token verification
      const unauthGet = await worker.fetch(
        new Request(`https://api.rulegen.dev/v1/certificates/${whJson.cert_id}`),
        env,
        dummyExecutionContext,
      );
      expect(unauthGet.status).toBe(401);

      const wrongTokenGet = await worker.fetch(
        new Request(`https://api.rulegen.dev/v1/certificates/${whJson.cert_id}`, {
          headers: { authorization: "Bearer rg_cert_wrongtoken" },
        }),
        env,
        dummyExecutionContext,
      );
      expect(wrongTokenGet.status).toBe(401);

      const validGet = await worker.fetch(
        new Request(`https://api.rulegen.dev/v1/certificates/${whJson.cert_id}`, {
          headers: { authorization: `Bearer ${whJson.download_token}` },
        }),
        env,
        dummyExecutionContext,
      );
      expect(validGet.status).toBe(200);
      const downloaded = (await validGet.json()) as {
        cert_id: string;
        verified: boolean;
        certificate: SignedCertificateBundle;
      };
      expect(downloaded.verified).toBe(true);
      expect(downloaded.certificate.signature_hex).toBe(
        whJson.certificate.signature_hex,
      );

      // 4. Public verify endpoint succeeds without Authorization header
      const publicVerifyRes = await worker.fetch(
        new Request(
          `https://api.rulegen.dev/v1/certificates/${whJson.cert_id}/verify?lean_cert_sha256=${SAMPLE_LEAN_SHA256}`,
        ),
        env,
        dummyExecutionContext,
      );
      expect(publicVerifyRes.status).toBe(200);
      const publicVerify = (await publicVerifyRes.json()) as {
        valid: boolean;
        tampered: boolean;
      };
      expect(publicVerify.valid).toBe(true);
      expect(publicVerify.tampered).toBe(false);

      // 5. Tamper detection (A: offline bundle tampering, B: submitted tampered bundle, C: DB row tampering)
      const tamperedBundle: SignedCertificateBundle = {
        ...downloaded.certificate,
        payload: {
          ...downloaded.certificate.payload,
          author_id: "mallory-attacker",
        },
      };
      const offlineCheck = await verifySignedCertificate(
        TEST_SIGNING_SECRET,
        tamperedBundle,
      );
      expect(offlineCheck.valid).toBe(false);

      const submittedTamperRes = await worker.fetch(
        new Request(
          `https://api.rulegen.dev/v1/certificates/${whJson.cert_id}/verify`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ certificate: tamperedBundle }),
          },
        ),
        env,
        dummyExecutionContext,
      );
      expect(submittedTamperRes.status).toBe(200);
      const submittedTamper = (await submittedTamperRes.json()) as {
        valid: boolean;
        tampered: boolean;
      };
      expect(submittedTamper.valid).toBe(false);
      expect(submittedTamper.tampered).toBe(true);

      // Directly tamper stored payload_json in SQLite and verify GET /verify catches it!
      db.rawSqlite()
        .prepare("UPDATE certificates SET payload_json = ? WHERE cert_id = ?")
        .run(canonicalJson(tamperedBundle.payload), whJson.cert_id);

      const storedTamperRes = await worker.fetch(
        new Request(
          `https://api.rulegen.dev/v1/certificates/${whJson.cert_id}/verify`,
        ),
        env,
        dummyExecutionContext,
      );
      expect(storedTamperRes.status).toBe(200);
      const storedTamper = (await storedTamperRes.json()) as {
        valid: boolean;
        tampered: boolean;
      };
      expect(storedTamper.valid).toBe(false);
      expect(storedTamper.tampered).toBe(true);
    });
  });

  describe("Strict Webhook Replay Idempotency", () => {
    it("3x identical signed webhook deliveries produce exactly 1 order, 1 cert, and 1 pair of 70/30 ledger rows", async () => {
      const payload = makeCreemWebhookPayload({
        creemOrderId: "ord_replay_999",
        amountCents: 4999,
        authorId: "author-replay",
      });

      const r1 = await sendSignedWebhook(env, payload);
      const r2 = await sendSignedWebhook(env, payload);
      const r3 = await sendSignedWebhook(env, payload);

      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      expect(r3.status).toBe(200);

      const b1 = (await r1.json()) as {
        idempotent_replay: boolean;
        cert_id: string;
        order_id: string;
        download_token: string | null;
      };
      const b2 = (await r2.json()) as {
        idempotent_replay: boolean;
        cert_id: string;
        order_id: string;
        download_token: string | null;
      };
      const b3 = (await r3.json()) as {
        idempotent_replay: boolean;
        cert_id: string;
        order_id: string;
        download_token: string | null;
      };

      expect(b1.idempotent_replay).toBe(false);
      expect(b1.download_token).toMatch(/^rg_cert_/);
      expect(b2.idempotent_replay).toBe(true);
      expect(b2.download_token).toBeNull();
      expect(b3.idempotent_replay).toBe(true);
      expect(b3.download_token).toBeNull();
      expect(b2.cert_id).toBe(b1.cert_id);
      expect(b3.cert_id).toBe(b1.cert_id);
      expect(b2.order_id).toBe(b1.order_id);
      expect(b3.order_id).toBe(b1.order_id);

      const orderCount = (
        db.rawSqlite().prepare("SELECT COUNT(*) AS c FROM orders").get() as {
          c: number;
        }
      ).c;
      const certCount = (
        db
          .rawSqlite()
          .prepare("SELECT COUNT(*) AS c FROM certificates")
          .get() as { c: number }
      ).c;
      const ledgerCount = (
        db
          .rawSqlite()
          .prepare("SELECT COUNT(*) AS c FROM royalty_ledger")
          .get() as { c: number }
      ).c;

      expect(orderCount).toBe(1);
      expect(certCount).toBe(1);
      expect(ledgerCount).toBe(2);

      // Verify UNIQUE(order_id, recipient_id, role) constraint directly blocks duplicate SQLite inserts
      expect(() => {
        db.rawSqlite()
          .prepare(
            `INSERT INTO royalty_ledger (
              entry_id, order_id, cartridge_id, recipient_id, role, bps, amount_cents, currency, created_at
            ) VALUES ('roy_dup', ?, 'ai-cloud-arteries', 'author-replay', 'author', 7000, 3500, 'USD', '2026-12-09T00:00:00Z')`,
          )
          .run(b1.order_id);
      }).toThrow(/UNIQUE constraint failed/);
    });
  });

  describe("Multi-Author Revenue Split Conservation Across Edge Amounts", () => {
    it("preserves exact integer-cent conservation on $49.99, $199.00, $1.01, and $0.99", async () => {
      const edgeAmounts = [4999, 19900, 101, 99, 1, 0, 99_999_999];
      for (const cents of edgeAmounts) {
        const split = splitRevenueCents(cents, 3000);
        expect(split.authorFeeBps + split.protocolFeeBps).toBe(10_000);
        expect(split.authorCents + split.protocolCents).toBe(cents);
        expect(split.authorCents).toBeGreaterThanOrEqual(0);
        expect(split.protocolCents).toBeGreaterThanOrEqual(0);
      }

      // $49.99 -> author 3500, protocol 1499
      expect(splitRevenueCents(4999, 3000)).toMatchObject({
        authorCents: 3500,
        protocolCents: 1499,
      });
      // $199.00 -> author 13930, protocol 5970
      expect(splitRevenueCents(19900, 3000)).toMatchObject({
        authorCents: 13930,
        protocolCents: 5970,
      });
      // $1.01 -> author 71, protocol 30
      expect(splitRevenueCents(101, 3000)).toMatchObject({
        authorCents: 71,
        protocolCents: 30,
      });
      // $0.99 -> author 70, protocol 29
      expect(splitRevenueCents(99, 3000)).toMatchObject({
        authorCents: 70,
        protocolCents: 29,
      });

      // Deliver 4 multi-author webhooks with exact edge amounts
      const orders = [
        { id: "ord_edge_1", author: "author-alice", cartridge: "ai-cloud-arteries", cents: 4999 },
        { id: "ord_edge_2", author: "author-bob", cartridge: "us-tariff-drawback", cents: 19900 },
        { id: "ord_edge_3", author: "author-alice", cartridge: "ai-cloud-arteries", cents: 101 },
        { id: "ord_edge_4", author: "rulegen-core", cartridge: "ercot-storage-arb", cents: 99 },
      ];

      for (const ord of orders) {
        const res = await sendSignedWebhook(
          env,
          makeCreemWebhookPayload({
            creemOrderId: ord.id,
            authorId: ord.author,
            cartridgeId: ord.cartridge,
            amountCents: ord.cents,
          }),
        );
        expect(res.status).toBe(200);
      }

      const splitsRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/ledger/splits"),
        env,
        dummyExecutionContext,
      );
      expect(splitsRes.status).toBe(200);
      const ledger = (await splitsRes.json()) as {
        splits: Array<{
          recipient_id: string;
          role: string;
          balance_cents: number;
          entry_count: number;
        }>;
        totals: {
          order_count: number;
          ledger_entry_count: number;
          sum_orders_cents: number;
          sum_splits_cents: number;
          conservation_holds: boolean;
        };
      };

      const totalExpectedCents = 4999 + 19900 + 101 + 99; // 25099 cents ($250.99)
      expect(ledger.totals.order_count).toBe(4);
      expect(ledger.totals.ledger_entry_count).toBe(8);
      expect(ledger.totals.sum_orders_cents).toBe(totalExpectedCents);
      expect(ledger.totals.sum_splits_cents).toBe(totalExpectedCents);
      expect(ledger.totals.conservation_holds).toBe(true);

      const byRecipient = new Map(
        ledger.splits.map((row) => [`${row.role}:${row.recipient_id}`, row]),
      );
      expect(byRecipient.get("author:author-alice")?.balance_cents).toBe(
        3500 + 71,
      );
      expect(byRecipient.get("author:author-alice")?.entry_count).toBe(2);
      expect(byRecipient.get("author:author-bob")?.balance_cents).toBe(13930);
      expect(byRecipient.get("author:rulegen-core")?.balance_cents).toBe(70);
      expect(
        byRecipient.get(`protocol:${PROTOCOL_RECIPIENT_ID}`)?.balance_cents,
      ).toBe(1499 + 5970 + 30 + 29);

      const sumAllBalances = ledger.splits.reduce(
        (acc, row) => acc + row.balance_cents,
        0,
      );
      expect(sumAllBalances).toBe(totalExpectedCents);
    });
  });

  describe("Cartridge Manifest Verification, SHA-256 Pinning & Conflict Guards", () => {
    function makeValidManifest() {
      return {
        cartridge_id: "ai-cloud-arteries",
        author_id: "rulegen-core",
        version: "1.0.0",
        morphs: [
          {
            id: "aws_nat_to_s3_gateway_endpoint",
            vendor: "AWS",
            artery: "cloud_egress",
            tos_compliant: true,
            baseline_microusd: 45_000,
            optimized_microusd: 0,
            official_url: "https://aws.amazon.com/vpc/pricing/",
            snapshot_sha256: "1".repeat(64),
          },
          {
            id: "anthropic_sonnet_prompt_cache_5m",
            vendor: "Anthropic",
            artery: "ai_inference",
            tos_compliant: true,
            baseline_microusd: 3_000_000,
            optimized_microusd: 300_000,
            official_url: "https://www.anthropic.com/pricing",
            snapshot_sha256: "2".repeat(64),
          },
        ],
      };
    }

    it("registers valid manifest, handles idempotent re-pin, blocks hash/author conflicts, and rejects ToS/monotone/hash violations", async () => {
      const manifest = makeValidManifest();

      // 1. Register new manifest -> 201
      const regRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(manifest),
        }),
        env,
        dummyExecutionContext,
      );
      expect(regRes.status).toBe(201);
      const regJson = (await regRes.json()) as {
        verified: boolean;
        status: string;
        manifest_sha256: string;
        morph_count: number;
        attestation_signature_hex: string;
      };
      expect(regJson.verified).toBe(true);
      expect(regJson.status).toBe("registered");
      expect(regJson.morph_count).toBe(2);
      expect(regJson.manifest_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(regJson.attestation_signature_hex).toMatch(/^[0-9a-f]{64}$/);

      // 2. Idempotent re-verification with reversed morph order + expected_manifest_sha256 -> 200 already_pinned
      const rePinRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            ...manifest,
            morphs: [...manifest.morphs].reverse(),
            expected_manifest_sha256: regJson.manifest_sha256,
          }),
        }),
        env,
        dummyExecutionContext,
      );
      expect(rePinRes.status).toBe(200);
      const rePinJson = (await rePinRes.json()) as { status: string };
      expect(rePinJson.status).toBe("already_pinned");

      // 3. Wrong expected_manifest_sha256 -> 422
      const wrongHashRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            ...manifest,
            expected_manifest_sha256: "f".repeat(64),
          }),
        }),
        env,
        dummyExecutionContext,
      );
      expect(wrongHashRes.status).toBe(422);

      // 4. Same cartridge_id & version with mutated content -> 409 Conflict
      const mutatedSameVersion = makeValidManifest();
      mutatedSameVersion.morphs[0]!.baseline_microusd = 50_000;
      const conflictHashRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(mutatedSameVersion),
        }),
        env,
        dummyExecutionContext,
      );
      expect(conflictHashRes.status).toBe(409);

      // 5. Author hijacking attempt (different author_id for same cartridge_id) -> 409 Conflict
      const hijackRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            ...makeValidManifest(),
            author_id: "hijacker-eve",
            version: "2.0.0",
          }),
        }),
        env,
        dummyExecutionContext,
      );
      expect(hijackRes.status).toBe(409);

      // 6. Same author upgrades to v1.1.0 -> 200 updated
      const upgradeRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            ...mutatedSameVersion,
            version: "1.1.0",
          }),
        }),
        env,
        dummyExecutionContext,
      );
      expect(upgradeRes.status).toBe(200);
      const upgradeJson = (await upgradeRes.json()) as { status: string; version: string };
      expect(upgradeJson.status).toBe("updated");
      expect(upgradeJson.version).toBe("1.1.0");

      // 7. Rejects ToS non-compliant morph -> 422
      const badTos = makeValidManifest();
      (badTos.morphs[0] as unknown as { tos_compliant: boolean }).tos_compliant = false;
      const badTosRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ ...badTos, cartridge_id: "bad-tos-pack" }),
        }),
        env,
        dummyExecutionContext,
      );
      expect(badTosRes.status).toBe(422);

      // 8. Rejects cost-increasing morph (optimized > baseline) -> 422
      const badCost = makeValidManifest();
      badCost.morphs[0]!.optimized_microusd = 99_999;
      const badCostRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ ...badCost, cartridge_id: "bad-cost-pack" }),
        }),
        env,
        dummyExecutionContext,
      );
      expect(badCostRes.status).toBe(422);

      // 9. Rejects duplicate morph ids inside manifest -> 422
      const dupMorphs = makeValidManifest();
      dupMorphs.morphs.push({ ...dupMorphs.morphs[0]! });
      const dupMorphRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/cartridges/verify-manifest", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ ...dupMorphs, cartridge_id: "dup-morph-pack" }),
        }),
        env,
        dummyExecutionContext,
      );
      expect(dupMorphRes.status).toBe(422);
    });
  });

  describe("Fail-Closed Security, Filtered Splits & Non-Checkout Events", () => {
    it("fails closed when secrets are missing, ignores non-checkout events, and never leaks CREEM_API_KEY on upstream errors", async () => {
      // Missing signing secret -> 500 fail closed
      const noSecretEnv: Env = { ...env, RULEGEN_SIGNING_SECRET: "" };
      const failClosedRes = await sendSignedWebhook(
        noSecretEnv,
        makeCreemWebhookPayload({ creemOrderId: "ord_nosecret" }),
      );
      expect(failClosedRes.status).toBe(500);

      // Upstream Creem rejects bad API key -> 502 without leaking secret
      const badKeyEnv: Env = { ...env, CREEM_API_KEY: "wrong_upstream_key" };
      const badCheckoutRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/checkout", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            product_id: "prod_rulegen_cert_pro",
            metadata: {
              cartridge_id: "ai-cloud-arteries",
              author_id: "rulegen-core",
              scan_hash: SAMPLE_SCAN_HASH,
              lean_cert_sha256: SAMPLE_LEAN_SHA256,
            },
          }),
        }),
        badKeyEnv,
        dummyExecutionContext,
      );
      expect(badCheckoutRes.status).toBe(502);
      const errText = await badCheckoutRes.text();
      expect(errText).not.toContain("wrong_upstream_key");

      // Non-checkout.completed signed event -> 200 ignored, zero DB writes
      const ignoredRes = await sendSignedWebhook(
        env,
        makeCreemWebhookPayload({
          eventType: "subscription.active",
          creemOrderId: "ord_ignored",
        }),
      );
      expect(ignoredRes.status).toBe(200);
      const ignoredJson = (await ignoredRes.json()) as {
        ok: boolean;
        ignored: boolean;
        event_type: string;
      };
      expect(ignoredJson.ok).toBe(true);
      expect(ignoredJson.ignored).toBe(true);
      expect(ignoredJson.event_type).toBe("subscription.active");

      const splitsRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/ledger/splits?author_id=author-nobody"),
        env,
        dummyExecutionContext,
      );
      expect(splitsRes.status).toBe(200);
      const splitsJson = (await splitsRes.json()) as {
        splits: unknown[];
        totals: { order_count: number; conservation_holds: boolean };
      };
      expect(splitsJson.splits).toHaveLength(0);
      expect(splitsJson.totals.order_count).toBe(0);
      expect(splitsJson.totals.conservation_holds).toBe(true);

      // Wrong HTTP method -> 405
      const badMethodRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/checkout", { method: "GET" }),
        env,
        dummyExecutionContext,
      );
      expect(badMethodRes.status).toBe(405);
    });
  });

  describe("Zero-Install Edge GitHub Repo Scanner (POST /v1/scan-github)", () => {
    it("rejects malformed repo slugs and scans mocked public repo files accurately", async () => {
      const badRes = await worker.fetch(
        new Request("https://api.rulegen.dev/v1/scan-github", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ repo: "http://169.254.169.254/latest/meta-data" }),
        }),
        env,
        dummyExecutionContext,
      );
      expect(badRes.status).toBe(400);

      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL) => {
        const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (u === "https://api.github.com/repos/acme/ai-stack") {
          return new Response(
            JSON.stringify({
              full_name: "acme/ai-stack",
              default_branch: "main",
              stargazers_count: 1337,
              html_url: "https://github.com/acme/ai-stack",
              language: "Python",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (u.startsWith("https://api.github.com/repos/acme/ai-stack/git/trees/main")) {
          return new Response(
            JSON.stringify({
              tree: [
                { path: "infra/network.tf", type: "blob", size: 220 },
                { path: "src/llm_client.py", type: "blob", size: 320 },
                { path: "README.md", type: "blob", size: 100 },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (u.endsWith("/infra/network.tf")) {
          return new Response('resource "aws_nat_gateway" "main" {}\n', { status: 200 });
        }
        if (u.endsWith("/src/llm_client.py")) {
          return new Response(
            'client = Anthropic()\nsystem_prompt = f"Now: {datetime.now()}"\nmax_ctx = 250_000\n',
            { status: 200 },
          );
        }
        return new Response("not found", { status: 404 });
      }) as typeof fetch;

      try {
        const scanRes = await worker.fetch(
          new Request("https://api.rulegen.dev/v1/scan-github", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ repo: "https://github.com/acme/ai-stack" }),
          }),
          env,
          dummyExecutionContext,
        );
        expect(scanRes.status).toBe(200);
        const body = (await scanRes.json()) as {
          repo: string;
          files_inspected: number;
          findings_count: number;
          alper_glue_needed: boolean;
          matched_morphs: string[];
          findings: Array<{ pattern_id: string }>;
          share_url: string;
        };
        expect(body.repo).toBe("acme/ai-stack");
        expect(body.files_inspected).toBe(2);
        expect(body.findings_count).toBeGreaterThanOrEqual(4);
        expect(body.alper_glue_needed).toBe(true);
        const pids = new Set(body.findings.map((f) => f.pattern_id));
        expect(pids.has("aws_nat_gateway_egress")).toBe(true);
        expect(pids.has("anthropic_missing_prompt_cache")).toBe(true);
        expect(pids.has("long_context_200k_cliff_risk")).toBe(true);
        expect(pids.has("volatile_prefix_cache_buster")).toBe(true);
        expect(body.share_url).toBe("https://rulegen.fastmesh.dev/?repo=acme%2Fai-stack");
      } finally {
        globalThis.fetch = origFetch;
      }
    });
  });
});
