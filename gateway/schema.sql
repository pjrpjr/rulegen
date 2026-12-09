-- RuleGen D1 SQLite Schema
-- Enforces strict double-entry idempotency, integer-cent conservation, and SHA-256 cartridge pinning.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS cartridge_registry (
  cartridge_id TEXT PRIMARY KEY,
  author_id TEXT NOT NULL,
  version TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  morph_count INTEGER NOT NULL CHECK (morph_count >= 1),
  manifest_json TEXT NOT NULL,
  tos_all_compliant INTEGER NOT NULL CHECK (tos_all_compliant = 1),
  registered_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  order_id TEXT PRIMARY KEY,
  creem_order_id TEXT NOT NULL UNIQUE,
  creem_checkout_id TEXT,
  request_id TEXT,
  product_id TEXT NOT NULL,
  cartridge_id TEXT NOT NULL,
  author_id TEXT NOT NULL,
  buyer_email_sha256 TEXT,
  scan_hash TEXT NOT NULL,
  lean_cert_sha256 TEXT NOT NULL,
  currency TEXT NOT NULL DEFAULT 'USD',
  gross_amount_cents INTEGER NOT NULL CHECK (gross_amount_cents >= 0),
  protocol_fee_bps INTEGER NOT NULL CHECK (protocol_fee_bps >= 0 AND protocol_fee_bps <= 10000),
  author_share_cents INTEGER NOT NULL CHECK (author_share_cents >= 0),
  protocol_share_cents INTEGER NOT NULL CHECK (protocol_share_cents >= 0),
  status TEXT NOT NULL CHECK (status IN ('pending', 'completed', 'refunded')),
  created_at TEXT NOT NULL,
  completed_at TEXT,
  CHECK (author_share_cents + protocol_share_cents = gross_amount_cents)
);

CREATE TABLE IF NOT EXISTS certificates (
  cert_id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL UNIQUE REFERENCES orders(order_id),
  cartridge_id TEXT NOT NULL,
  author_id TEXT NOT NULL,
  scan_hash TEXT NOT NULL,
  lean_cert_sha256 TEXT NOT NULL,
  download_token_sha256 TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  signature_hex TEXT NOT NULL,
  issued_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS royalty_ledger (
  entry_id TEXT PRIMARY KEY,
  order_id TEXT NOT NULL REFERENCES orders(order_id),
  cartridge_id TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('author', 'protocol')),
  bps INTEGER NOT NULL CHECK (bps >= 0 AND bps <= 10000),
  amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  created_at TEXT NOT NULL,
  UNIQUE(order_id, recipient_id, role)
);

CREATE INDEX IF NOT EXISTS idx_orders_cartridge_id ON orders(cartridge_id);
CREATE INDEX IF NOT EXISTS idx_orders_author_id ON orders(author_id);
CREATE INDEX IF NOT EXISTS idx_certificates_cartridge_id ON certificates(cartridge_id);
CREATE INDEX IF NOT EXISTS idx_royalty_ledger_recipient ON royalty_ledger(recipient_id, role);
CREATE INDEX IF NOT EXISTS idx_royalty_ledger_order ON royalty_ledger(order_id);
