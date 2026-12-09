-- D1 schema for NerdMail v3 metadata (objects, certificates, grants, outbound queue, published DKIM)

CREATE TABLE IF NOT EXISTS objects (
  ns TEXT NOT NULL,
  id TEXT NOT NULL,
  key TEXT NOT NULL,
  size_class INTEGER NOT NULL,
  s_created INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (ns, id)
);

CREATE INDEX IF NOT EXISTS idx_objects_ns_order ON objects (ns, s_created, id);

CREATE TABLE IF NOT EXISTS certs (
  cert_hash TEXT PRIMARY KEY,
  cert_id TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL,
  cert_bytes BLOB NOT NULL,
  signature BLOB NOT NULL,
  start_slot INTEGER NOT NULL,
  not_after_slot INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  parent_hex TEXT NOT NULL,
  grant_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_certs_active ON certs (revoked, start_slot, not_after_slot);

CREATE TABLE IF NOT EXISTS grants (
  grant_hash TEXT PRIMARY KEY,
  grant_bytes BLOB NOT NULL,
  signature BLOB NOT NULL,
  issuer_hex TEXT NOT NULL,
  not_after_slot INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS outbound_queue (
  id TEXT PRIMARY KEY,
  object_key TEXT NOT NULL,
  mail_from TEXT NOT NULL,
  rcpt_to_json TEXT NOT NULL,
  cert_id_hex TEXT NOT NULL,
  hold_until_unix INTEGER NOT NULL,
  created_at_unix INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbound_due ON outbound_queue (hold_until_unix);

CREATE TABLE IF NOT EXISTS dkim_published (
  gen INTEGER NOT NULL,
  sel TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  PRIMARY KEY (gen, sel)
);
