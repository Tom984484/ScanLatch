-- ScanLatch v1.0 initial schema (D1 / SQLite)
-- Every table carries `origin`; every repository query filters or inserts it.
-- Apply with: wrangler d1 migrations apply <DB> --remote

CREATE TABLE IF NOT EXISTS __scanlatch_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS __scanlatch_challenges (
  origin TEXT NOT NULL,
  sid TEXT NOT NULL,
  bind_hash TEXT NOT NULL,
  verify_code TEXT NOT NULL,
  status TEXT NOT NULL,
  client_ip TEXT NOT NULL,
  client_geo TEXT NOT NULL DEFAULT '',
  client_ua TEXT NOT NULL DEFAULT '',
  approved_role TEXT,
  approved_device_id TEXT,
  approved_grant_version INTEGER,
  approved_grant_exp INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (origin, sid)
);
CREATE INDEX IF NOT EXISTS idx_sl_ch_exp ON __scanlatch_challenges (origin, expires_at);
CREATE INDEX IF NOT EXISTS idx_sl_ch_ip ON __scanlatch_challenges (origin, client_ip, expires_at);

CREATE TABLE IF NOT EXISTS __scanlatch_requests (
  origin TEXT NOT NULL,
  device_id TEXT NOT NULL,
  device_pubkey TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  remark TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  client_ip TEXT NOT NULL,
  decided_by_kid TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (origin, device_id)
);
CREATE INDEX IF NOT EXISTS idx_sl_req_status ON __scanlatch_requests (origin, status, updated_at);

CREATE TABLE IF NOT EXISTS __scanlatch_grants (
  origin TEXT NOT NULL,
  device_id TEXT NOT NULL,
  device_pubkey TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  remark TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  grant_version INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER,
  granted_by_kid TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (origin, device_id)
);

CREATE TABLE IF NOT EXISTS __scanlatch_sessions (
  origin TEXT NOT NULL,
  session_id TEXT NOT NULL,
  role TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  grant_version INTEGER NOT NULL DEFAULT 0,
  admin_keys_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  client_ip TEXT NOT NULL,
  client_ua TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (origin, session_id)
);
CREATE INDEX IF NOT EXISTS idx_sl_sess_actor ON __scanlatch_sessions (origin, actor_id);
CREATE INDEX IF NOT EXISTS idx_sl_sess_exp ON __scanlatch_sessions (origin, expires_at);

CREATE TABLE IF NOT EXISTS __scanlatch_nonces (
  origin TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (origin, nonce)
);
CREATE INDEX IF NOT EXISTS idx_sl_nonce_exp ON __scanlatch_nonces (origin, expires_at);

CREATE TABLE IF NOT EXISTS __scanlatch_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  origin TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  target_id TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  client_ip TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sl_audit_ts ON __scanlatch_audit (origin, created_at);

-- 8. /__scanlatch/apply 每 IP 10 分钟限流账本（独立于审计日志：清空审计不会重置限流）
CREATE TABLE IF NOT EXISTS __scanlatch_apply_rate (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  origin TEXT NOT NULL,
  client_ip TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sl_apply_rate ON __scanlatch_apply_rate (origin, client_ip, created_at);

INSERT OR IGNORE INTO __scanlatch_meta (key, value) VALUES ('schema_version', '1');
