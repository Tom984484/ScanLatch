-- ScanLatch v2.0 policy templates (D1 / SQLite)
--
-- IDEMPOTENT DDL ONLY. This file is safe to re-run and may be applied with
--   wrangler d1 migrations apply <DB> --remote
-- Column additions on pre-existing tables (__scanlatch_grants.policy_id,
-- __scanlatch_sessions.last_seen_at) are NOT possible here because SQLite has
-- no conditional ADD COLUMN; they are applied at runtime by ensureSchema()
-- after a PRAGMA table_info() check.
-- The idx_sl_grants_policy index is likewise created by ensureSchema() only
-- after policy_id exists, so this file stays safe to run on a v1.0.0 database.
--
-- Every table carries `origin` as the leading primary-key column so multiple
-- sites can share one D1 database without seeing each other's rows.

CREATE TABLE IF NOT EXISTS __scanlatch_policies (
  origin TEXT NOT NULL,
  policy_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  allow_paths_json TEXT NOT NULL,
  deny_paths_json TEXT NOT NULL,
  methods_json TEXT NOT NULL DEFAULT '["*"]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (origin, policy_id)
);
