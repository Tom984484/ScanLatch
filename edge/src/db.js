/**
 * D1 data-access layer.
 *
 * Every SQL statement in this file either inserts `origin` explicitly or
 * carries `origin = ?` in its WHERE clause. Routes never touch raw D1.
 * Cross-table state transitions are expressed as a single D1 batch().
 */

import { ConfigError, DbUnavailableError } from "./config.js";
import { auditCategoryPredicate } from "./protocol.js";

/**
 * Idempotent schema bootstrap for zero-CLI deployments (Cloudflare dashboard
 * "paste and deploy"). Every statement is CREATE ... IF NOT EXISTS, so running
 * it against an already-migrated database is a no-op. The promise is cached
 * per D1 binding object, i.e. schema setup runs at most once per Worker
 * isolate.
 */
export const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS __scanlatch_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS __scanlatch_challenges (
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
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sl_ch_exp ON __scanlatch_challenges (origin, expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_sl_ch_ip ON __scanlatch_challenges (origin, client_ip, expires_at)`,
  `CREATE TABLE IF NOT EXISTS __scanlatch_requests (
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
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sl_req_status ON __scanlatch_requests (origin, status, updated_at)`,
  `CREATE TABLE IF NOT EXISTS __scanlatch_grants (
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
    policy_id TEXT,
    PRIMARY KEY (origin, device_id)
  )`,
  `CREATE TABLE IF NOT EXISTS __scanlatch_sessions (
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
    last_seen_at INTEGER,
    PRIMARY KEY (origin, session_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sl_sess_actor ON __scanlatch_sessions (origin, actor_id)`,
  `CREATE INDEX IF NOT EXISTS idx_sl_sess_exp ON __scanlatch_sessions (origin, expires_at)`,
  `CREATE TABLE IF NOT EXISTS __scanlatch_nonces (
    origin TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (origin, nonce)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sl_nonce_exp ON __scanlatch_nonces (origin, expires_at)`,
  `CREATE TABLE IF NOT EXISTS __scanlatch_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    origin TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    target_id TEXT NOT NULL DEFAULT '',
    detail_json TEXT NOT NULL DEFAULT '{}',
    client_ip TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sl_audit_ts ON __scanlatch_audit (origin, created_at)`,
  // Dedicated /__scanlatch/apply per-IP rate-limit ledger. Kept separate from
  // __scanlatch_audit so that audit deletion (admin_audit_delete, incl.
  // clear_all) can never reset the 10-minute apply throttle.
  `CREATE TABLE IF NOT EXISTS __scanlatch_apply_rate (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    origin TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sl_apply_rate ON __scanlatch_apply_rate (origin, client_ip, created_at)`,
  `CREATE TABLE IF NOT EXISTS __scanlatch_policies (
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
  )`,
  `INSERT OR IGNORE INTO __scanlatch_meta (key, value) VALUES ('schema_version', '1')`,
];

/**
 * Statements that MUST run only after the legacy-column check: the grants
 * policy index references a column that v1.0.0 databases only gain through
 * the conditional ALTER below (SQLite has no ADD COLUMN IF NOT EXISTS).
 */
export const POST_ALTER_SCHEMA_STATEMENTS = [
  `CREATE INDEX IF NOT EXISTS idx_sl_grants_policy ON __scanlatch_grants (origin, policy_id)`,
];

/** Written only after every DDL/ALTER/INDEX statement in ensureSchema succeeded. */
const SCHEMA_VERSION_2_STATEMENT =
  `INSERT INTO __scanlatch_meta (key, value) VALUES ('schema_version', '2')
   ON CONFLICT(key) DO UPDATE SET value = '2'`;

const SCHEMA_PROMISES = new WeakMap();

async function columnNames(db, table) {
  const result = await db.prepare(`PRAGMA table_info(${table})`).all();
  const rows = Array.isArray(result?.results) ? result.results : Array.isArray(result) ? result : [];
  return new Set(rows.map((row) => String(row?.name ?? "")));
}

/**
 * Add one legacy column. Two Isolate cold starts can both observe the column
 * missing and race to ALTER; SQLite's "duplicate column name" error is the
 * normal loser signal. Re-read PRAGMA to confirm the winner's column exists.
 */
async function addColumnIfMissing(db, table, column, sql) {
  const before = await columnNames(db, table);
  if (before.has(column)) return;
  try {
    await db.prepare(sql).run();
  } catch (error) {
    const message = String(error?.message ?? error ?? "");
    if (!/duplicate column name/i.test(message)) throw error;
    const after = await columnNames(db, table);
    if (!after.has(column)) throw error;
  }
}

/**
 * Idempotent schema bootstrap + v1 -> v2 column migration.
 *
 * - a cold Isolate first reads __scanlatch_meta.schema_version; '2' is a
 *   read-only fast path (no repeated DDL writes);
 * - otherwise CREATE TABLE/INDEX IF NOT EXISTS runs in one batch, each ALTER
 *   is issued separately with duplicate-column tolerance, and the grants
 *   index + schema_version='2' are committed in one final batch;
 * - the promise is cached per D1 binding so a cold isolate runs this once,
 *   never once per request. On failure the cache is cleared and a Fail-Closed
 *   ConfigError("schema_migration_failed") is thrown.
 */
export function ensureSchema(db) {
  if (!db || typeof db.prepare !== "function" || typeof db.batch !== "function") {
    return Promise.reject(new ConfigError("schema_migration_failed"));
  }
  const cached = SCHEMA_PROMISES.get(db);
  if (cached) return cached;
  const task = (async () => {
    // Fast path: a completed v2 database needs no DDL writes at all.
    let versionRow = null;
    try {
      versionRow = await db.prepare(
        "SELECT value FROM __scanlatch_meta WHERE key = 'schema_version'",
      ).first();
    } catch {
      // Fresh DB (meta table not created yet): fall through to bootstrap.
      versionRow = null;
    }
    if (versionRow && String(versionRow.value ?? "") === "2") return;

    await db.batch(SCHEMA_STATEMENTS.map((sql) => db.prepare(sql)));

    await addColumnIfMissing(
      db,
      "__scanlatch_grants",
      "policy_id",
      "ALTER TABLE __scanlatch_grants ADD COLUMN policy_id TEXT",
    );
    await addColumnIfMissing(
      db,
      "__scanlatch_sessions",
      "last_seen_at",
      "ALTER TABLE __scanlatch_sessions ADD COLUMN last_seen_at INTEGER",
    );
    const followUps = [...POST_ALTER_SCHEMA_STATEMENTS, SCHEMA_VERSION_2_STATEMENT];
    await db.batch(followUps.map((sql) => db.prepare(sql)));
  })().catch((error) => {
    // A failed migration must never poison later requests in this isolate.
    if (SCHEMA_PROMISES.get(db) === task) SCHEMA_PROMISES.delete(db);
    if (error instanceof ConfigError) throw error;
    throw new ConfigError("schema_migration_failed");
  });
  SCHEMA_PROMISES.set(db, task);
  return task;
}

export class UniqueConstraintError extends Error {
  constructor() {
    super("replay_detected");
    this.name = "UniqueConstraintError";
  }
}

export function changesOf(result) {
  if (!result) return 0;
  const value = result.meta?.changes ?? result.changes ?? 0;
  return Number(value) || 0;
}

function stmt(db, sql, ...params) {
  return db.prepare(sql).bind(...params);
}

function isNonceUniqueError(error) {
  const message = String(error?.message ?? error ?? "");
  return /unique/i.test(message) && /nonce/i.test(message);
}

async function dbCall(work) {
  try {
    return await work();
  } catch (error) {
    if (isNonceUniqueError(error)) throw new UniqueConstraintError();
    throw new DbUnavailableError();
  }
}

function sliceLimit(value, fallback = 50) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1) return fallback;
  return Math.min(n, 200);
}

export function createRepository(rawDb, origin) {
  const db = rawDb;

  async function first(sql, ...params) {
    return dbCall(() => db.prepare(sql).bind(...params).first());
  }
  async function all(sql, ...params) {
    const result = await dbCall(() => db.prepare(sql).bind(...params).all());
    return Array.isArray(result?.results) ? result.results : [];
  }
  async function batch(statements) {
    return dbCall(() => db.batch(statements));
  }

  return {
    origin,

    /* ------------------------- challenges / browser ------------------------- */

    /**
     * Atomic per-IP limits: the INSERT only happens when both the live pending
     * challenge cap and the per-minute issue rate still have room. A result of
     * 0 changed rows means "rate limited" (routes maps this to 429).
     */
    createChallenge(record) {
      const s1 = stmt(
        db,
        `INSERT INTO __scanlatch_challenges
          (origin, sid, bind_hash, verify_code, status, client_ip, client_geo, client_ua,
           approved_role, approved_device_id, approved_grant_version, approved_grant_exp,
           created_at, expires_at)
         SELECT ?, ?, ?, ?, 'pending', ?, ?, ?, NULL, NULL, NULL, NULL, ?, ?
         WHERE (SELECT COUNT(*) FROM __scanlatch_challenges
                WHERE origin = ? AND client_ip = ? AND status = 'pending' AND expires_at > ?) < ?
           AND (SELECT COUNT(*) FROM __scanlatch_challenges
                WHERE origin = ? AND client_ip = ? AND created_at > ?) < ?`,
        origin, record.sid, record.bindHash, record.verifyCode, record.clientIp,
        record.clientGeo, record.clientUa, record.createdAt, record.expiresAt,
        origin, record.clientIp, record.createdAt, record.maxActivePerIp,
        origin, record.clientIp, record.rateSince, record.maxIssuesPerMinute,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'challenge_issued', 'browser', ?, ?, ?, ?
         WHERE EXISTS (SELECT 1 FROM __scanlatch_challenges WHERE origin = ? AND sid = ?)`,
        origin, record.sid, JSON.stringify({ expires_at: record.expiresAt }), record.clientIp, record.createdAt,
        origin, record.sid,
      );
      return batch([s1, s2]);
    },

    getChallenge(sid) {
      return first(
        `SELECT * FROM __scanlatch_challenges WHERE origin = ? AND sid = ?`,
        origin, sid,
      );
    },

    finalizePoll(params) {
      const s1 = stmt(
        db,
        `UPDATE __scanlatch_challenges
         SET status = 'consumed'
         WHERE origin = ? AND sid = ? AND status = 'approved'
           AND expires_at > ? AND bind_hash = ?`,
        origin, params.sid, params.now, params.bindHash,
      );
      const s2 = stmt(
        db,
        `INSERT OR IGNORE INTO __scanlatch_sessions
          (origin, session_id, role, actor_id, grant_version, admin_keys_hash,
           expires_at, revoked_at, created_at, client_ip, client_ua)
         SELECT ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_challenges
           WHERE origin = ? AND sid = ? AND status = 'consumed'
         )`,
        origin, params.sessionId, params.role, params.actorId, params.grantVersion,
        params.adminKeysHash, params.expiresAt, params.now, params.clientIp, params.clientUa,
        origin, params.sid,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'session_issued', ?, ?, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_sessions WHERE origin = ? AND session_id = ?
         ) AND NOT EXISTS (
           SELECT 1 FROM __scanlatch_audit
           WHERE origin = ? AND event_type = 'session_issued' AND target_id = ?
         )`,
        origin, params.actorId, params.sessionHandle, JSON.stringify({ role: params.role }),
        params.clientIp, params.now, origin, params.sessionId, origin, params.sessionHandle,
      );
      return batch([s1, s2, s3]);
    },

    getSession(sessionId) {
      return first(
        `SELECT * FROM __scanlatch_sessions WHERE origin = ? AND session_id = ?`,
        origin, sessionId,
      );
    },

    revokeSession(params) {
      const s1 = stmt(
        db,
        `UPDATE __scanlatch_sessions SET revoked_at = ?
         WHERE origin = ? AND session_id = ? AND revoked_at IS NULL`,
        params.now, origin, params.sessionId,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'session_revoked', ?, ?, ?, ?, ?
         WHERE changes() = 1`,
        origin, params.actorId, params.sessionHandle, JSON.stringify({ reason: "logout" }),
        params.clientIp, params.now,
      );
      return batch([s1, s2]);
    },

    /**
     * Member-initiated leave, handled in one D1 batch:
     *   - active, UNEXPIRED grant -> grant revoked (version + 1), request revoked
     *                       and every live member session revoked; audit `member_left`.
     *   - pending request-> request revoked; audit `member_apply_withdrawn`.
     * An expired active grant is neither: it has no live authorisation, so a
     * re-application that is pending withdraws via member_apply_withdrawn
     * (and an expired grant without a pending request changes nothing).
     * The audit detail carries the signed device fingerprint, the stored remark
     * and the prior status. The nonce is consumed in the same batch.
     */
    memberLeave(params) {
      const sAuditLeave = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'member_left', ?, ?,
                json_object('fingerprint', ?, 'remark', COALESCE(g.remark, ''), 'prior_status', 'active'),
                ?, ?
         FROM __scanlatch_grants g
         WHERE g.origin = ? AND g.device_id = ? AND g.status = 'active'
           AND (g.expires_at IS NULL OR g.expires_at > ?)`,
        origin, params.deviceId, params.deviceId, params.fingerprint, params.clientIp, params.now,
        origin, params.deviceId, params.now,
      );
      const sGrant = stmt(
        db,
        `UPDATE __scanlatch_grants
         SET status = 'revoked', grant_version = grant_version + 1, updated_at = ?
         WHERE origin = ? AND device_id = ? AND status = 'active'
           AND (expires_at IS NULL OR expires_at > ?) AND changes() = 1`,
        params.now, origin, params.deviceId, params.now,
      );
      // Any live browser session of the leaving member dies immediately. Safe
      // to run unconditionally: a pending-only device cannot hold a valid one.
      const sSessions = stmt(
        db,
        `UPDATE __scanlatch_sessions SET revoked_at = ?
         WHERE origin = ? AND actor_id = ? AND role = 'member' AND revoked_at IS NULL`,
        params.now, origin, params.deviceId,
      );
      // Active path: keep the approved request row in sync (revoked) so the
      // member can re-apply later. Gated on the member_left audit row created
      // above, which only exists when an active grant was found.
      const sRequestFromActive = stmt(
        db,
        `UPDATE __scanlatch_requests
         SET status = 'revoked', updated_at = ?
         WHERE origin = ? AND device_id = ? AND status IN ('approved', 'pending')
           AND EXISTS (
             SELECT 1 FROM __scanlatch_audit a
             WHERE a.origin = ? AND a.event_type = 'member_left' AND a.target_id = ?
               AND a.created_at = ? AND a.actor_id = ?
           )`,
        params.now, origin, params.deviceId, origin, params.deviceId, params.now, params.deviceId,
      );
      const sAuditWithdraw = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'member_apply_withdrawn', ?, ?,
                json_object('fingerprint', ?, 'remark', COALESCE(r.remark, ''), 'prior_status', 'pending'),
                ?, ?
         FROM __scanlatch_requests r
         WHERE r.origin = ? AND r.device_id = ? AND r.status = 'pending'`,
        origin, params.deviceId, params.deviceId, params.fingerprint, params.clientIp, params.now,
        origin, params.deviceId,
      );
      const sRequestPending = stmt(
        db,
        `UPDATE __scanlatch_requests
         SET status = 'revoked', updated_at = ?
         WHERE origin = ? AND device_id = ? AND status = 'pending' AND changes() = 1`,
        params.now, origin, params.deviceId,
      );
      const sNonce = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([sAuditLeave, sGrant, sSessions, sRequestFromActive, sAuditWithdraw, sRequestPending, sNonce]);
    },

    /* -------------------------- devices / grants ---------------------------- */

    getGrant(deviceId) {
      return first(
        `SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?`,
        origin, deviceId,
      );
    },

    getRequest(deviceId) {
      return first(
        `SELECT * FROM __scanlatch_requests WHERE origin = ? AND device_id = ?`,
        origin, deviceId,
      );
    },

    approveLogin(params) {
      const s1 = stmt(
        db,
        `UPDATE __scanlatch_challenges
         SET status = 'approved', approved_role = ?, approved_device_id = ?,
             approved_grant_version = ?, approved_grant_exp = ?
         WHERE origin = ? AND sid = ? AND status = 'pending'
           AND verify_code = ? AND expires_at > ?`,
        params.role, params.actorId, params.grantVersion, params.grantExp,
        origin, params.sid, params.verifyCode, params.now,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'approval_submitted', ?, ?, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_challenges
           WHERE origin = ? AND sid = ? AND status = 'approved'
             AND approved_role = ? AND approved_device_id = ? AND approved_grant_version IS ?
         )`,
        origin, params.actorId, params.sid, JSON.stringify({ role: params.role }),
        params.clientIp, params.now, origin, params.sid, params.role, params.actorId, params.grantVersion,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, s2, s3]);
    },

    nonceExists(nonce) {
      return first(
        `SELECT 1 AS found FROM __scanlatch_nonces WHERE origin = ? AND nonce = ?`,
        origin, nonce,
      ).then((row) => Boolean(row));
    },

    consumeNonce(nonce, expiresAt) {
      return batch([
        stmt(db, `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`, origin, nonce, expiresAt),
      ]);
    },

    countPendingRequests() {
      return first(
        `SELECT COUNT(*) AS c FROM __scanlatch_requests WHERE origin = ? AND status = 'pending'`,
        origin,
      ).then((row) => Number(row?.c ?? 0));
    },

    countRecentAppliesByIp(clientIp, since) {
      return first(
        `SELECT COUNT(*) AS c FROM __scanlatch_apply_rate
         WHERE origin = ? AND client_ip = ? AND created_at > ?`,
        origin, clientIp, since,
      ).then((row) => Number(row?.c ?? 0));
    },

    applyAccess(params) {
      const s1 = stmt(
        db,
        `INSERT INTO __scanlatch_requests
          (origin, device_id, device_pubkey, fingerprint, remark, status, client_ip,
           decided_by_kid, created_at, updated_at)
         SELECT ?, ?, ?, ?, ?, 'pending', ?, NULL, ?, ?
         WHERE (
           (SELECT COUNT(*) FROM __scanlatch_apply_rate a
            WHERE a.origin = ? AND a.client_ip = ? AND a.created_at > ?) < ?
           AND (
             EXISTS (SELECT 1 FROM __scanlatch_requests r
                     WHERE r.origin = ? AND r.device_id = ? AND r.status = 'pending')
             OR EXISTS (SELECT 1 FROM __scanlatch_grants g
                        WHERE g.origin = ? AND g.device_id = ? AND g.status = 'active'
                          AND (g.expires_at IS NULL OR g.expires_at > ?))
             OR (SELECT COUNT(*) FROM __scanlatch_requests q
                 WHERE q.origin = ? AND q.status = 'pending') < ?
           )
         )
         ON CONFLICT(origin, device_id) DO UPDATE SET
           device_pubkey = excluded.device_pubkey,
           fingerprint = excluded.fingerprint,
           remark = CASE
             WHEN __scanlatch_requests.status IN ('pending', 'rejected', 'revoked') THEN excluded.remark
             WHEN __scanlatch_requests.status = 'approved'
                  AND NOT EXISTS (SELECT 1 FROM __scanlatch_grants g2
                                  WHERE g2.origin = excluded.origin
                                    AND g2.device_id = excluded.device_id
                                    AND g2.status = 'active'
                                    AND (g2.expires_at IS NULL OR g2.expires_at > ?))
               THEN excluded.remark
             ELSE __scanlatch_requests.remark
           END,
           status = CASE
             WHEN __scanlatch_requests.status IN ('rejected', 'revoked') THEN 'pending'
             WHEN __scanlatch_requests.status = 'approved'
                  AND NOT EXISTS (SELECT 1 FROM __scanlatch_grants g2
                                  WHERE g2.origin = excluded.origin
                                    AND g2.device_id = excluded.device_id
                                    AND g2.status = 'active'
                                    AND (g2.expires_at IS NULL OR g2.expires_at > ?))
               THEN 'pending'
             ELSE __scanlatch_requests.status
           END,
           decided_by_kid = CASE
             WHEN __scanlatch_requests.status IN ('rejected', 'revoked') THEN NULL
             WHEN __scanlatch_requests.status = 'approved'
                  AND NOT EXISTS (SELECT 1 FROM __scanlatch_grants g2
                                  WHERE g2.origin = excluded.origin
                                    AND g2.device_id = excluded.device_id
                                    AND g2.status = 'active'
                                    AND (g2.expires_at IS NULL OR g2.expires_at > ?))
               THEN NULL
             ELSE __scanlatch_requests.decided_by_kid
           END,
           updated_at = CASE
             WHEN __scanlatch_requests.status IN ('pending', 'rejected', 'revoked') THEN excluded.updated_at
             WHEN __scanlatch_requests.status = 'approved'
                  AND NOT EXISTS (SELECT 1 FROM __scanlatch_grants g2
                                  WHERE g2.origin = excluded.origin
                                    AND g2.device_id = excluded.device_id
                                    AND g2.status = 'active'
                                    AND (g2.expires_at IS NULL OR g2.expires_at > ?))
               THEN excluded.updated_at
             ELSE __scanlatch_requests.updated_at
           END,
           client_ip = excluded.client_ip`,
        origin, params.deviceId, params.devicePubkey, params.fingerprint, params.remark,
        params.clientIp, params.now, params.now,
        origin, params.clientIp, params.rateSince, params.maxApplies,
        origin, params.deviceId,
        origin, params.deviceId, params.now,
        origin, params.maxPending,
        params.now, params.now, params.now, params.now,
      );
      // Rate-limit ledger: only recorded when the conditional INSERT above
      // actually admitted this application (same guard as the audit row), so a
      // throttled request can never extend the window. Purely in this table —
      // __scanlatch_audit stays a human-facing log, not a rate-limit source.
      const sRate = stmt(
        db,
        `INSERT INTO __scanlatch_apply_rate (origin, client_ip, created_at)
         SELECT ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_requests
           WHERE origin = ? AND device_id = ? AND status = 'pending' AND updated_at = ?
         )`,
        origin, params.clientIp, params.now, origin, params.deviceId, params.now,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'access_applied', ?, ?, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_requests
           WHERE origin = ? AND device_id = ? AND status = 'pending' AND updated_at = ?
         )`,
        origin, params.deviceId, params.deviceId,
        JSON.stringify({ fingerprint: params.fingerprint, remark: params.remark }),
        params.clientIp, params.now, origin, params.deviceId, params.now,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, sRate, s2, s3]);
    },

    /* --------------------------- admin read side ---------------------------- */

    listPendingRequests() {
      return all(
        `SELECT r.device_id, r.device_pubkey, r.fingerprint, r.remark, r.status, r.client_ip,
                r.created_at, r.updated_at,
                (SELECT g.policy_id FROM __scanlatch_grants g
                  WHERE g.origin = r.origin AND g.device_id = r.device_id) AS policy_id
         FROM __scanlatch_requests r
         WHERE r.origin = ? AND r.status = 'pending'
         ORDER BY r.updated_at DESC LIMIT 100`,
        origin,
      );
    },

    listGrants() {
      return all(
        `SELECT device_id, fingerprint, remark, status, grant_version, expires_at,
                granted_by_kid, created_at, updated_at, policy_id
         FROM __scanlatch_grants
         WHERE origin = ?
         ORDER BY updated_at DESC LIMIT 200`,
        origin,
      );
    },

    /* ------------------------ v2: policy templates -------------------------- */

    listPolicies() {
      return all(
        `SELECT p.policy_id, p.name, p.description, p.allow_paths_json, p.deny_paths_json,
                p.methods_json, p.created_at, p.updated_at,
                (SELECT COUNT(*) FROM __scanlatch_grants g
                  WHERE g.origin = p.origin AND g.policy_id = p.policy_id AND g.status = 'active') AS active_grants
         FROM __scanlatch_policies p
         WHERE p.origin = ?
         ORDER BY p.created_at ASC, p.policy_id ASC`,
        origin,
      );
    },

    getPolicy(policyId) {
      return first(
        `SELECT policy_id, name, description, allow_paths_json, deny_paths_json, methods_json,
                created_at, updated_at
         FROM __scanlatch_policies
         WHERE origin = ? AND policy_id = ?`,
        origin, policyId,
      );
    },

    countActiveGrantsForPolicy(policyId) {
      return first(
        `SELECT COUNT(*) AS c FROM __scanlatch_grants
         WHERE origin = ? AND policy_id = ? AND status = 'active'`,
        origin, policyId,
      ).then((row) => Number(row?.c ?? 0));
    },

    adminPolicyUpsert(params) {
      const s1 = stmt(
        db,
        `INSERT INTO __scanlatch_policies
          (origin, policy_id, name, description, allow_paths_json, deny_paths_json,
           methods_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(origin, policy_id) DO UPDATE SET
           name = excluded.name,
           description = excluded.description,
           allow_paths_json = excluded.allow_paths_json,
           deny_paths_json = excluded.deny_paths_json,
           methods_json = excluded.methods_json,
           updated_at = excluded.updated_at`,
        origin, params.policyId, params.name, params.description,
        params.allowPathsJson, params.denyPathsJson, params.methodsJson,
        params.now, params.now,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'policy_upserted', ?, ?, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_policies
           WHERE origin = ? AND policy_id = ? AND updated_at = ?
         )`,
        origin, params.actorId, params.policyId, params.detailJson, params.clientIp, params.now,
        origin, params.policyId, params.now,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, s2, s3]);
    },

    /**
     * Delete a policy template only when no active grant references it. The
     * guard lives inside the DELETE itself (no read-then-write window); the
     * route maps 0 changed rows back to 409/404 after a fresh re-check.
     */
    adminPolicyDelete(params) {
      const s1 = stmt(
        db,
        `DELETE FROM __scanlatch_policies
         WHERE origin = ? AND policy_id = ?
           AND NOT EXISTS (
             SELECT 1 FROM __scanlatch_grants g
             WHERE g.origin = ? AND g.policy_id = ? AND g.status = 'active'
           )`,
        origin, params.policyId, origin, params.policyId,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'policy_deleted', ?, ?, ?, ?, ?
         WHERE changes() = 1`,
        origin, params.actorId, params.policyId, params.detailJson, params.clientIp, params.now,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, s2, s3]);
    },

    /** Move an existing active grant to another template (or NULL = v1 compat). */
    adminGrantPolicy(params) {
      const hasPolicy = params.policyId !== null && params.policyId !== undefined && params.policyId !== "";
      const policyGuardSql = hasPolicy
        ? " AND EXISTS (SELECT 1 FROM __scanlatch_policies WHERE origin = ? AND policy_id = ?)"
        : "";
      const policyGuardArgs = hasPolicy ? [origin, params.policyId] : [];
      const s1 = stmt(
        db,
        `UPDATE __scanlatch_grants
         SET policy_id = ?, updated_at = ?
         WHERE origin = ? AND device_id = ? AND status = 'active'${policyGuardSql}`,
        params.policyId, params.now, origin, params.targetDeviceId, ...policyGuardArgs,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'grant_decided', ?, ?, ?, ?, ?
         WHERE changes() = 1`,
        origin, params.actorId, params.targetDeviceId, params.detailJson, params.clientIp, params.now,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, s2, s3]);
    },

    /**
     * Admin edit of a grant remark, one D1 batch. The audit row is written
     * first (it captures the prior remark from the live row); the grant UPDATE
     * is chained to that insert's one changed row, the request-row mirror is
     * chained to the grant UPDATE, and the nonce is consumed in the same batch.
     * An unknown device leaves every row untouched (route returns 404).
     */
    adminGrantRemark(params) {
      const sAudit = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'grant_remark_updated', ?, ?,
                json_object('decision', 'grant_remark', 'remark', ?, 'prior_remark', COALESCE(g.remark, '')),
                ?, ?
         FROM __scanlatch_grants g
         WHERE g.origin = ? AND g.device_id = ?`,
        origin, params.actorId, params.targetDeviceId, params.remark, params.clientIp, params.now,
        origin, params.targetDeviceId,
      );
      const sGrant = stmt(
        db,
        `UPDATE __scanlatch_grants SET remark = ?, updated_at = ?
         WHERE origin = ? AND device_id = ? AND changes() = 1`,
        params.remark, params.now, origin, params.targetDeviceId,
      );
      // Mirror into the request row when one exists (any status) so the
      // pending list and later approvals never show a stale remark.
      const sRequest = stmt(
        db,
        `UPDATE __scanlatch_requests SET remark = ?, updated_at = ?
         WHERE origin = ? AND device_id = ? AND changes() = 1`,
        params.remark, params.now, origin, params.targetDeviceId,
      );
      const sNonce = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([sAudit, sGrant, sRequest, sNonce]);
    },

    /**
     * Admin deletes ONE revoked grant row, gated in SQL: the audit INSERT only
     * fires for a status='revoked' row, the grant DELETE only fires when that
     * insert changed a row, and the revoked request row (if any) is deleted
     * only after the grant DELETE succeeded. Active and blocked rows are never
     * touched — the route classifies the 409 from the live grant row.
     */
    adminGrantDelete(params) {
      const sAudit = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'grant_deleted', ?, ?,
                json_object('decision', 'grant_delete', 'fingerprint', g.fingerprint,
                            'remark', COALESCE(g.remark, ''), 'prior_status', g.status,
                            'grant_version', g.grant_version),
                ?, ?
         FROM __scanlatch_grants g
         WHERE g.origin = ? AND g.device_id = ? AND g.status = 'revoked'`,
        origin, params.actorId, params.targetDeviceId, params.clientIp, params.now,
        origin, params.targetDeviceId,
      );
      const sGrant = stmt(
        db,
        `DELETE FROM __scanlatch_grants
         WHERE origin = ? AND device_id = ? AND status = 'revoked' AND changes() = 1`,
        origin, params.targetDeviceId,
      );
      const sRequest = stmt(
        db,
        `DELETE FROM __scanlatch_requests
         WHERE origin = ? AND device_id = ? AND status = 'revoked' AND changes() = 1`,
        origin, params.targetDeviceId,
      );
      const sNonce = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([sAudit, sGrant, sRequest, sNonce]);
    },

    /* -------------------------- v2: online sessions ------------------------- */

    /**
     * Active (not revoked, not expired) sessions with the grant's current
     * policy_id. The raw session_id is read here ONLY to derive the one-way
     * session_handle in routes.js; it is never returned to the client.
     */
    listActiveSessions(now) {
      return all(
        `SELECT s.session_id, s.role, s.actor_id, s.created_at, s.last_seen_at, s.expires_at,
                s.client_ua, g.policy_id AS policy_id
         FROM __scanlatch_sessions s
         LEFT JOIN __scanlatch_grants g
           ON g.origin = s.origin AND g.device_id = s.actor_id AND s.role = 'member'
         WHERE s.origin = ? AND s.revoked_at IS NULL AND s.expires_at > ?
         ORDER BY s.created_at DESC LIMIT 500`,
        origin, now,
      );
    },

    /**
     * Stable keyset page used only for handle-based revocation lookup. The
     * UI listing above may stay capped, but a revoke must find a session even
     * when more than 500 sessions are active.
     */
    listActiveSessionPage(now, afterSessionId = "", limit = 500) {
      const size = Math.min(Math.max(1, Number.isInteger(limit) ? limit : 500), 500);
      return all(
        `SELECT s.session_id, s.role, s.actor_id, s.created_at, s.last_seen_at, s.expires_at,
                s.client_ua, g.policy_id AS policy_id
         FROM __scanlatch_sessions s
         LEFT JOIN __scanlatch_grants g
           ON g.origin = s.origin AND g.device_id = s.actor_id AND s.role = 'member'
         WHERE s.origin = ? AND s.revoked_at IS NULL AND s.expires_at > ?
           AND s.session_id > ?
         ORDER BY s.session_id ASC LIMIT ?`,
        origin, now, String(afterSessionId ?? ""), size,
      );
    },

    adminSessionRevoke(params) {
      const bySession = params.mode === "session";
      const s1 = bySession
        ? stmt(
          db,
          `UPDATE __scanlatch_sessions SET revoked_at = ?
           WHERE origin = ? AND session_id = ? AND revoked_at IS NULL AND expires_at > ?`,
          params.now, origin, params.sessionId, params.now,
        )
        : stmt(
          db,
          `UPDATE __scanlatch_sessions SET revoked_at = ?
           WHERE origin = ? AND actor_id = ? AND revoked_at IS NULL AND expires_at > ?`,
          params.now, origin, params.targetActorId, params.now,
        );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'session_revoked', ?, ?, ?, ?, ?
         WHERE changes() > 0`,
        origin, params.actorId, bySession ? (params.sessionHandle || "") : params.targetActorId,
        params.detailJson, params.clientIp, params.now,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, s2, s3]);
    },

    /**
     * Throttled last_seen_at bump. Pure telemetry: never used for auth.
     */
    touchSessionSeen(sessionId, now, threshold) {
      return dbCall(() => stmt(
        db,
        `UPDATE __scanlatch_sessions SET last_seen_at = ?
         WHERE origin = ? AND session_id = ?
           AND (last_seen_at IS NULL OR last_seen_at <= ?)`,
        now, origin, sessionId, threshold,
      ).run());
    },

    listAudit(limit = 30) {
      return all(
        `SELECT id, event_type, actor_id, target_id, detail_json, client_ip, created_at
         FROM __scanlatch_audit
         WHERE origin = ?
         ORDER BY created_at DESC, id DESC LIMIT ?`,
        origin, sliceLimit(limit, 30),
      );
    },

    /**
     * Cursor-paginated audit query: newest first by monotonically increasing id.
     * Fetches limit+1 rows to report has_more / next_before_id without COUNT(*).
     */
    listAuditPage({ limit = 30, beforeId = null, category = "all" } = {}) {
      const size = Math.min(Math.max(1, Number.isInteger(limit) ? limit : 30), 100);
      const where = ["origin = ?"];
      const params = [origin];
      if (beforeId !== null && beforeId !== undefined) {
        where.push("id < ?");
        params.push(beforeId);
      }
      if (category && category !== "all") {
        const predicate = auditCategoryPredicate(category);
        where.push(`(${predicate.sql})`);
        params.push(...predicate.params);
      }
      return all(
        `SELECT id, event_type, actor_id, target_id, detail_json, client_ip, created_at
         FROM __scanlatch_audit
         WHERE ${where.join(" AND ")}
         ORDER BY id DESC LIMIT ?`,
        ...params, size + 1,
      ).then((rows) => {
        const hasMore = rows.length > size;
        const page = hasMore ? rows.slice(0, size) : rows;
        return {
          rows: page,
          hasMore,
          nextBeforeId: hasMore && page.length > 0 ? Number(page[page.length - 1].id) : null,
        };
      });
    },

    /* --------------------------- admin write side --------------------------- */

    adminDecide(params) {
      const statements = [];
      const hasPolicy = params.policyApply === true && params.policyId !== null && params.policyId !== undefined && params.policyId !== "";
      const policyGuardSql = hasPolicy
        ? " AND EXISTS (SELECT 1 FROM __scanlatch_policies WHERE origin = ? AND policy_id = ?)"
        : "";
      const policyGuardArgs = hasPolicy ? [origin, params.policyId] : [];

      statements.push(stmt(
        db,
        `UPDATE __scanlatch_requests
         SET status = ?, decided_by_kid = ?, updated_at = ?
         WHERE origin = ? AND device_id = ? AND status = 'pending'${policyGuardSql}`,
        params.decidedStatus, params.actorId, params.now, origin, params.targetDeviceId, ...policyGuardArgs,
      ));

      // The request UPDATE is the only gate. Every following write is chained
      // to its row count through changes(): a losing same-millisecond decision
      // (UPDATE matched 0 rows) must not write a second audit or touch grants.
      const audit = () => stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'grant_decided', ?, ?, ?, ?, ?
         WHERE changes() = 1`,
        origin, params.actorId, params.targetDeviceId, params.detailJson, params.clientIp, params.now,
      );

      if (params.decision === "approve") {
        // policy_id is only touched when the caller explicitly sent it
        // (params.policyApply === true). v1.0.0 clients omit the field, so an
        // existing grant's template must survive an approve untouched.
        statements.push(stmt(
          db,
          `INSERT INTO __scanlatch_grants
            (origin, device_id, device_pubkey, fingerprint, remark, status, grant_version,
             expires_at, granted_by_kid, created_at, updated_at, policy_id)
           SELECT origin, device_id, device_pubkey, fingerprint, remark, 'active', 1, ?, ?, ?, ?, ?
           FROM __scanlatch_requests
           WHERE origin = ? AND device_id = ? AND status = 'approved'
             AND decided_by_kid = ? AND updated_at = ?${policyGuardSql}
             AND changes() = 1
           ON CONFLICT(origin, device_id) DO UPDATE SET
             device_pubkey = excluded.device_pubkey,
             fingerprint = excluded.fingerprint,
             remark = excluded.remark,
             status = 'active',
             grant_version = __scanlatch_grants.grant_version + 1,
             expires_at = excluded.expires_at,
             granted_by_kid = excluded.granted_by_kid,
             updated_at = excluded.updated_at,
             policy_id = CASE WHEN ? = 1 THEN excluded.policy_id ELSE __scanlatch_grants.policy_id END`,
          params.grantExp, params.actorId, params.now, params.now, params.policyId ?? null,
          origin, params.targetDeviceId, params.actorId, params.now,
          ...policyGuardArgs,
          params.policyApply === true ? 1 : 0,
        ));
        statements.push(audit());
      } else if (params.decision === "block") {
        // Insert the audit first (gated on the request UPDATE), then chain the
        // linked grant/session updates off that insert's one changed row.
        statements.push(audit());
        statements.push(stmt(
          db,
          `UPDATE __scanlatch_grants
           SET status = 'blocked', grant_version = grant_version + 1, updated_at = ?
           WHERE origin = ? AND device_id = ? AND changes() = 1`,
          params.now, origin, params.targetDeviceId,
        ));
        statements.push(stmt(
          db,
          `UPDATE __scanlatch_sessions SET revoked_at = ?
           WHERE origin = ? AND actor_id = ? AND role = 'member' AND revoked_at IS NULL
             AND changes() = 1`,
          params.now, origin, params.targetDeviceId,
        ));
      } else {
        statements.push(audit());
      }

      statements.push(stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      ));
      return batch(statements);
    },

    adminRevoke(params) {
      const s1 = stmt(
        db,
        `UPDATE __scanlatch_grants
         SET status = 'revoked', grant_version = grant_version + 1, updated_at = ?
         WHERE origin = ? AND device_id = ? AND status = 'active'`,
        params.now, origin, params.targetDeviceId,
      );
      // Directly after s1: one changed grant row authorizes exactly one audit.
      // The two follow-ups (request mirror, live sessions) must NOT chain off
      // each other's row count (a member without live sessions would skip the
      // request mirror): each is gated independently on the audit row that
      // only exists when the grant UPDATE actually won.
      const sAudit = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'session_revoked', ?, ?, ?, ?, ?
         WHERE changes() = 1`,
        origin, params.actorId, params.targetDeviceId, params.detailJson, params.clientIp, params.now,
      );
      // Keep the request row in sync so a revoked member can re-apply and
      // re-enter the pending queue (status = 'revoked' -> 'pending'). Gated on
      // the session_revoked audit row, never on another table's changes().
      const sRequest = stmt(
        db,
        `UPDATE __scanlatch_requests
         SET status = 'revoked', updated_at = ?
         WHERE origin = ? AND device_id = ?
           AND EXISTS (
             SELECT 1 FROM __scanlatch_audit
             WHERE origin = ? AND event_type = 'session_revoked' AND actor_id = ?
               AND target_id = ? AND created_at = ?
           )`,
        params.now, origin, params.targetDeviceId,
        origin, params.actorId, params.targetDeviceId, params.now,
      );
      const s2 = stmt(
        db,
        `UPDATE __scanlatch_sessions SET revoked_at = ?
         WHERE origin = ? AND actor_id = ? AND role = 'member' AND revoked_at IS NULL
           AND EXISTS (
             SELECT 1 FROM __scanlatch_audit
             WHERE origin = ? AND event_type = 'session_revoked' AND actor_id = ?
               AND target_id = ? AND created_at = ?
           )`,
        params.now, origin, params.targetDeviceId,
        origin, params.actorId, params.targetDeviceId, params.now,
      );
      const s4 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, sAudit, sRequest, s2, s4]);
    },

    adminRenew(params) {
      const s1 = stmt(
        db,
        `UPDATE __scanlatch_grants
         SET expires_at = ?, updated_at = ?
         WHERE origin = ? AND device_id = ? AND status = 'active'`,
        params.grantExp, params.now, origin, params.targetDeviceId,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'grant_decided', ?, ?, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_grants
           WHERE origin = ? AND device_id = ? AND status = 'active' AND updated_at = ?
         )`,
        origin, params.actorId, params.targetDeviceId, params.detailJson, params.clientIp, params.now,
        origin, params.targetDeviceId, params.now,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, s2, s3]);
    },

    /**
     * Site-wide purge: revoke every grant (version+1), close pending/approved
     * requests, kill every live browser session and record a single audit row
     * in one atomic batch together with the nonce consumption.
     */
    adminPurge(params) {
      const sGrants = stmt(
        db,
        `UPDATE __scanlatch_grants
         SET status = 'revoked', grant_version = grant_version + 1, updated_at = ?
         WHERE origin = ?`,
        params.now, origin,
      );
      const sRequests = stmt(
        db,
        `UPDATE __scanlatch_requests
         SET status = 'revoked', updated_at = ?
         WHERE origin = ? AND status IN ('pending', 'approved')`,
        params.now, origin,
      );
      // Close every unconsumed challenge too: an already approved (but not yet
      // polled) challenge would otherwise still mint a brand-new session.
      const sChallenges = stmt(
        db,
        `UPDATE __scanlatch_challenges
         SET status = 'denied'
         WHERE origin = ? AND status IN ('pending', 'approved')`,
        origin,
      );
      const sSessions = stmt(
        db,
        `UPDATE __scanlatch_sessions
         SET revoked_at = ?
         WHERE origin = ? AND revoked_at IS NULL`,
        params.now, origin,
      );
      const sAudit = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         VALUES (?, 'site_purged', ?, ?, ?, ?, ?)`,
        origin, params.actorId, origin,
        JSON.stringify({ reason: "admin_purge", grants: "all_revoked", sessions: "all_revoked" }),
        params.clientIp, params.now,
      );
      const sNonce = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([sGrants, sRequests, sChallenges, sSessions, sAudit, sNonce]);
    },

    /**
     * Delete audit rows for this origin only (ids list, a category filter, or
     * clear_all). The nonce is consumed in the same batch, so a replayed
     * delete request is rejected even when it matched zero rows.
     * Only __scanlatch_audit is touched: the per-IP apply throttle ledger
     * (__scanlatch_apply_rate) is intentionally never part of an audit delete.
     */
    adminAuditDelete(params) {
      let sql;
      let args;
      if (params.mode === "ids") {
        sql = `DELETE FROM __scanlatch_audit WHERE origin = ? AND id IN (${params.ids.map(() => "?").join(", ")})`;
        args = [origin, ...params.ids];
      } else if (params.mode === "clear_all") {
        sql = `DELETE FROM __scanlatch_audit WHERE origin = ?`;
        args = [origin];
      } else {
        const predicate = auditCategoryPredicate(params.category);
        sql = `DELETE FROM __scanlatch_audit WHERE origin = ? AND (${predicate.sql})`;
        args = [origin, ...predicate.params];
      }
      return batch([
        stmt(db, sql, ...args),
        stmt(db, `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`, origin, params.nonce, params.nonceExpiresAt),
      ]);
    },

    /* ---------------------------- async cleanup ----------------------------- */

    cleanupExpired(now, auditRetentionMs = 7 * 24 * 60 * 60 * 1000) {
      const retention = Number.isFinite(auditRetentionMs) && auditRetentionMs > 0
        ? auditRetentionMs
        : 7 * 24 * 60 * 60 * 1000;
      const auditCutoff = now - retention;
      // Apply throttle rows only need to outlive the 10-minute window; keep a
      // one-hour tail so a sliding window boundary is never under-counted.
      const applyRateCutoff = now - APPLY_RATE_RETENTION_MS;
      return batch([
        stmt(db, `DELETE FROM __scanlatch_challenges WHERE origin = ? AND expires_at <= ?`, origin, now),
        stmt(db, `DELETE FROM __scanlatch_nonces WHERE origin = ? AND expires_at <= ?`, origin, now),
        stmt(db, `DELETE FROM __scanlatch_sessions WHERE origin = ? AND expires_at <= ?`, origin, now),
        stmt(db, `DELETE FROM __scanlatch_audit WHERE origin = ? AND created_at < ?`, origin, auditCutoff),
        stmt(db, `DELETE FROM __scanlatch_apply_rate WHERE origin = ? AND created_at < ?`, origin, applyRateCutoff),
      ]);
    },
  };
}

/** Apply throttle ledger rows older than one hour are pruned by cleanupExpired. */
const APPLY_RATE_RETENTION_MS = 60 * 60 * 1000;

/** Throttled ctx.waitUntil cleanup (one pass every five minutes per origin/isolate). */
const lastCleanupAt = new Map();
const CLEANUP_INTERVAL_MS = 5 * 60 * 1000;

export function scheduleCleanup(ctx, repository, now, origin, auditRetentionMs) {
  const previous = lastCleanupAt.get(origin) ?? 0;
  if (now - previous < CLEANUP_INTERVAL_MS) return;
  lastCleanupAt.set(origin, now);
  const task = repository.cleanupExpired(now, auditRetentionMs).catch(() => {});
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
  else void task;
}

export function resetCleanupThrottleForTests() {
  lastCleanupAt.clear();
}
