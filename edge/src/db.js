/**
 * D1 data-access layer.
 *
 * Every SQL statement in this file either inserts `origin` explicitly or
 * carries `origin = ?` in its WHERE clause. Routes never touch raw D1.
 * Cross-table state transitions are expressed as a single D1 batch().
 */

import { DbUnavailableError } from "./config.js";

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

    countPendingChallengesByIp(clientIp, now) {
      return first(
        `SELECT COUNT(*) AS c FROM __scanlatch_challenges
         WHERE origin = ? AND client_ip = ? AND status = 'pending' AND expires_at > ?`,
        origin, clientIp, now,
      ).then((row) => Number(row?.c ?? 0));
    },

    countRecentChallengesByIp(clientIp, since) {
      return first(
        `SELECT COUNT(*) AS c FROM __scanlatch_challenges
         WHERE origin = ? AND client_ip = ? AND created_at > ?`,
        origin, clientIp, since,
      ).then((row) => Number(row?.c ?? 0));
    },

    createChallenge(record) {
      const s1 = stmt(
        db,
        `INSERT INTO __scanlatch_challenges
          (origin, sid, bind_hash, verify_code, status, client_ip, client_geo, client_ua,
           approved_role, approved_device_id, approved_grant_version, approved_grant_exp,
           created_at, expires_at)
         VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, NULL, NULL, NULL, NULL, ?, ?)`,
        origin, record.sid, record.bindHash, record.verifyCode, record.clientIp,
        record.clientGeo, record.clientUa, record.createdAt, record.expiresAt,
      );
      const s2 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         VALUES (?, 'challenge_issued', 'browser', ?, ?, ?, ?)`,
        origin, record.sid, JSON.stringify({ expires_at: record.expiresAt }), record.clientIp, record.createdAt,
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
        origin, params.actorId, params.sessionId, JSON.stringify({ role: params.role }),
        params.clientIp, params.now, origin, params.sessionId, origin, params.sessionId,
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
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_sessions
           WHERE origin = ? AND session_id = ? AND revoked_at = ?
         )`,
        origin, params.actorId, params.sessionId, JSON.stringify({ reason: "logout" }),
        params.clientIp, params.now, origin, params.sessionId, params.now,
      );
      return batch([s1, s2]);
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
        `SELECT COUNT(*) AS c FROM __scanlatch_audit
         WHERE origin = ? AND event_type = 'access_applied' AND client_ip = ? AND created_at > ?`,
        origin, clientIp, since,
      ).then((row) => Number(row?.c ?? 0));
    },

    applyAccess(params) {
      const s1 = stmt(
        db,
        `INSERT INTO __scanlatch_requests
          (origin, device_id, device_pubkey, fingerprint, remark, status, client_ip,
           decided_by_kid, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'pending', ?, NULL, ?, ?)
         ON CONFLICT(origin, device_id) DO UPDATE SET
           device_pubkey = excluded.device_pubkey,
           fingerprint = excluded.fingerprint,
           remark = CASE
             WHEN __scanlatch_requests.status IN ('pending', 'rejected') THEN excluded.remark
             ELSE __scanlatch_requests.remark
           END,
           status = CASE
             WHEN __scanlatch_requests.status = 'rejected' THEN 'pending'
             ELSE __scanlatch_requests.status
           END,
           decided_by_kid = CASE
             WHEN __scanlatch_requests.status = 'rejected' THEN NULL
             ELSE __scanlatch_requests.decided_by_kid
           END,
           updated_at = CASE
             WHEN __scanlatch_requests.status IN ('pending', 'rejected') THEN excluded.updated_at
             ELSE __scanlatch_requests.updated_at
           END`,
        origin, params.deviceId, params.devicePubkey, params.fingerprint, params.remark,
        params.clientIp, params.now, params.now,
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
      return batch([s1, s2, s3]);
    },

    /* --------------------------- admin read side ---------------------------- */

    listPendingRequests() {
      return all(
        `SELECT device_id, device_pubkey, fingerprint, remark, status, client_ip, created_at, updated_at
         FROM __scanlatch_requests
         WHERE origin = ? AND status = 'pending'
         ORDER BY updated_at DESC LIMIT 100`,
        origin,
      );
    },

    listGrants() {
      return all(
        `SELECT device_id, fingerprint, remark, status, grant_version, expires_at,
                granted_by_kid, created_at, updated_at
         FROM __scanlatch_grants
         WHERE origin = ?
         ORDER BY updated_at DESC LIMIT 200`,
        origin,
      );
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

    /* --------------------------- admin write side --------------------------- */

    adminDecide(params) {
      const winnerSql = `EXISTS (
        SELECT 1 FROM __scanlatch_requests
        WHERE origin = ? AND device_id = ? AND status = ? AND decided_by_kid = ? AND updated_at = ?
      )`;
      const winnerArgs = [origin, params.targetDeviceId, params.decidedStatus, params.actorId, params.now];
      const statements = [];

      statements.push(stmt(
        db,
        `UPDATE __scanlatch_requests
         SET status = ?, decided_by_kid = ?, updated_at = ?
         WHERE origin = ? AND device_id = ? AND status = 'pending'`,
        params.decidedStatus, params.actorId, params.now, origin, params.targetDeviceId,
      ));

      if (params.decision === "approve") {
        statements.push(stmt(
          db,
          `INSERT INTO __scanlatch_grants
            (origin, device_id, device_pubkey, fingerprint, remark, status, grant_version,
             expires_at, granted_by_kid, created_at, updated_at)
           SELECT origin, device_id, device_pubkey, fingerprint, remark, 'active', 1, ?, ?, ?, ?
           FROM __scanlatch_requests
           WHERE origin = ? AND device_id = ? AND status = 'approved'
             AND decided_by_kid = ? AND updated_at = ?
           ON CONFLICT(origin, device_id) DO UPDATE SET
             device_pubkey = excluded.device_pubkey,
             fingerprint = excluded.fingerprint,
             remark = excluded.remark,
             status = 'active',
             grant_version = __scanlatch_grants.grant_version + 1,
             expires_at = excluded.expires_at,
             granted_by_kid = excluded.granted_by_kid,
             updated_at = excluded.updated_at`,
          params.grantExp, params.actorId, params.now, params.now,
          origin, params.targetDeviceId, params.actorId, params.now,
        ));
      } else if (params.decision === "block") {
        statements.push(stmt(
          db,
          `UPDATE __scanlatch_grants
           SET status = 'blocked', grant_version = grant_version + 1, updated_at = ?
           WHERE origin = ? AND device_id = ? AND ${winnerSql}`,
          params.now, origin, params.targetDeviceId, ...winnerArgs,
        ));
        statements.push(stmt(
          db,
          `UPDATE __scanlatch_sessions SET revoked_at = ?
           WHERE origin = ? AND actor_id = ? AND role = 'member' AND revoked_at IS NULL
             AND ${winnerSql}`,
          params.now, origin, params.targetDeviceId, ...winnerArgs,
        ));
      }

      statements.push(stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'grant_decided', ?, ?, ?, ?, ?
         WHERE ${winnerSql}`,
        origin, params.actorId, params.targetDeviceId, params.detailJson, params.clientIp, params.now,
        ...winnerArgs,
      ));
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
      const s2 = stmt(
        db,
        `UPDATE __scanlatch_sessions SET revoked_at = ?
         WHERE origin = ? AND actor_id = ? AND role = 'member' AND revoked_at IS NULL
           AND EXISTS (
             SELECT 1 FROM __scanlatch_grants
             WHERE origin = ? AND device_id = ? AND status = 'revoked' AND updated_at = ?
           )`,
        params.now, origin, params.targetDeviceId, origin, params.targetDeviceId, params.now,
      );
      const s3 = stmt(
        db,
        `INSERT INTO __scanlatch_audit
          (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
         SELECT ?, 'session_revoked', ?, ?, ?, ?, ?
         WHERE EXISTS (
           SELECT 1 FROM __scanlatch_grants
           WHERE origin = ? AND device_id = ? AND status = 'revoked' AND updated_at = ?
         )`,
        origin, params.actorId, params.targetDeviceId, params.detailJson, params.clientIp, params.now,
        origin, params.targetDeviceId, params.now,
      );
      const s4 = stmt(
        db,
        `INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, ?, ?)`,
        origin, params.nonce, params.nonceExpiresAt,
      );
      return batch([s1, s2, s3, s4]);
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

    /* ---------------------------- async cleanup ----------------------------- */

    cleanupExpired(now) {
      return batch([
        stmt(db, `DELETE FROM __scanlatch_challenges WHERE origin = ? AND expires_at <= ?`, origin, now),
        stmt(db, `DELETE FROM __scanlatch_nonces WHERE origin = ? AND expires_at <= ?`, origin, now),
        stmt(db, `DELETE FROM __scanlatch_sessions WHERE origin = ? AND expires_at <= ?`, origin, now),
      ]);
    },
  };
}

/** Throttled ctx.waitUntil cleanup (one pass every five minutes per origin/isolate). */
const lastCleanupAt = new Map();
const CLEANUP_INTERVAL_MS = 5 * 60 * 1000;

export function scheduleCleanup(ctx, repository, now, origin) {
  const previous = lastCleanupAt.get(origin) ?? 0;
  if (now - previous < CLEANUP_INTERVAL_MS) return;
  lastCleanupAt.set(origin, now);
  const task = repository.cleanupExpired(now).catch(() => {});
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
  else void task;
}

export function resetCleanupThrottleForTests() {
  lastCleanupAt.clear();
}
