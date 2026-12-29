/**
 * Fail-Closed configuration loading for ScanLatch.
 * Error codes are deliberately fixed strings; no secret material is ever echoed.
 */

import { canonicalizeOrigin, parseProtectPaths, parsePublicPaths } from "./origin.js";
import { matchesPathPrefix, parseCommaPaths } from "./path-policy.js";
import { parseAdminKeys, utf8, sha256B64url } from "./crypto.js";

export const CONFIG_ERROR_HEADER = "X-ScanLatch-Config-Error";
const DEFAULT_SESSION_TTL = 86400;
const MAX_SESSION_TTL = 604800;
const MAX_SITE_NAME_CHARS = 40;
const DEFAULT_AUDIT_RETENTION_DAYS = 7;
const MAX_AUDIT_RETENTION_DAYS = 365;

export class ConfigError extends Error {
  constructor(code) {
    super(code);
    this.name = "ConfigError";
    this.code = code;
  }
}

export class DbUnavailableError extends Error {
  constructor() {
    super("db_unavailable");
    this.name = "DbUnavailableError";
    this.code = "db_unavailable";
  }
}

const SESSION_TTL_RE = /^\d+$/;

/**
 * SCANLATCH_SESSION_TTL is strict Fail-Closed: unset/empty uses the default,
 * anything else must be a plain positive integer. Malformed values never fall
 * back to the default; they surface as 503 invalid_session_ttl.
 */
function parseSessionTtl(raw) {
  if (raw === undefined || raw === null) return DEFAULT_SESSION_TTL;
  const text = String(raw).trim();
  if (text === "") return DEFAULT_SESSION_TTL;
  if (!SESSION_TTL_RE.test(text)) throw new ConfigError("invalid_session_ttl");
  const parsed = Number(text);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) throw new ConfigError("invalid_session_ttl");
  return Math.min(parsed, MAX_SESSION_TTL);
}

/**
 * SCANLATCH_SITE_NAME is optional and purely cosmetic: strip control chars,
 * collapse whitespace and cap at 40 characters. Anything non-string is ignored.
 */
function parseSiteName(raw) {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return Array.from(cleaned).slice(0, MAX_SITE_NAME_CHARS).join("");
}

/**
 * SCANLATCH_AUDIT_RETENTION_DAYS is optional (default 7). Like SESSION_TTL it
 * is strict Fail-Closed: unset/empty -> default, anything that is not a plain
 * integer in 1..365 surfaces as 503 invalid_audit_retention_days.
 */
function parseAuditRetentionDays(raw) {
  if (raw === undefined || raw === null) return DEFAULT_AUDIT_RETENTION_DAYS;
  const text = String(raw).trim();
  if (text === "") return DEFAULT_AUDIT_RETENTION_DAYS;
  if (!SESSION_TTL_RE.test(text)) throw new ConfigError("invalid_audit_retention_days");
  const parsed = Number(text);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > MAX_AUDIT_RETENTION_DAYS) {
    throw new ConfigError("invalid_audit_retention_days");
  }
  return parsed;
}

export async function loadConfig(env) {
  const source = env && typeof env === "object" ? env : {};

  const origin = canonicalizeOrigin(source.SCANLATCH_ORIGIN);
  if (!origin) throw new ConfigError("invalid_origin_config");

  let admin;
  try {
    admin = await parseAdminKeys(source.SCANLATCH_ADMIN_KEYS);
  } catch {
    throw new ConfigError("invalid_admin_keys");
  }

  const sessionSecret = typeof source.SCANLATCH_SESSION_SECRET === "string" ? source.SCANLATCH_SESSION_SECRET : "";
  if (utf8(sessionSecret).length < 32) throw new ConfigError("invalid_session_secret");

  const db = source.SCANLATCH_DB;
  if (!db || typeof db.prepare !== "function" || typeof db.batch !== "function") {
    throw new ConfigError("db_unavailable");
  }

  const modeRaw = typeof source.SCANLATCH_MODE === "string" && source.SCANLATCH_MODE.trim() !== ""
    ? source.SCANLATCH_MODE.trim().toLowerCase()
    : "single";
  if (modeRaw !== "single" && modeRaw !== "multi") {
    // An unknown mode is never allowed to silently widen access.
    throw new ConfigError("invalid_mode_config");
  }

  const adminKeysMap = new Map(admin.entries.map((entry) => [entry.kid, entry]));
  const ttlSeconds = parseSessionTtl(source.SCANLATCH_SESSION_TTL);
  const notifyWebhook = typeof source.SCANLATCH_NOTIFY_WEBHOOK === "string" ? source.SCANLATCH_NOTIFY_WEBHOOK.trim() : "";
  // SCANLATCH_WEBHOOK_URL is an accepted alias for the documented variable.
  const aliasWebhook = typeof source.SCANLATCH_WEBHOOK_URL === "string" ? source.SCANLATCH_WEBHOOK_URL.trim() : "";
  const webhookRaw = notifyWebhook || aliasWebhook;
  const siteName = parseSiteName(source.SCANLATCH_SITE_NAME);
  const auditRetentionDays = parseAuditRetentionDays(source.SCANLATCH_AUDIT_RETENTION_DAYS);

  // SCANLATCH_PROTECT_PATHS: optional comma-separated path prefixes. Unset or
  // blank -> null = whole-site gate (unchanged default). Any malformed entry
  // is strict Fail-Closed: 503 invalid_protect_paths.
  let protectPaths;
  try {
    protectPaths = parseProtectPaths(source.SCANLATCH_PROTECT_PATHS);
  } catch {
    throw new ConfigError("invalid_protect_paths");
  }

  // SCANLATCH_ADMIN_ONLY_PATHS: optional comma-separated pure path prefixes
  // (no METHOD:, no ?query). Same strict Fail-Closed rules as PROTECT_PATHS:
  // any malformed entry -> 503 invalid_admin_only_paths.
  let adminOnlyPaths;
  try {
    adminOnlyPaths = parseCommaPaths(source.SCANLATCH_ADMIN_ONLY_PATHS, {
      code: "invalid_admin_only_paths",
    });
  } catch {
    throw new ConfigError("invalid_admin_only_paths");
  }

  const publicPaths = parsePublicPaths(source.SCANLATCH_PUBLIC_PATHS);

  // A public whitelist entry that hits an admin-only prefix is a contradictory
  // configuration: refuse to boot rather than guess which rule wins.
  if (adminOnlyPaths && adminOnlyPaths.length > 0) {
    for (const entry of publicPaths) {
      const colon = entry.indexOf(":");
      const publicPath = colon >= 0 ? entry.slice(colon + 1) : entry;
      if (matchesPathPrefix(publicPath, adminOnlyPaths)) {
        throw new ConfigError("conflicting_path_config");
      }
    }
  }

  return Object.freeze({
    origin,
    adminEntries: admin.entries,
    adminKeysMap,
    adminKeysHash: admin.hash,
    sessionSecret,
    sessionSecretBytes: utf8(sessionSecret),
    db,
    mode: modeRaw,
    publicPaths,
    protectPaths,
    adminOnlyPaths,
    sessionTtlSeconds: ttlSeconds,
    sessionTtlMs: ttlSeconds * 1000,
    notifyWebhook: webhookRaw || null,
    siteName,
    auditRetentionDays,
    auditRetentionMs: auditRetentionDays * 24 * 60 * 60 * 1000,
  });
}

/** Probe D1 before serving any request (including GET login pages). */
export async function assertDatabase(config) {
  try {
    const row = await config.db.prepare("SELECT 1 AS ok").first();
    if (!row || Number(row.ok) !== 1) throw new Error("db_probe_failed");
  } catch {
    throw new ConfigError("db_unavailable");
  }
}

export async function configHashForTests(rawAdminKeys) {
  return sha256B64url(utf8(String(rawAdminKeys).trim()));
}
