/**
 * /__scanlatch/* API implementation.
 *
 * Android request envelope:
 *   POST JSON body + header `X-ScanLatch-Signature: <Base64URL(r||s)>`.
 *   body.actor_id, body.nonce, body.exp_ms are required. The signed payload's
 *   body_sha256 is the SHA-256 of the exact JSON request bytes.
 *   - login_approve: sid, verify_code (+ device_pubkey for members)
 *   - access_apply: device_pubkey, remark
 *   - admin_list: no extra fields
 *   - admin_decide: target_device_id, decision (approve|reject|block), optional grant_exp_ms
 *   - admin_revoke: target_device_id, decision (revoke|renew; omitted = revoke),
 *                   grant_exp_ms (renew only)
 *   - admin_purge: no extra fields (site-wide revoke: grants, requests, sessions)
 *   - admin_audit_list: category (all|login|access|admin|security), optional
 *                       before_id + limit (default 30, max 100)
 *   - admin_audit_delete: ids[] (1..100) | clear_all=true | category (not all)
 *   - admin_policy_list: no extra fields (templates + active grant counts)
 *   - admin_policy_upsert: policy_id, name, description?, allow_paths[],
 *                          deny_paths[], methods[] (default ["*"])
 *   - admin_policy_delete: policy_id (409 policy_in_use while active grants exist)
 *   - admin_grant_policy: target_device_id, policy_id (null = clear)
 *   - admin_grant_remark: target_device_id, remark ("" clears; control chars or
 *                         > 100 chars are 400 invalid_remark)
 *   - admin_grant_delete: target_device_id (only status='revoked'; active ->
 *                         409 grant_not_active, blocked -> 409 grant_blocked)
 *   - admin_session_list: no extra fields (masked session_handle, never session_id)
 *   - admin_session_revoke: session_handle XOR target_actor_id (exactly one required)
 *   - admin_decide also accepts policy_id (undefined = keep, null/"" = clear)
 *   - member_status: device_pubkey (read-only status of the signing device)
 *   - member_leave: device_pubkey (leave the site / withdraw a pending request)
 */

import {
  buildPayload,
  bytesToHex,
  constantTimeEqual,
  cleanText,
  createBindCookie,
  deriveDeviceIdentity,
  deriveSessionId,
  hashBindCookie,
  randomToken,
  randomVerifyCode,
  sanitizeRemark,
  sha256,
  sha256B64url,
  signSessionCookie,
  utf8,
  validDeviceId,
  validNonce,
  validSid,
  verifyBindCookie,
  verifySessionCookie,
  verifySignature,
} from "./crypto.js";
import { acceptsHtml, sanitizeNext } from "./origin.js";
import { validPolicyId, validatePolicyMethods, validatePolicyPaths } from "./path-policy.js";
import { changesOf, scheduleCleanup, UniqueConstraintError } from "./db.js";
import {
  AUDIT_DELETE_ACTION,
  AUDIT_DELETE_MAX_IDS,
  AUDIT_DELETE_PATH,
  AUDIT_LIST_ACTION,
  AUDIT_LIST_PATH,
  AUDIT_PAGE_DEFAULT_LIMIT,
  AUDIT_PAGE_MAX_LIMIT,
  GRANT_DELETE_ACTION,
  GRANT_DELETE_PATH,
  GRANT_POLICY_ACTION,
  GRANT_POLICY_PATH,
  GRANT_REMARK_ACTION,
  GRANT_REMARK_PATH,
  MEMBER_LEAVE_ACTION,
  MEMBER_LEAVE_PATH,
  MEMBER_STATUS_ACTION,
  MEMBER_STATUS_PATH,
  POLICY_DELETE_ACTION,
  POLICY_DELETE_PATH,
  POLICY_LIST_ACTION,
  POLICY_LIST_PATH,
  POLICY_UPSERT_ACTION,
  POLICY_UPSERT_PATH,
  SESSION_LIST_ACTION,
  SESSION_LIST_PATH,
  SESSION_REVOKE_ACTION,
  SESSION_REVOKE_PATH,
  isAuditCategory,
} from "./protocol.js";
import { renderScannerPage } from "./ui.js";
import {
  buildApplyNotification,
  buildMemberLeaveNotification,
  buildMemberLogoutNotification,
  sendWebhook,
} from "./webhook.js";

export const SESSION_COOKIE = "__Host-scanlatch_session";
export const BIND_COOKIE = "__Host-scanlatch_bind";

const MAX_BODY_BYTES = 16 * 1024;
const CHALLENGE_TTL_MS = 120_000;
const MAX_ACTIVE_CHALLENGES_PER_IP = 5;
const MAX_CHALLENGE_ISSUES_PER_MINUTE = 10;
const CLOCK_SKEW_MS = 15_000;
const MAX_EXP_AHEAD_MS = 60_000 + CLOCK_SKEW_MS;
const MAX_PENDING_REQUESTS = 50;
const APPLY_RATE_WINDOW_MS = 10 * 60 * 1000;
const APPLY_RATE_MAX = 5;

/**
 * Every admin action is its own signature domain: the signed payload binds
 * `action` + `apiPath`, and only these exact names may be verified against
 * config.adminKeysMap. Unknown actions fall through to 401 invalid_signature.
 */
const ADMIN_SIGNED_ACTIONS = new Set([
  "admin_list",
  "admin_decide",
  "admin_revoke",
  "admin_purge",
  AUDIT_LIST_ACTION,
  AUDIT_DELETE_ACTION,
  POLICY_LIST_ACTION,
  POLICY_UPSERT_ACTION,
  POLICY_DELETE_ACTION,
  SESSION_LIST_ACTION,
  SESSION_REVOKE_ACTION,
  GRANT_POLICY_ACTION,
  GRANT_REMARK_ACTION,
  GRANT_DELETE_ACTION,
]);

const LOGIN_CSP =
  "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'";

class ApiError extends Error {
  constructor(status, code, options = {}) {
    super(code);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.extra = options.extra ?? null;
    this.headers = options.headers ?? null;
  }
}

function baseHeaders(extra) {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "private, no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
  });
  if (extra instanceof Headers) {
    for (const [key, value] of extra.entries()) {
      if (key.toLowerCase() === "set-cookie") continue;
      headers.set(key, value);
    }
    for (const cookie of extra.getSetCookie?.() ?? []) headers.append("set-cookie", cookie);
  } else if (extra && typeof extra === "object") {
    for (const [key, value] of Object.entries(extra)) {
      if (value !== undefined) headers.set(key, String(value));
    }
  }
  return headers;
}

export function jsonResponse(payload, status = 200, extraHeaders = null) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: baseHeaders(extraHeaders),
  });
}

export function apiErrorResponse(status, code, options = {}) {
  const body = { error: code };
  if (options.extra && typeof options.extra === "object") Object.assign(body, options.extra);
  return jsonResponse(body, status, options.headers ?? null);
}

export function htmlResponse(html) {
  return new Response(html, {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "content-security-policy": LOGIN_CSP,
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "cross-origin-opener-policy": "same-origin",
      "cross-origin-resource-policy": "same-origin",
      "permissions-policy": "camera=(), microphone=(), geolocation=()",
    },
  });
}

export function authRequiredResponse() {
  return jsonResponse({ error: "auth_required", login_url: "/__scanlatch/login" }, 401);
}

function readCookie(request, name) {
  const header = request.headers.get("Cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim();
    if (key === name) return part.slice(eq + 1).trim();
  }
  return null;
}

function clientIpOf(request) {
  // Trust boundary: CF-Connecting-IP ONLY. Never fall back to X-Forwarded-For.
  const value = request.headers.get("CF-Connecting-IP");
  return value ? cleanText(value, 64) : "";
}

function clientGeoOf(request) {
  const cf = request.cf && typeof request.cf === "object" ? request.cf : null;
  if (cf) {
    const pieces = [cf.city, cf.region, cf.country].filter((v) => typeof v === "string" && v.trim() !== "");
    if (pieces.length > 0) return cleanText(pieces.join(", "), 80);
  }
  const country = request.headers.get("CF-IPCountry");
  return country ? cleanText(country, 80) : "";
}

function clientUaOf(request) {
  return cleanText(request.headers.get("User-Agent") ?? "", 300);
}

function bindCookieHeader(raw) {
  return `${BIND_COOKIE}=${raw}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=120`;
}

function clearBindCookieHeader() {
  return `${BIND_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}

function sessionCookieHeader(raw, maxAgeSeconds) {
  return `${SESSION_COOKIE}=${raw}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${Math.max(1, maxAgeSeconds)}`;
}

function clearSessionCookieHeader() {
  return `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}

async function readJsonBody(request) {
  let bytes;
  try {
    bytes = new Uint8Array(await request.arrayBuffer());
  } catch {
    throw new ApiError(400, "invalid_json");
  }
  if (bytes.length > MAX_BODY_BYTES) throw new ApiError(413, "payload_too_large");
  if (bytes.length === 0) return { bytes, body: {} };
  let pathname = "";
  try {
    pathname = new URL(request.url).pathname;
  } catch {
    pathname = "";
  }
  if (request.method === "POST" && pathname.startsWith("/__scanlatch/admin/")) {
    const contentType = (request.headers.get("Content-Type") ?? "").trim().toLowerCase();
    if (!contentType.startsWith("application/json")) {
      throw new ApiError(415, "invalid_content_type");
    }
  }
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new ApiError(400, "invalid_json");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ApiError(400, "invalid_json");
  }
  return { bytes, body: parsed };
}

function requirePost(request) {
  if (request.method !== "POST") {
    throw new ApiError(405, "method_not_allowed", { headers: { Allow: "POST" } });
  }
}

function requireBrowserOrigin(request, config) {
  // Browser-initiated endpoints must carry the exact same-origin Origin header.
  if (request.headers.get("Origin") !== config.origin) {
    throw new ApiError(403, "origin_mismatch");
  }
}

function requireString(value, code = "invalid_request") {
  if (typeof value !== "string" || value.length === 0) throw new ApiError(400, code);
  return value;
}

function validTargetId(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{4,128}$/.test(value);
}

/** Same 100-char cap and whitespace normalisation as sanitizeRemark(). */
const MAX_REMARK_CHARS = 100;

/**
 * Explicit admin remark edit. Unlike access_apply (where a member's free text
 * is silently cleaned) an admin edit must never be silently truncated or have
 * control characters stripped: both are rejected with 400 invalid_remark.
 * Normalisation / length are the same as the stored v1 remark; "" clears it.
 */
function parseAdminRemark(raw) {
  if (typeof raw !== "string") throw new ApiError(400, "invalid_remark");
  if (/[\u0000-\u001f\u007f]/.test(raw)) throw new ApiError(400, "invalid_remark");
  if (raw.replace(/\s+/g, " ").trim().length > MAX_REMARK_CHARS) {
    throw new ApiError(400, "invalid_remark");
  }
  return sanitizeRemark(raw);
}

function expireWindowValid(expMs, now) {
  if (!Number.isSafeInteger(expMs)) return false;
  // exp_ms must be near server time: no more than 60s ahead (+15s skew),
  // and not more than 15s in the past.
  return expMs >= now - CLOCK_SKEW_MS && expMs <= now + MAX_EXP_AHEAD_MS;
}

async function runBatch(promise) {
  try {
    return await promise;
  } catch (error) {
    if (error instanceof UniqueConstraintError) throw new ApiError(401, "replay_detected");
    throw error;
  }
}

async function safeDeriveIdentity(spkiB64url) {
  try {
    return await deriveDeviceIdentity(spkiB64url);
  } catch {
    throw new ApiError(401, "invalid_signature");
  }
}

/**
 * Verify the signed envelope and resolve the signer's verification key.
 * Does not consume the nonce; callers put the nonce INSERT into their batch.
 */
async function verifySignedRequest({ request, bytes, body, config, repo, action, apiPath, fields, now }) {
  const actorId = body.actor_id;
  if (typeof actorId !== "string" || actorId.length < 1 || actorId.length > 128) {
    throw new ApiError(401, "invalid_signature");
  }
  const nonce = body.nonce;
  if (!validNonce(nonce)) throw new ApiError(401, "invalid_signature");
  const expMs = body.exp_ms;
  if (!expireWindowValid(expMs, now)) throw new ApiError(401, "invalid_signature");
  const signature = request.headers.get("X-ScanLatch-Signature");
  if (!signature) throw new ApiError(401, "invalid_signature");

  let key;
  let signer;
  if (ADMIN_SIGNED_ACTIONS.has(action)) {
    const admin = config.adminKeysMap.get(actorId);
    if (!admin) throw new ApiError(401, "invalid_signature");
    key = admin.key;
    signer = { role: "admin", actorId };
  } else if (action === "access_apply" || action === MEMBER_STATUS_ACTION || action === MEMBER_LEAVE_ACTION) {
    if (typeof body.device_pubkey !== "string" || !body.device_pubkey) {
      throw new ApiError(401, "invalid_signature");
    }
    const identity = await safeDeriveIdentity(body.device_pubkey);
    if (identity.deviceId !== actorId) throw new ApiError(401, "invalid_signature");
    key = identity.key;
    signer = {
      role: "member",
      actorId,
      devicePubkey: body.device_pubkey,
      fingerprint: identity.fingerprint,
    };
  } else if (action === "login_approve") {
    const admin = config.adminKeysMap.get(actorId);
    if (admin) {
      key = admin.key;
      signer = { role: "admin", actorId };
    } else {
      if (typeof body.device_pubkey !== "string" || !body.device_pubkey) {
        throw new ApiError(401, "invalid_signature");
      }
      const identity = await safeDeriveIdentity(body.device_pubkey);
      if (identity.deviceId !== actorId) throw new ApiError(401, "invalid_signature");
      key = identity.key;
      signer = {
        role: "member",
        actorId,
        devicePubkey: body.device_pubkey,
        fingerprint: identity.fingerprint,
      };
    }
  } else {
    throw new ApiError(401, "invalid_signature");
  }

  const bodySha256 = await sha256B64url(bytes);
  const payload = buildPayload({
    actorId,
    action,
    origin: config.origin,
    method: "POST",
    apiPath,
    sid: fields.sid ?? "",
    verifyCode: fields.verifyCode ?? "",
    targetDeviceId: fields.targetDeviceId ?? "",
    decision: fields.decision ?? "",
    grantExpMs: fields.grantExpMs ?? "",
    nonce,
    expMs,
    bodySha256,
  });

  const ok = await verifySignature(key, signature, payload);
  if (!ok) throw new ApiError(401, "invalid_signature");

  if (await repo.nonceExists(nonce)) throw new ApiError(401, "replay_detected");
  return {
    actorId,
    nonce,
    nonceExpiresAt: Math.max(now + 60_000, expMs + CLOCK_SKEW_MS),
    expMs,
    payload,
    signer,
  };
}

/* ----------------------------- endpoint handlers -------------------------- */

async function handleLogin(request, config) {
  if (request.method !== "GET") {
    throw new ApiError(405, "method_not_allowed", { headers: { Allow: "GET" } });
  }
  const url = new URL(request.url);
  const safeNext = sanitizeNext(url.searchParams.get("next"), config.origin);
  return htmlResponse(renderScannerPage({ origin: config.origin, next: safeNext, siteName: config.siteName }));
}

async function handleChallenge(request, config, ctx, repo) {
  requirePost(request);
  requireBrowserOrigin(request, config);
  const { body } = await readJsonBody(request);

  const now = Date.now();
  const ip = clientIpOf(request);

  const secret = config.sessionSecretBytes;
  const existingBind = readCookie(request, BIND_COOKIE);
  let bind;
  if (existingBind && (await verifyBindCookie(existingBind, secret))) {
    bind = { raw: existingBind, hash: await hashBindCookie(existingBind) };
  } else {
    bind = await createBindCookie(secret);
  }

  const sid = randomToken(16);
  const verifyCode = await randomVerifyCode();
  const expiresAt = now + CHALLENGE_TTL_MS;
  const clientGeo = clientGeoOf(request);
  const clientUa = clientUaOf(request);

  const results = await repo.createChallenge({
    sid,
    bindHash: bind.hash,
    verifyCode,
    clientIp: ip,
    clientGeo,
    clientUa,
    createdAt: now,
    expiresAt,
    rateSince: now - 60_000,
    maxActivePerIp: MAX_ACTIVE_CHALLENGES_PER_IP,
    maxIssuesPerMinute: MAX_CHALLENGE_ISSUES_PER_MINUTE,
  });
  // Limits are enforced inside the same batch as the INSERT, so a 0-row
  // result is the authoritative "rate limited" signal (no TOCTOU window).
  if (changesOf(results[0]) === 0) {
    throw new ApiError(429, "rate_limited", { headers: { "Retry-After": "60" } });
  }
  scheduleCleanup(ctx, repo, now, config.origin, config.auditRetentionMs);

  const safeNext = sanitizeNext(typeof body.next === "string" ? body.next : null, config.origin);
  const headers = new Headers();
  headers.append("set-cookie", bindCookieHeader(bind.raw));
  return jsonResponse(
    {
      ok: true,
      sid,
      verify_code: verifyCode,
      exp: expiresAt,
      serverNow: now,
      next: safeNext,
      qr: { v: 1, origin: config.origin, sid, code: verifyCode, exp: expiresAt },
    },
    200,
    headers,
  );
}

async function handlePoll(request, config, repo) {
  requirePost(request);
  requireBrowserOrigin(request, config);
  const { body } = await readJsonBody(request);
  if (!validSid(body.sid)) throw new ApiError(400, "invalid_request");
  const sid = body.sid;
  const now = Date.now();

  const bindRaw = readCookie(request, BIND_COOKIE);
  if (!bindRaw || !(await verifyBindCookie(bindRaw, config.sessionSecretBytes))) {
    throw new ApiError(403, "browser_binding_mismatch");
  }
  const bindHash = await hashBindCookie(bindRaw);

  const challenge = await repo.getChallenge(sid);
  if (!challenge || !constantTimeEqual(challenge.bind_hash, bindHash)) {
    if (!challenge) throw new ApiError(410, "challenge_expired");
    throw new ApiError(403, "browser_binding_mismatch");
  }
  if (challenge.expires_at <= now || challenge.status === "consumed") {
    throw new ApiError(410, "challenge_expired");
  }
  if (challenge.status === "pending") {
    return jsonResponse({ ok: true, status: "pending", serverNow: now, next: sanitizeNext(body.next, config.origin) });
  }
  if (challenge.status === "denied") throw new ApiError(403, "access_denied");
  if (challenge.status !== "approved") throw new ApiError(410, "challenge_expired");

  const role = challenge.approved_role;
  const actorId = challenge.approved_device_id;
  let grantVersion = 0;
  let effectiveGrantExp = null;

  if (role === "admin") {
    if (!config.adminKeysMap.has(actorId)) throw new ApiError(403, "access_denied");
  } else if (role === "member") {
    // single mode is admin-only: never issue a member session.
    if (config.mode !== "multi") throw new ApiError(403, "single_mode_only");
    const grant = await repo.getGrant(actorId);
    if (!grant) throw new ApiError(403, "access_denied");
    if (grant.status === "revoked" || grant.status === "blocked") throw new ApiError(403, "device_revoked");
    if (grant.status !== "active") throw new ApiError(403, "access_denied");
    if (grant.expires_at !== null && grant.expires_at !== undefined && grant.expires_at <= now) {
      throw new ApiError(403, "access_denied");
    }
    if (Number(grant.grant_version) !== Number(challenge.approved_grant_version)) {
      throw new ApiError(403, "device_revoked");
    }
    grantVersion = Number(grant.grant_version);
    effectiveGrantExp = grant.expires_at ?? null;
  } else {
    throw new ApiError(403, "access_denied");
  }

  const sessionExpiresAt = effectiveGrantExp === null
    ? now + config.sessionTtlMs
    : Math.min(now + config.sessionTtlMs, effectiveGrantExp);
  if (!Number.isFinite(sessionExpiresAt) || sessionExpiresAt <= now) {
    throw new ApiError(403, "access_denied");
  }

  const sessionId = await deriveSessionId(config.sessionSecretBytes, config.origin, sid);
  const sessionHandle = await sessionHandleOf(config.origin, sessionId);
  const cookieValue = await signSessionCookie(sessionId, config.sessionSecretBytes, config.origin);
  const ttlSeconds = Math.max(1, Math.floor((sessionExpiresAt - now) / 1000));
  const currentIp = clientIpOf(request) || challenge.client_ip;
  const currentUa = clientUaOf(request) || challenge.client_ua;

  const results = await runBatch(repo.finalizePoll({
    sid,
    bindHash,
    now,
    sessionId,
    sessionHandle,
    role,
    actorId,
    grantVersion,
    adminKeysHash: config.adminKeysHash,
    expiresAt: sessionExpiresAt,
    clientIp: currentIp,
    clientUa: currentUa,
  }));

  if (changesOf(results[0]) === 0) throw new ApiError(410, "challenge_expired");

  const headers = new Headers();
  headers.append("set-cookie", sessionCookieHeader(cookieValue, ttlSeconds));
  headers.append("set-cookie", clearBindCookieHeader());
  return jsonResponse(
    {
      ok: true,
      status: "approved",
      role,
      expires_at: sessionExpiresAt,
      serverNow: now,
      next: sanitizeNext(body.next, config.origin),
    },
    200,
    headers,
  );
}

async function handleProbe(request, config, repo) {
  requirePost(request);
  const { body } = await readJsonBody(request);
  if (!validSid(body.sid)) throw new ApiError(400, "invalid_request");
  const now = Date.now();
  const challenge = await repo.getChallenge(body.sid);
  if (
    !challenge ||
    challenge.expires_at <= now ||
    challenge.status === "consumed" ||
    challenge.status === "denied"
  ) {
    throw new ApiError(410, "challenge_expired");
  }

  let deviceId = "";
  let fingerprint = "";
  if (typeof body.device_pubkey === "string" && body.device_pubkey.length > 0) {
    let identity;
    try {
      identity = await deriveDeviceIdentity(body.device_pubkey);
    } catch {
      throw new ApiError(400, "invalid_request");
    }
    deviceId = identity.deviceId;
    fingerprint = identity.fingerprint;
    if (body.device_id !== undefined && body.device_id !== deviceId) {
      throw new ApiError(400, "invalid_request");
    }
  } else if (typeof body.device_id === "string" && validDeviceId(body.device_id)) {
    deviceId = body.device_id;
  }

  let status = "none";
  const adminKid = typeof body.admin_kid === "string" ? body.admin_kid : "";
  if (adminKid && config.adminKeysMap.has(adminKid)) {
    status = "admin";
  } else if (deviceId) {
    const [grant, pendingRequest] = await Promise.all([
      repo.getGrant(deviceId),
      repo.getRequest(deviceId),
    ]);
    if (grant?.status === "blocked" || pendingRequest?.status === "blocked") {
      status = "blocked";
    } else if (
      config.mode === "multi" &&
      grant?.status === "active" &&
      (grant.expires_at === null || grant.expires_at === undefined || grant.expires_at > now)
    ) {
      status = "member";
    } else if (config.mode === "multi" && pendingRequest?.status === "pending") {
      status = "pending";
    } else {
      status = "none";
    }
  }

  return jsonResponse({
    ok: true,
    origin: config.origin,
    site_name: config.siteName,
    sid: challenge.sid,
    verify_code: challenge.verify_code,
    client_ip: challenge.client_ip,
    client_geo: challenge.client_geo,
    client_ua: challenge.client_ua,
    mode: config.mode,
    status,
    device_id: deviceId,
    fingerprint,
    challenge_status: challenge.status,
    expires_at: challenge.expires_at,
    serverNow: now,
  });
}

async function handleApprove(request, config, repo, configCtx) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  if (!validSid(body.sid)) throw new ApiError(400, "invalid_request");
  if (typeof body.verify_code !== "string" || !/^\d{2}-\d{2}$/.test(body.verify_code)) {
    throw new ApiError(400, "invalid_request");
  }
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: "login_approve",
    apiPath: "/__scanlatch/approve",
    fields: { sid: body.sid, verifyCode: body.verify_code },
    now,
  });

  let grantVersion = null;
  let grantExp = null;
  if (signed.signer.role === "member") {
    // single mode is admin-only: a member key must not approve a login.
    if (config.mode !== "multi") throw new ApiError(403, "single_mode_only");
    const grant = await repo.getGrant(signed.actorId);
    if (!grant) throw new ApiError(403, "access_denied");
    if (grant.status === "revoked" || grant.status === "blocked") throw new ApiError(403, "device_revoked");
    if (grant.status !== "active") throw new ApiError(403, "access_denied");
    if (grant.expires_at !== null && grant.expires_at !== undefined && grant.expires_at <= now) {
      throw new ApiError(403, "access_denied");
    }
    if (grant.device_pubkey !== signed.signer.devicePubkey) throw new ApiError(403, "access_denied");
    grantVersion = Number(grant.grant_version);
    grantExp = grant.expires_at ?? null;
  }

  const challenge = await repo.getChallenge(body.sid);
  if (!challenge || challenge.expires_at <= now || challenge.status !== "pending") {
    throw new ApiError(410, "challenge_expired");
  }
  if (!constantTimeEqual(challenge.verify_code, body.verify_code)) {
    throw new ApiError(400, "verify_code_mismatch");
  }

  const results = await runBatch(repo.approveLogin({
    sid: body.sid,
    verifyCode: body.verify_code,
    role: signed.signer.role,
    actorId: signed.actorId,
    grantVersion,
    grantExp,
    now,
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
    clientIp: clientIpOf(request),
  }));
  if (changesOf(results[0]) === 0) throw new ApiError(410, "challenge_expired");

  return jsonResponse({
    ok: true,
    status: "approved",
    role: signed.signer.role,
    actor_id: signed.actorId,
    serverNow: now,
  });
}

async function handleApply(request, config, ctx, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: "access_apply",
    apiPath: "/__scanlatch/apply",
    fields: {},
    now,
  });
  // Mode checks run only after authentication, so single mode is never an
  // unauthenticated oracle.
  if (config.mode !== "multi") throw new ApiError(403, "single_mode_only");
  if (signed.signer.role !== "member") throw new ApiError(403, "access_denied");

  const deviceId = signed.actorId;
  const ip = clientIpOf(request);

  const [existing, existingGrant] = await Promise.all([
    repo.getRequest(deviceId),
    repo.getGrant(deviceId),
  ]);
  if (existing?.status === "blocked" || existingGrant?.status === "blocked") {
    throw new ApiError(403, "access_denied");
  }

  // The grant row is the single source of truth for "still has access".
  // `approved` request rows left over from a previously revoked grant must not
  // count as active.
  // An expired grant is no longer "active": the member must be able to re-apply.
  const alreadyActive = existingGrant?.status === "active" &&
    (existingGrant.expires_at === null || existingGrant.expires_at === undefined || existingGrant.expires_at > now);

  const remark = sanitizeRemark(body.remark);
  const rateSince = now - APPLY_RATE_WINDOW_MS;
  const results = await runBatch(repo.applyAccess({
    deviceId,
    devicePubkey: signed.signer.devicePubkey,
    fingerprint: signed.signer.fingerprint,
    remark,
    clientIp: ip,
    now,
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
    rateSince,
    maxApplies: APPLY_RATE_MAX,
    maxPending: MAX_PENDING_REQUESTS,
  }));
  if (changesOf(results[0]) === 0) {
    // The per-IP rate limit and the queue cap are both folded into the
    // conditional INSERT; re-read only to report the precise error code.
    const recent = await repo.countRecentAppliesByIp(ip, rateSince);
    if (recent >= APPLY_RATE_MAX) {
      throw new ApiError(429, "rate_limited", { headers: { "Retry-After": "60" } });
    }
    const pendingTotal = await repo.countPendingRequests();
    if (pendingTotal >= MAX_PENDING_REQUESTS) {
      throw new ApiError(429, "queue_full", { headers: { "Retry-After": "300" } });
    }
    throw new ApiError(429, "rate_limited", { headers: { "Retry-After": "60" } });
  }

  const finalRequest = await repo.getRequest(deviceId);
  const finalStatus = finalRequest?.status ?? "pending";
  if (finalStatus === "blocked") throw new ApiError(403, "access_denied");

  const isNewApplication = !existing
    || existing.status === "rejected"
    || existing.status === "revoked"
    || (existing.status === "approved" && !alreadyActive);
  if (isNewApplication && finalStatus === "pending" && config.notifyWebhook) {
    const text = buildApplyNotification({
      origin: config.origin,
      fingerprint: signed.signer.fingerprint,
      remark,
      createdAt: now,
    });
    const task = sendWebhook(config.notifyWebhook, text).catch(() => {});
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
    else void task;
  }

  return jsonResponse({ ok: true, status: finalStatus, serverNow: now });
}

/* ---------------------- v2: member self-service --------------------------- */

/**
 * Derive the member-facing status from the grant + request rows. The enum is
 * fixed: active | pending | rejected | revoked | blocked | unknown.
 */
function memberStatusOf(grant, requestRow, now, mode) {
  const grantStatus = typeof grant?.status === "string" ? grant.status : "";
  const requestStatus = typeof requestRow?.status === "string" ? requestRow.status : "";
  const policyId = grant?.policy_id ?? null;
  const expiresAt = grant?.expires_at ?? null;
  const base = { policyId, expiresAt };
  if (grantStatus === "blocked" || requestStatus === "blocked") return { status: "blocked", ...base };
  const grantUnexpired = expiresAt === null || expiresAt === undefined || Number(expiresAt) > now;
  if (mode === "multi" && grantStatus === "active" && grantUnexpired) {
    return { status: "active", ...base };
  }
  // Everything below only applies to multi mode (single mode is admin-only:
  // a historical pending/rejected request must never read as a live state —
  // same rule as /probe).
  if (mode === "multi") {
    if (requestStatus === "pending") return { status: "pending", ...base };
    if (requestStatus === "rejected") return { status: "rejected", ...base };
  }
  // An expired active grant is no longer usable: report it as revoked.
  if ((grantStatus === "active" && !grantUnexpired) || grantStatus === "revoked" || requestStatus === "revoked") {
    return { status: "revoked", ...base };
  }
  return { status: "unknown", ...base };
}

/**
 * Hardware-signed read-only status for the signer's own device. Uses the same
 * scanlatch-v1 envelope (member signature over actor_id === derived device_id)
 * and burns the nonce so a captured request cannot be replayed.
 */
async function handleMemberStatus(request, config, ctx, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: MEMBER_STATUS_ACTION,
    apiPath: MEMBER_STATUS_PATH,
    fields: {},
    now,
  });
  if (signed.signer.role !== "member") throw new ApiError(401, "invalid_signature");

  await runBatch(repo.consumeNonce(signed.nonce, signed.nonceExpiresAt));
  const [grant, requestRow] = await Promise.all([
    repo.getGrant(signed.actorId),
    repo.getRequest(signed.actorId),
  ]);
  const state = memberStatusOf(grant, requestRow, now, config.mode);
  const policy = state.policyId ? await repo.getPolicy(state.policyId) : null;
  scheduleCleanup(ctx, repo, now, config.origin, config.auditRetentionMs);

  return jsonResponse({
    ok: true,
    origin: config.origin,
    site_name: config.siteName,
    mode: config.mode,
    device_id: signed.actorId,
    fingerprint: signed.signer.fingerprint,
    status: state.status,
    policy_id: state.policyId,
    policy_name: policy ? policy.name : null,
    expires_at: state.expiresAt,
    serverNow: now,
  });
}

/**
 * Member-initiated leave (active grant) or application withdrawal (pending
 * request). One D1 batch performs every state change, the audit insert and the
 * nonce consumption. An optional admin webhook is sent asynchronously.
 */
async function handleMemberLeave(request, config, ctx, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: MEMBER_LEAVE_ACTION,
    apiPath: MEMBER_LEAVE_PATH,
    fields: {},
    now,
  });
  if (signed.signer.role !== "member") throw new ApiError(401, "invalid_signature");
  const deviceId = signed.actorId;

  // Read-only hints for the webhook text and the response. The batch itself
  // re-checks the row state in SQL, so a concurrent decision cannot cause a
  // wrong transition.
  const [grantBefore, requestBefore] = await Promise.all([
    repo.getGrant(deviceId),
    repo.getRequest(deviceId),
  ]);
  // Hint only: an expired active grant is not a live authorisation, so the
  // webhook text must not say prior_status "active" for it. The batch repeats
  // the same expiry guard in SQL.
  const grantUnexpiredActive = grantBefore?.status === "active" &&
    (grantBefore.expires_at === null || grantBefore.expires_at === undefined ||
      Number(grantBefore.expires_at) > now);
  const hintStatus = grantUnexpiredActive
    ? "active"
    : requestBefore?.status === "pending" ? "pending" : "none";
  const hintRemark = String(
    (hintStatus === "active" ? grantBefore?.remark : requestBefore?.remark) ?? "",
  ).slice(0, 200);

  const results = await runBatch(repo.memberLeave({
    deviceId,
    fingerprint: signed.signer.fingerprint,
    clientIp: clientIpOf(request),
    now,
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  // results: [auditLeave, grant, sessions, requestFromActive, auditWithdraw, requestPending, nonce]
  const revokedGrant = changesOf(results[1]) > 0;
  const withdrew = changesOf(results[5]) > 0;
  const priorStatus = revokedGrant ? "active" : withdrew ? "pending" : "none";

  if (priorStatus !== "none") {
    scheduleAdminWebhook(ctx, config, buildMemberLeaveNotification({
      origin: config.origin,
      priorStatus,
      fingerprint: signed.signer.fingerprint,
      remark: hintRemark,
      at: now,
    }));
  }

  return jsonResponse({
    ok: true,
    origin: config.origin,
    site_name: config.siteName,
    mode: config.mode,
    device_id: deviceId,
    fingerprint: signed.signer.fingerprint,
    prior_status: priorStatus,
    changed: priorStatus !== "none",
    serverNow: now,
  });
}

function publicAuditRow(row) {
  let detail = {};
  try {
    detail = JSON.parse(row.detail_json || "{}");
  } catch {
    detail = {};
  }
  return {
    id: row.id,
    event_type: row.event_type,
    actor_id: row.actor_id,
    target_id: row.target_id,
    detail,
    client_ip: row.client_ip,
    created_at: row.created_at,
  };
}

async function handleAdminList(request, config, ctx, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: "admin_list",
    apiPath: "/__scanlatch/admin/list",
    fields: {},
    now,
  });
  await runBatch(repo.consumeNonce(signed.nonce, signed.nonceExpiresAt));
  scheduleCleanup(ctx, repo, now, config.origin, config.auditRetentionMs);

  const [pendingRows, grantRows, auditRows] = await Promise.all([
    repo.listPendingRequests(),
    repo.listGrants(),
    repo.listAudit(30),
  ]);

  return jsonResponse({
    ok: true,
    origin: config.origin,
    site_name: config.siteName,
    mode: config.mode,
    serverNow: now,
    pending: pendingRows.map((row) => ({
      device_id: row.device_id,
      device_pubkey: row.device_pubkey,
      fingerprint: row.fingerprint,
      remark: row.remark,
      status: row.status,
      client_ip: row.client_ip,
      created_at: row.created_at,
      updated_at: row.updated_at,
      policy_id: row.policy_id ?? null,
    })),
    pending_count: pendingRows.length,
    grants: grantRows.map((row) => ({
      device_id: row.device_id,
      fingerprint: row.fingerprint,
      remark: row.remark,
      status: row.status,
      grant_version: row.grant_version,
      expires_at: row.expires_at,
      granted_by_kid: row.granted_by_kid,
      created_at: row.created_at,
      updated_at: row.updated_at,
      policy_id: row.policy_id ?? null,
    })),
    audit: auditRows.map(publicAuditRow),
  });
}

function parseGrantExpiryRaw(raw) {
  if (raw === undefined || raw === null || raw === "") return null;
  const n = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isSafeInteger(n)) return NaN;
  return n;
}

async function handleAdminDecide(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  if (!validTargetId(body.target_device_id)) throw new ApiError(400, "invalid_request");
  if (!["approve", "reject", "block"].includes(body.decision)) {
    throw new ApiError(400, "invalid_decision");
  }
  const now = Date.now();
  const decision = body.decision;
  const grantExpRaw = parseGrantExpiryRaw(body.grant_exp_ms);
  if (decision === "approve") {
    if (grantExpRaw !== null && (Number.isNaN(grantExpRaw) || grantExpRaw <= now)) {
      throw new ApiError(400, "invalid_grant_exp");
    }
  } else if (grantExpRaw !== null) {
    throw new ApiError(400, "invalid_grant_exp");
  }
  const grantExpLine = grantExpRaw === null ? "" : String(grantExpRaw);
  const decidedStatus = decision === "approve" ? "approved" : decision === "reject" ? "rejected" : "blocked";

  // policy_id compatibility contract (v1.0.0 clients omit the field):
  //   undefined  -> leave the grant's template untouched (never clear it)
  //   null / ""  -> normalize to SQL NULL (back to v1 compatible access)
  //   non-empty  -> must be a valid existing template id (checked below)
  let policyApply = false;
  let policyId = null;
  if (body.policy_id !== undefined) {
    if (body.policy_id === null || body.policy_id === "") {
      policyApply = true;
      policyId = null;
    } else if (typeof body.policy_id === "string" && validPolicyId(body.policy_id)) {
      policyApply = true;
      policyId = body.policy_id;
    } else {
      throw new ApiError(400, "invalid_policy_id");
    }
    if (decision !== "approve") throw new ApiError(400, "invalid_request");
  }

  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: "admin_decide",
    apiPath: "/__scanlatch/admin/decide",
    fields: {
      targetDeviceId: body.target_device_id,
      decision,
      grantExpMs: grantExpLine,
    },
    now,
  });
  if (policyApply && config.mode !== "multi") throw new ApiError(403, "single_mode_only");

  const detail = { decision, grant_exp_ms: grantExpRaw };
  if (policyApply) detail.policy_id = policyId;

  const results = await runBatch(repo.adminDecide({
    decision,
    decidedStatus,
    targetDeviceId: body.target_device_id,
    actorId: signed.actorId,
    now,
    grantExp: grantExpRaw,
    policyApply,
    policyId,
    detailJson: JSON.stringify(detail),
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  if (changesOf(results[0]) === 0) {
    if (policyApply && policyId) {
      const still = await repo.getPolicy(policyId);
      if (!still) throw new ApiError(404, "policy_not_found");
    }
    throw new ApiError(409, "already_decided");
  }

  const response = {
    ok: true,
    decision,
    target_device_id: body.target_device_id,
    grant_exp_ms: grantExpRaw,
    serverNow: now,
  };
  if (policyApply) response.policy_id = policyId;
  return jsonResponse(response);
}

async function handleAdminRevoke(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  if (!validTargetId(body.target_device_id)) throw new ApiError(400, "invalid_request");
  if (body.decision !== undefined && body.decision !== "" && body.decision !== "revoke" && body.decision !== "renew") {
    throw new ApiError(400, "invalid_decision");
  }
  const now = Date.now();
  const isRenew = body.decision === "renew";
  const payloadDecision = body.decision === "renew" || body.decision === "revoke" ? body.decision : "";
  let grantExp = null;
  if (isRenew) {
    grantExp = parseGrantExpiryRaw(body.grant_exp_ms);
    if (grantExp !== null && (Number.isNaN(grantExp) || grantExp <= now)) {
      throw new ApiError(400, "invalid_grant_exp");
    }
  } else if (body.grant_exp_ms !== undefined && body.grant_exp_ms !== null && body.grant_exp_ms !== "") {
    throw new ApiError(400, "invalid_grant_exp");
  }
  const grantExpLine = isRenew && grantExp !== null ? String(grantExp) : "";

  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: "admin_revoke",
    apiPath: "/__scanlatch/admin/revoke",
    fields: {
      targetDeviceId: body.target_device_id,
      decision: payloadDecision,
      grantExpMs: grantExpLine,
    },
    now,
  });

  // No pre-read: the batch (grant UPDATE + audit + nonce INSERT) always runs,
  // so a verified 404/409 also consumes the nonce. A captured request can
  // therefore never be replayed. Only when the UPDATE matched 0 rows do we
  // re-read the grant to tell "missing" apart from "not active".
  const classifyGrantMiss = async () => {
    const grant = await repo.getGrant(body.target_device_id);
    if (!grant) throw new ApiError(404, "grant_not_found");
    throw new ApiError(409, "grant_not_active");
  };

  if (isRenew) {
    const results = await runBatch(repo.adminRenew({
      targetDeviceId: body.target_device_id,
      grantExp,
      actorId: signed.actorId,
      now,
      detailJson: JSON.stringify({ decision: "renew", grant_exp_ms: grantExp }),
      clientIp: clientIpOf(request),
      nonce: signed.nonce,
      nonceExpiresAt: signed.nonceExpiresAt,
    }));
    if (changesOf(results[0]) === 0) await classifyGrantMiss();
    return jsonResponse({
      ok: true,
      action: "renew",
      target_device_id: body.target_device_id,
      grant_exp_ms: grantExp,
      serverNow: now,
    });
  }

  const results = await runBatch(repo.adminRevoke({
    targetDeviceId: body.target_device_id,
    actorId: signed.actorId,
    now,
    detailJson: JSON.stringify({ reason: "admin_revoke" }),
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  if (changesOf(results[0]) === 0) await classifyGrantMiss();
  return jsonResponse({
    ok: true,
    action: "revoke",
    target_device_id: body.target_device_id,
    serverNow: now,
  });
}

/**
 * Site-wide purge: revoke all grants (+grant_version), close pending/approved
 * requests, revoke every live browser session and write a `site_purged` audit
 * row — all in one D1 batch() with the nonce consumption.
 */
async function handleAdminPurge(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: "admin_purge",
    apiPath: "/__scanlatch/admin/purge",
    fields: {},
    now,
  });

  await runBatch(repo.adminPurge({
    actorId: signed.actorId,
    now,
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));

  return jsonResponse({
    ok: true,
    action: "purge",
    origin: config.origin,
    serverNow: now,
  });
}

function parseAuditLimit(raw) {
  if (raw === undefined || raw === null || raw === "") return AUDIT_PAGE_DEFAULT_LIMIT;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 1 || raw > AUDIT_PAGE_MAX_LIMIT) {
    throw new ApiError(400, "invalid_limit");
  }
  return raw;
}

function parseAuditBeforeId(raw) {
  if (raw === undefined || raw === null || raw === "") return null;
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 1) {
    throw new ApiError(400, "invalid_request");
  }
  return raw;
}

/**
 * Cursor-paginated, category-filtered audit log read (admin signed).
 * Returns items / has_more / next_before_id for gapless infinite scroll.
 */
async function handleAdminAuditList(request, config, ctx, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const category = body.category === undefined || body.category === null || body.category === ""
    ? "all"
    : body.category;
  if (!isAuditCategory(category)) throw new ApiError(400, "invalid_category");
  const limit = parseAuditLimit(body.limit);
  const beforeId = parseAuditBeforeId(body.before_id);

  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: AUDIT_LIST_ACTION,
    apiPath: AUDIT_LIST_PATH,
    fields: {
      targetDeviceId: beforeId === null ? "" : String(beforeId),
      decision: category,
      grantExpMs: String(limit),
    },
    now,
  });
  await runBatch(repo.consumeNonce(signed.nonce, signed.nonceExpiresAt));
  scheduleCleanup(ctx, repo, now, config.origin, config.auditRetentionMs);

  const page = await repo.listAuditPage({ limit, beforeId, category });
  return jsonResponse({
    ok: true,
    origin: config.origin,
    site_name: config.siteName,
    serverNow: now,
    category,
    limit,
    items: page.rows.map(publicAuditRow),
    has_more: page.hasMore,
    next_before_id: page.nextBeforeId,
  });
}

/** Validate the delete request into a signing plan shared by client and server. */
function parseAuditDeleteRequest(body) {
  let ids = null;
  if (body.ids !== undefined && body.ids !== null) {
    if (!Array.isArray(body.ids) || body.ids.length < 1 || body.ids.length > AUDIT_DELETE_MAX_IDS) {
      throw new ApiError(400, "invalid_request");
    }
    const unique = new Set();
    for (const value of body.ids) {
      if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
        throw new ApiError(400, "invalid_request");
      }
      unique.add(value);
    }
    ids = [...unique].sort((a, b) => a - b);
  }
  const clearAll = body.clear_all === true;
  const rawCategory = body.category === undefined || body.category === null || body.category === ""
    ? null
    : body.category;
  if (rawCategory !== null && !isAuditCategory(rawCategory)) {
    throw new ApiError(400, "invalid_category");
  }
  if (ids !== null) {
    return { mode: "ids", ids, category: null, signTarget: ids.join(","), signDecision: "ids" };
  }
  if (clearAll) {
    return { mode: "clear_all", ids: null, category: null, signTarget: "", signDecision: "clear_all" };
  }
  if (rawCategory !== null && rawCategory !== "all") {
    return { mode: "category", ids: null, category: rawCategory, signTarget: rawCategory, signDecision: "category" };
  }
  throw new ApiError(400, "invalid_request");
}

/**
 * Delete audit rows of the current origin: explicit ids, a category filter or
 * clear_all. Signed with the dedicated admin_audit_delete action; the nonce
 * is consumed in the same batch as the DELETE.
 */
async function handleAdminAuditDelete(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const plan = parseAuditDeleteRequest(body);
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: AUDIT_DELETE_ACTION,
    apiPath: AUDIT_DELETE_PATH,
    fields: {
      targetDeviceId: plan.signTarget,
      decision: plan.signDecision,
      grantExpMs: "",
    },
    now,
  });

  const results = await runBatch(repo.adminAuditDelete({
    mode: plan.mode,
    ids: plan.ids,
    category: plan.category,
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  return jsonResponse({
    ok: true,
    mode: plan.mode,
    deleted_count: changesOf(results[0]),
    serverNow: now,
  });
}

/** Fire-and-forget admin notification; webhook failure never blocks the caller. */
function scheduleAdminWebhook(ctx, config, text) {
  if (!config.notifyWebhook) return;
  const task = sendWebhook(config.notifyWebhook, text).catch(() => {});
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
  else void task;
}

async function handleLogout(request, config, ctx, repo) {
  requirePost(request);
  requireBrowserOrigin(request, config);
  const now = Date.now();
  const raw = readCookie(request, SESSION_COOKIE);
  const sessionId = raw ? await verifySessionCookie(raw, config.sessionSecretBytes, config.origin) : null;

  if (sessionId) {
    const session = await repo.getSession(sessionId);
    if (session && session.revoked_at === null) {
      const sessionHandle = await sessionHandleOf(config.origin, sessionId);
      const ip = clientIpOf(request);
      const results = await runBatch(repo.revokeSession({
        sessionId,
        sessionHandle,
        actorId: session.actor_id,
        now,
        clientIp: ip,
      }));
      // Keep the existing session_revoked audit; additionally tell the admin
      // when a member logs out of a browser session (16-hex handle only).
      if (
        changesOf(results[0]) > 0 &&
        session.role === "member" &&
        config.notifyWebhook
      ) {
        scheduleAdminWebhook(ctx, config, buildMemberLogoutNotification({
          origin: config.origin,
          memberId: session.actor_id,
          sessionHandle,
          ip,
          at: now,
        }));
      }
    }
  }

  const headers = new Headers();
  headers.append("set-cookie", clearSessionCookieHeader());
  headers.append("set-cookie", clearBindCookieHeader());
  if (acceptsHtml(request.headers.get("Accept"))) {
    // A native same-origin form post: redirect the browser back to the
    // scanner page instead of showing a JSON document.
    headers.set("Location", "/__scanlatch/login");
    headers.set("Cache-Control", "no-store");
    headers.set("X-Content-Type-Options", "nosniff");
    return new Response(null, { status: 303, headers });
  }
  return jsonResponse({ ok: true, serverNow: now }, 200, headers);
}

/* -------------------- v2: policy templates & sessions -------------------- */

/** Compact, whitelisted device hint derived from the raw User-Agent (<= 48 chars). */
function uaHintOf(rawUa) {
  const ua = typeof rawUa === "string" ? rawUa : "";
  if (!ua.trim()) return "未知设备";
  let browser = "客户端";
  if (/Edg\//i.test(ua) || /EdgA\//i.test(ua) || /EdgiOS\//i.test(ua)) browser = "Edge";
  else if (/OPR\//i.test(ua)) browser = "Opera";
  else if (/Firefox\//i.test(ua) || /FxiOS\//i.test(ua)) browser = "Firefox";
  else if (/Chrome\//i.test(ua) || /CriOS\//i.test(ua)) browser = "Chrome";
  else if (/Safari\//i.test(ua)) browser = "Safari";
  let platform = "未知平台";
  if (/iPhone|iPad|iPod/i.test(ua)) platform = "iOS";
  else if (/Android/i.test(ua)) platform = "Android";
  else if (/Windows/i.test(ua)) platform = "Windows";
  else if (/Mac OS X|Macintosh/i.test(ua)) platform = "macOS";
  else if (/Linux/i.test(ua)) platform = "Linux";
  return cleanText(`${browser} · ${platform}`, 48) || "未知设备";
}

/** One-way session handle: sha256(origin + ":" + session_id) hex, first 16 chars. */
async function sessionHandleOf(origin, sessionId) {
  const digest = await sha256(utf8(`${origin}:${sessionId}`));
  return bytesToHex(digest).slice(0, 16);
}

function parseStoredStringList(text) {
  try {
    const value = JSON.parse(String(text ?? "[]"));
    return Array.isArray(value) ? value.filter((item) => typeof item === "string") : [];
  } catch {
    return [];
  }
}

function publicPolicyRow(row) {
  return {
    policy_id: row.policy_id,
    name: row.name,
    description: row.description || "",
    allow_paths: parseStoredStringList(row.allow_paths_json),
    deny_paths: parseStoredStringList(row.deny_paths_json),
    methods: parseStoredStringList(row.methods_json),
    active_grants: Number(row.active_grants ?? 0),
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

async function handleAdminPolicyList(request, config, ctx, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: POLICY_LIST_ACTION,
    apiPath: POLICY_LIST_PATH,
    fields: {},
    now,
  });
  await runBatch(repo.consumeNonce(signed.nonce, signed.nonceExpiresAt));
  scheduleCleanup(ctx, repo, now, config.origin, config.auditRetentionMs);
  const rows = await repo.listPolicies();
  return jsonResponse({
    ok: true,
    origin: config.origin,
    mode: config.mode,
    serverNow: now,
    policies: rows.map(publicPolicyRow),
    count: rows.length,
  });
}

async function handleAdminPolicyUpsert(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const policyId = body.policy_id;
  if (!validPolicyId(policyId)) throw new ApiError(400, "invalid_policy_id");
  const name = typeof body.name === "string" ? cleanText(body.name, 60) : "";
  if (!name) throw new ApiError(400, "invalid_request");
  const description = typeof body.description === "string" ? cleanText(body.description, 200) : "";
  if (body.description !== undefined && body.description !== null && typeof body.description !== "string") {
    throw new ApiError(400, "invalid_request");
  }
  const allow = validatePolicyPaths(body.allow_paths === undefined ? [] : body.allow_paths);
  if (!allow.ok) throw new ApiError(400, "invalid_path");
  const deny = validatePolicyPaths(body.deny_paths === undefined ? [] : body.deny_paths);
  if (!deny.ok) throw new ApiError(400, "invalid_path");
  const methods = validatePolicyMethods(body.methods === undefined ? ["*"] : body.methods);
  if (!methods.ok) throw new ApiError(400, "invalid_method");

  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: POLICY_UPSERT_ACTION,
    apiPath: POLICY_UPSERT_PATH,
    fields: { targetDeviceId: policyId },
    now,
  });
  if (config.mode !== "multi") throw new ApiError(403, "single_mode_only");
  const existing = await repo.getPolicy(policyId);
  await runBatch(repo.adminPolicyUpsert({
    policyId,
    name,
    description,
    allowPathsJson: JSON.stringify(allow.paths),
    denyPathsJson: JSON.stringify(deny.paths),
    methodsJson: JSON.stringify(methods.methods),
    actorId: signed.actorId,
    now,
    detailJson: JSON.stringify({
      policy_id: policyId,
      created: !existing,
      allow_paths: allow.paths.length,
      deny_paths: deny.paths.length,
      methods: methods.methods.length,
    }),
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  return jsonResponse({ ok: true, policy_id: policyId, created: !existing, serverNow: now });
}

async function handleAdminPolicyDelete(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const policyId = body.policy_id;
  if (!validPolicyId(policyId)) throw new ApiError(400, "invalid_policy_id");
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: POLICY_DELETE_ACTION,
    apiPath: POLICY_DELETE_PATH,
    fields: { targetDeviceId: policyId },
    now,
  });
  if (config.mode !== "multi") throw new ApiError(403, "single_mode_only");

  const results = await runBatch(repo.adminPolicyDelete({
    policyId,
    actorId: signed.actorId,
    now,
    detailJson: JSON.stringify({ policy_id: policyId }),
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  if (changesOf(results[0]) === 0) {
    // Lost a race against a concurrent approve: re-check strongly.
    const still = await repo.getPolicy(policyId);
    if (!still) throw new ApiError(404, "policy_not_found");
    const activeNow = await repo.countActiveGrantsForPolicy(policyId);
    throw new ApiError(409, "policy_in_use", { extra: { active_grants: activeNow } });
  }
  return jsonResponse({ ok: true, policy_id: policyId, serverNow: now });
}

/** Switch the template of an existing ACTIVE grant (multi mode only). */
async function handleAdminGrantPolicy(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  if (!validTargetId(body.target_device_id)) throw new ApiError(400, "invalid_request");
  let policyId = null;
  if (body.policy_id === undefined || body.policy_id === null || body.policy_id === "") {
    policyId = null;
  } else if (typeof body.policy_id === "string" && validPolicyId(body.policy_id)) {
    policyId = body.policy_id;
  } else {
    throw new ApiError(400, "invalid_policy_id");
  }
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: GRANT_POLICY_ACTION,
    apiPath: GRANT_POLICY_PATH,
    fields: { targetDeviceId: body.target_device_id, decision: "policy" },
    now,
  });
  if (config.mode !== "multi") throw new ApiError(403, "single_mode_only");

  const results = await runBatch(repo.adminGrantPolicy({
    targetDeviceId: body.target_device_id,
    policyId,
    actorId: signed.actorId,
    now,
    detailJson: JSON.stringify({ decision: "policy", policy_id: policyId }),
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  if (changesOf(results[0]) === 0) {
    if (policyId) {
      const still = await repo.getPolicy(policyId);
      if (!still) throw new ApiError(404, "policy_not_found");
    }
    const grant = await repo.getGrant(body.target_device_id);
    if (!grant) throw new ApiError(404, "grant_not_found");
    throw new ApiError(409, "grant_not_active");
  }
  return jsonResponse({
    ok: true,
    target_device_id: body.target_device_id,
    policy_id: policyId,
    serverNow: now,
  });
}

/**
 * Edit a grant's remark (any grant status) in one batch: grants.remark, the
 * request-row mirror when present, one audit row and the consumed nonce.
 */
async function handleAdminGrantRemark(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  if (!validTargetId(body.target_device_id)) throw new ApiError(400, "invalid_request");
  const remark = parseAdminRemark(body.remark);
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: GRANT_REMARK_ACTION,
    apiPath: GRANT_REMARK_PATH,
    fields: { targetDeviceId: body.target_device_id, decision: "remark" },
    now,
  });

  const results = await runBatch(repo.adminGrantRemark({
    targetDeviceId: body.target_device_id,
    remark,
    actorId: signed.actorId,
    now,
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  // results[1] is the grant UPDATE, chained to the audit INSERT.
  if (changesOf(results[1]) === 0) throw new ApiError(404, "grant_not_found");
  return jsonResponse({
    ok: true,
    target_device_id: body.target_device_id,
    remark,
    serverNow: now,
  });
}

/**
 * Delete ONE revoked grant row (plus its revoked request row, if any). Active
 * and blocked grants are refusals: an active grant must be revoked first and
 * a blocked device must never launder its block through a delete.
 */
async function handleAdminGrantDelete(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  if (!validTargetId(body.target_device_id)) throw new ApiError(400, "invalid_request");
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: GRANT_DELETE_ACTION,
    apiPath: GRANT_DELETE_PATH,
    fields: { targetDeviceId: body.target_device_id, decision: "delete" },
    now,
  });

  const results = await runBatch(repo.adminGrantDelete({
    targetDeviceId: body.target_device_id,
    actorId: signed.actorId,
    now,
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  // results[1] is the grant DELETE, chained to the status='revoked' audit INSERT.
  if (changesOf(results[1]) === 0) {
    const grant = await repo.getGrant(body.target_device_id);
    if (!grant) throw new ApiError(404, "grant_not_found");
    if (grant.status === "blocked") throw new ApiError(409, "grant_blocked");
    throw new ApiError(409, "grant_not_active");
  }
  return jsonResponse({
    ok: true,
    target_device_id: body.target_device_id,
    deleted: 1,
    serverNow: now,
  });
}

async function handleAdminSessionList(request, config, ctx, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: SESSION_LIST_ACTION,
    apiPath: SESSION_LIST_PATH,
    fields: {},
    now,
  });
  await runBatch(repo.consumeNonce(signed.nonce, signed.nonceExpiresAt));
  scheduleCleanup(ctx, repo, now, config.origin, config.auditRetentionMs);
  const rows = await repo.listActiveSessions(now);
  const sessions = [];
  for (const row of rows) {
    sessions.push({
      session_handle: await sessionHandleOf(config.origin, row.session_id),
      role: row.role,
      actor_id: row.actor_id,
      policy_id: row.policy_id ?? null,
      ua_hint: uaHintOf(row.client_ua),
      created_at: row.created_at,
      last_seen_at: row.last_seen_at ?? null,
      expires_at: row.expires_at,
    });
  }
  return jsonResponse({
    ok: true,
    origin: config.origin,
    mode: config.mode,
    serverNow: now,
    sessions,
    count: sessions.length,
  });
}

async function handleAdminSessionRevoke(request, config, repo) {
  requirePost(request);
  const { bytes, body } = await readJsonBody(request);
  const hasHandle = body.session_handle !== undefined && body.session_handle !== null && body.session_handle !== "";
  const hasTargetActor = body.target_actor_id !== undefined && body.target_actor_id !== null && body.target_actor_id !== "";
  // Strict XOR: neither selector used to mean "self", which made an empty body
  // silently revoke every session of the signing administrator. Exactly one
  // selector is now required.
  if (hasHandle === hasTargetActor) throw new ApiError(400, "invalid_request");

  let mode = "session";
  let signTarget = "";
  if (hasHandle) {
    if (typeof body.session_handle !== "string" || !/^[0-9a-f]{16}$/.test(body.session_handle)) {
      throw new ApiError(400, "invalid_request");
    }
    mode = "session";
    signTarget = body.session_handle;
  } else {
    if (typeof body.target_actor_id !== "string" || body.target_actor_id.length < 1 || body.target_actor_id.length > 128) {
      throw new ApiError(400, "invalid_request");
    }
    signTarget = body.target_actor_id;
    if (!signTarget) throw new ApiError(400, "invalid_request");
    mode = "actor";
  }

  const now = Date.now();
  const signed = await verifySignedRequest({
    request,
    bytes,
    body,
    config,
    repo,
    action: SESSION_REVOKE_ACTION,
    apiPath: SESSION_REVOKE_PATH,
    fields: { targetDeviceId: signTarget, decision: mode },
    now,
  });

  let sessionId = null;
  if (mode === "session") {
    // Keyset-paginated scan: no 500-row ceiling on handle lookup.
    const pageSize = 500;
    let cursor = "";
    let done = false;
    while (!done && !sessionId) {
      const rows = await repo.listActiveSessionPage(now, cursor, pageSize);
      for (const row of rows) {
        if ((await sessionHandleOf(config.origin, row.session_id)) === body.session_handle) {
          sessionId = row.session_id;
          break;
        }
      }
      if (rows.length < pageSize) done = true;
      else cursor = rows[rows.length - 1].session_id;
    }
    if (!sessionId) {
      // The signed request is authentic: burn its nonce even though the
      // session lookup failed, so a 404 cannot be replayed.
      await runBatch(repo.consumeNonce(signed.nonce, signed.nonceExpiresAt));
      throw new ApiError(404, "session_not_found");
    }
  }

  const results = await runBatch(repo.adminSessionRevoke({
    mode,
    sessionId: sessionId ?? undefined,
    sessionHandle: hasHandle ? body.session_handle : "",
    targetActorId: mode === "actor" ? signTarget : undefined,
    actorId: signed.actorId,
    now,
    detailJson: JSON.stringify({ reason: "admin_session_revoke", mode }),
    clientIp: clientIpOf(request),
    nonce: signed.nonce,
    nonceExpiresAt: signed.nonceExpiresAt,
  }));
  const revoked = changesOf(results[0]);
  if (revoked === 0) throw new ApiError(404, "session_not_found");
  return jsonResponse({ ok: true, mode, revoked, serverNow: now });
}

/* ------------------------------- dispatcher ------------------------------- */

export async function handleInternal(request, ctx, config, repo, path) {
  try {
    switch (path) {
      case "/__scanlatch/login":
        return await handleLogin(request, config);
      case "/__scanlatch/challenge":
        return await handleChallenge(request, config, ctx, repo);
      case "/__scanlatch/poll":
        return await handlePoll(request, config, repo);
      case "/__scanlatch/probe":
        return await handleProbe(request, config, repo);
      case "/__scanlatch/approve":
        return await handleApprove(request, config, repo);
      case "/__scanlatch/apply":
        return await handleApply(request, config, ctx, repo);
      case "/__scanlatch/admin/list":
        return await handleAdminList(request, config, ctx, repo);
      case "/__scanlatch/admin/decide":
        return await handleAdminDecide(request, config, repo);
      case "/__scanlatch/admin/revoke":
        return await handleAdminRevoke(request, config, repo);
      case "/__scanlatch/admin/purge":
        return await handleAdminPurge(request, config, repo);
      case "/__scanlatch/admin/audit":
        return await handleAdminAuditList(request, config, ctx, repo);
      case "/__scanlatch/admin/audit/delete":
        return await handleAdminAuditDelete(request, config, repo);
      case POLICY_LIST_PATH:
        return await handleAdminPolicyList(request, config, ctx, repo);
      case POLICY_UPSERT_PATH:
        return await handleAdminPolicyUpsert(request, config, repo);
      case POLICY_DELETE_PATH:
        return await handleAdminPolicyDelete(request, config, repo);
      case GRANT_POLICY_PATH:
        return await handleAdminGrantPolicy(request, config, repo);
      case GRANT_REMARK_PATH:
        return await handleAdminGrantRemark(request, config, repo);
      case GRANT_DELETE_PATH:
        return await handleAdminGrantDelete(request, config, repo);
      case SESSION_LIST_PATH:
        return await handleAdminSessionList(request, config, ctx, repo);
      case SESSION_REVOKE_PATH:
        return await handleAdminSessionRevoke(request, config, repo);
      case MEMBER_STATUS_PATH:
        return await handleMemberStatus(request, config, ctx, repo);
      case MEMBER_LEAVE_PATH:
        return await handleMemberLeave(request, config, ctx, repo);
      case "/__scanlatch/logout":
        return await handleLogout(request, config, ctx, repo);
      default:
        throw new ApiError(404, "not_found");
    }
  } catch (error) {
    if (error instanceof ApiError) {
      return apiErrorResponse(error.status, error.code, { extra: error.extra ?? undefined, headers: error.headers ?? undefined });
    }
    throw error;
  }
}

export { ApiError, readCookie, clientIpOf };
