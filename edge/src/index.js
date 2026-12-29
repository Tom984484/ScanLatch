/**
 * ScanLatch edge gate entry points:
 *   Workers: `export default { fetch: withScanLatch(yourHandler) }`
 *   Pages:   `export { onRequest } from ".../edge/src/index.js"`
 */

import { ConfigError, CONFIG_ERROR_HEADER, DbUnavailableError, assertDatabase, loadConfig } from "./config.js";
import { createRepository, ensureSchema } from "./db.js";
import { acceptsHtml, matchesProtectPath, matchesPublicPath, rawPathOf, sanitizeNext, validatePath } from "./origin.js";
import { matchesPathPrefix } from "./path-policy.js";
import {
  SESSION_COOKIE,
  authRequiredResponse,
  handleInternal,
  htmlResponse,
  readCookie,
} from "./routes.js";
import { verifySessionCookie } from "./crypto.js";
import { renderScannerPage } from "./ui.js";
import { renderPolicyForbiddenPage } from "./ui-policy.js";

/** last_seen_at is telemetry only: at most one write per session per 5 minutes. */
const LAST_SEEN_THROTTLE_MS = 5 * 60 * 1000;

let nowProvider = () => Date.now();
/** Test-only clock injection for the gate (age checks, last_seen throttle). */
export function __setNowProviderForTests(fn) {
  nowProvider = typeof fn === "function" ? fn : () => Date.now();
}

function failureResponse(status, code, { configHeader = false } = {}) {
  const headers = {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  };
  if (configHeader) headers[CONFIG_ERROR_HEADER] = code;
  return new Response(JSON.stringify({ error: code }), { status, headers });
}

function configFailure(code) {
  // Never include environment values or key material in the response.
  return failureResponse(503, code, { configHeader: true });
}

function originMismatch() {
  return failureResponse(403, "origin_mismatch", { configHeader: true });
}

function sanitizedHeaders(original, identity) {
  const headers = new Headers(original);
  for (const key of [...headers.keys()]) {
    if (key.toLowerCase().startsWith("x-scanlatch-")) headers.delete(key);
  }
  if (identity) {
    headers.set("X-ScanLatch-Role", identity.role);
    headers.set("X-ScanLatch-Actor-Id", identity.actorId);
    headers.set(
      "X-ScanLatch-Grant-Exp",
      identity.grantExp === null || identity.grantExp === undefined ? "" : String(identity.grantExp),
    );
    headers.set(
      "X-ScanLatch-Policy",
      identity.policyLabel || (identity.role === "admin" ? "admin" : "default"),
    );
  }
  return headers;
}

function forwardRequest(request, headers) {
  return new Request(request, { headers });
}

/** Strip any upstream X-ScanLatch-* echo (response direction). */
function stripResponseIdentityHeaders(response) {
  if (!response) return response;
  if (response.status === 101 || response.webSocket) return response;
  const headers = new Headers(response.headers);
  let changed = false;
  for (const key of [...headers.keys()]) {
    if (key.toLowerCase().startsWith("x-scanlatch-")) {
      headers.delete(key);
      changed = true;
    }
  }
  if (!changed) return response;
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function withPrivateNoStore(response) {
  if (!response) return new Response("Not Found", { status: 404 });
  if (response.status === 101 || response.webSocket) return response;
  const headers = new Headers(response.headers);
  for (const key of [...headers.keys()]) {
    if (key.toLowerCase().startsWith("x-scanlatch-")) headers.delete(key);
  }
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/* ------------------------- member policy evaluation ----------------------- */

function parsePathListJson(text) {
  try {
    const value = JSON.parse(String(text ?? "[]"));
    return Array.isArray(value) ? value.filter((item) => typeof item === "string") : null;
  } catch {
    return null;
  }
}

/**
 * deny_paths > methods > allow_paths. An empty allow_paths list denies
 * everything (default-deny). Any malformed stored JSON fails closed.
 */
function evaluatePolicy(policy, method, path) {
  const deny = parsePathListJson(policy.deny_paths_json);
  if (deny === null) return false;
  if (matchesPathPrefix(path, deny)) return false;

  const methods = parsePathListJson(policy.methods_json);
  if (methods === null || methods.length === 0) return false;
  if (!(methods.length === 1 && methods[0] === "*")) {
    if (!methods.includes(String(method ?? "").toUpperCase())) return false;
  }

  const allow = parsePathListJson(policy.allow_paths_json);
  if (allow === null || allow.length === 0) return false;
  return matchesPathPrefix(path, allow);
}

/**
 * Role + template verdict for an authenticated request.
 *   admin  -> allow (label "admin")
 *   member -> ADMIN_ONLY always denies; grant.policy_id NULL = v1 compat
 *             (label "default"); missing template = fail closed.
 */
async function authorizeRequest({ config, repo, identity, method, path, adminOnly }) {
  if (identity.role === "admin") {
    return { allowed: true, policyLabel: "admin", policyName: "admin" };
  }
  if (identity.role !== "member") {
    return { allowed: false, policyLabel: "default", policyName: "default" };
  }
  const policyId = identity.policyId === null || identity.policyId === undefined ? "" : String(identity.policyId);
  let policy = null;
  if (policyId) {
    policy = await repo.getPolicy(policyId);
  }
  const policyName = policy ? String(policy.name || policyId) : (policyId || "默认模板");
  if (adminOnly) {
    return { allowed: false, policyLabel: policyId || "default", policyName };
  }
  if (!policyId) {
    return { allowed: true, policyLabel: "default", policyName };
  }
  if (!policy) {
    return { allowed: false, policyLabel: policyId, policyName };
  }
  return {
    allowed: evaluatePolicy(policy, method, path),
    policyLabel: policyId,
    policyName,
  };
}

function policyForbiddenResponse(request, config, verdict, path) {
  if (acceptsHtml(request.headers.get("Accept"))) {
    const html = renderPolicyForbiddenPage({
      origin: config.origin,
      siteName: config.siteName,
      policyName: verdict.policyName || "默认模板",
      path,
    });
    return new Response(html, {
      status: 403,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      },
    });
  }
  return failureResponse(403, "policy_forbidden");
}

/** ctx.waitUntil() throttled, best-effort last_seen_at bump. Never blocks auth. */
function scheduleLastSeenTouch(ctx, repo, identity, now) {
  if (!identity || !identity.sessionId) return;
  const last = identity.lastSeenAt;
  if (last !== null && last !== undefined && now - Number(last) < LAST_SEEN_THROTTLE_MS) return;
  const task = repo.touchSessionSeen(identity.sessionId, now, now - LAST_SEEN_THROTTLE_MS).catch(() => {});
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
  else void task;
}

async function authenticateSession(rawCookie, config, repo, now) {
  const sessionId = await verifySessionCookie(rawCookie, config.sessionSecretBytes, config.origin);
  if (!sessionId) return null;
  const session = await repo.getSession(sessionId);
  if (!session) return null;
  if (session.origin !== config.origin) return null;
  if (session.revoked_at !== null && session.revoked_at !== undefined) return null;
  if (!(Number(session.expires_at) > now)) return null;

  if (session.role === "admin") {
    if (session.admin_keys_hash !== config.adminKeysHash) return null;
    if (!config.adminKeysMap.has(session.actor_id)) return null;
    return {
      role: "admin",
      actorId: session.actor_id,
      grantExp: null,
      sessionId,
      policyId: null,
      lastSeenAt: session.last_seen_at ?? null,
    };
  }
  if (session.role === "member") {
    // single mode is admin-only: a member session minted before the mode switch
    // (or from a stale grant) must never authenticate again.
    if (config.mode !== "multi") return null;
    const grant = await repo.getGrant(session.actor_id);
    if (!grant) return null;
    if (grant.status !== "active") return null;
    if (Number(grant.grant_version) !== Number(session.grant_version)) return null;
    if (grant.expires_at !== null && grant.expires_at !== undefined && grant.expires_at <= now) return null;
    return {
      role: "member",
      actorId: session.actor_id,
      grantExp: grant.expires_at ?? null,
      sessionId,
      policyId: grant.policy_id ?? null,
      lastSeenAt: session.last_seen_at ?? null,
    };
  }
  return null;
}

async function dispatch(request, env, ctx, handler, next) {
  let config;
  try {
    config = await loadConfig(env);
    await assertDatabase(config);
    // Mode 3 (direct import of edge/src/index.js) is never pre-migrated by a
    // dashboard wrapper: run the same idempotent v1 -> v2 bootstrap here.
    await ensureSchema(config.db);
  } catch (error) {
    if (error instanceof ConfigError) return configFailure(error.code);
    return configFailure("db_unavailable");
  }

  try {
    let url;
    try {
      url = new URL(request.url);
    } catch {
      return failureResponse(400, "invalid_request");
    }

    const configUrl = new URL(config.origin);
    const expectedHost = configUrl.host;
    const defaultPort = configUrl.protocol === "https:" ? "443" : "80";
    // Only when the configured origin has no explicit port may the Host header
    // spell out that protocol's default port. Compare whole strings exactly —
    // no suffix stripping, so ":443", whitespace-only Host or ":8443:443" fail.
    const expectedHostWithDefaultPort =
      configUrl.port === "" ? `${expectedHost}:${defaultPort}` : null;
    const hostHeader = request.headers.get("Host");
    if (hostHeader !== null) {
      const normalizedHost = hostHeader.trim().toLowerCase();
      const hostOk = normalizedHost === expectedHost ||
        (expectedHostWithDefaultPort !== null && normalizedHost === expectedHostWithDefaultPort);
      if (!hostOk) return originMismatch();
    }
    if (url.origin !== config.origin) return originMismatch();
    const originHeader = request.headers.get("Origin");
    if (originHeader !== null && originHeader !== config.origin) {
      return originMismatch();
    }

    const rawPath = rawPathOf(request.url);
    const path = validatePath(rawPath);
    if (!path) return failureResponse(400, "invalid_path");

    const repo = createRepository(config.db, config.origin);

    // Reserved gate namespace is never forwarded to the protected app. Match it
    // case-insensitively and after one decodeURIComponent pass so variants such
    // as /__ScanLatch/login or /%5f_scanlatch/login cannot slip through to the
    // upstream handler; anything that hits the reserved prefix but is not the
    // exact canonical lowercase path is rejected outright.
    let reservedPath = path;
    try {
      reservedPath = decodeURIComponent(path);
    } catch {
      // Malformed percent-encoding is already rejected by validatePath().
    }
    const reservedLower = reservedPath.toLowerCase();
    if (reservedLower === "/__scanlatch" || reservedLower.startsWith("/__scanlatch/")) {
      if (path !== reservedLower) return failureResponse(400, "invalid_path");
      return await handleInternal(request, ctx, config, repo, path);
    }

    // SCANLATCH_ADMIN_ONLY_PATHS: implicit protection + hard member denial.
    const adminOnly = matchesPathPrefix(path, config.adminOnlyPaths || []);
    // SCANLATCH_PROTECT_PATHS: when configured, only matching path prefixes go
    // through the gate. null = whole site (v1 default).
    const protectedByConfig = config.protectPaths === null || config.protectPaths === undefined
      ? true
      : matchesProtectPath(path, config.protectPaths);

    // (2) Not admin-only and not protected: forward straight upstream. Every
    // forged X-ScanLatch-* request header is stripped first and the response is
    // scrubbed of any upstream echo; original Cache-Control is preserved.
    if (!adminOnly && !protectedByConfig) {
      const forwarded = forwardRequest(request, sanitizedHeaders(request.headers, null));
      let response;
      if (typeof handler === "function") response = await handler(forwarded, env, ctx);
      else if (typeof next === "function") response = await next(forwarded);
      else response = new Response("Not Found", { status: 404 });
      return stripResponseIdentityHeaders(response);
    }

    // (3) Public whitelist is exact method + exact canonical path. Identity
    // headers are stripped even here so a public handler can never trust a
    // forged one. (Config load already rejected PUBLIC x ADMIN_ONLY overlap.)
    if (matchesPublicPath(request.method, path, config.publicPaths)) {
      const forwarded = forwardRequest(request, sanitizedHeaders(request.headers, null));
      let response;
      if (typeof handler === "function") response = await handler(forwarded, env, ctx);
      else if (typeof next === "function") response = await next(forwarded);
      else response = new Response("Not Found", { status: 404 });
      return withPrivateNoStore(response);
    }

    // (4) Strongly-consistent D1 session check on every protected request.
    const now = nowProvider();
    const cookieRaw = readCookie(request, SESSION_COOKIE);
    let identity = null;
    if (cookieRaw) identity = await authenticateSession(cookieRaw, config, repo, now);

    if (identity) {
      // (5) Role + policy-template verdict (admin -> allow; member -> ADMIN_ONLY
      // always denies; grant.policy_id NULL = v1 compat; deny > methods > allow).
      const verdict = await authorizeRequest({
        config,
        repo,
        identity,
        method: request.method,
        path,
        adminOnly,
      });
      if (!verdict.allowed) {
        return policyForbiddenResponse(request, config, verdict, path);
      }
      // last_seen_at: best-effort, throttled (>= 5 min), never blocks the request.
      scheduleLastSeenTouch(ctx, repo, identity, now);
      // (6) Trusted identity headers are SET (never appended) on the forwarded request.
      const headers = sanitizedHeaders(request.headers, {
        ...identity,
        policyLabel: verdict.policyLabel,
      });
      const forwarded = forwardRequest(request, headers);
      let response;
      if (typeof handler === "function") response = await handler(forwarded, env, ctx);
      else if (typeof next === "function") response = await next(forwarded);
      else response = new Response("Not Found", { status: 404 });
      return withPrivateNoStore(response);
    }

    // Unauthenticated: only a plain GET that accepts HTML gets the scanner page.
    // GET performs no D1 write; the page JS creates the challenge via POST.
    if (
      request.method === "GET" &&
      acceptsHtml(request.headers.get("Accept")) &&
      !request.headers.get("Upgrade")
    ) {
      const safeNext = sanitizeNext(`${rawPath}${url.search}`, config.origin);
      return htmlResponse(renderScannerPage({ origin: config.origin, next: safeNext, siteName: config.siteName }));
    }

    return authRequiredResponse();
  } catch (error) {
    if (error instanceof ConfigError) return configFailure(error.code);
    if (error instanceof DbUnavailableError) return configFailure("db_unavailable");
    // Keep the response opaque; never echo stack traces or environment data.
    console.error("ScanLatch internal error", error);
    return failureResponse(500, "internal_error");
  }
}

/**
 * Wrap a Cloudflare Worker fetch handler with the ScanLatch gate.
 * @param {(request: Request, env: any, ctx: any) => Response|Promise<Response>} handler
 */
export function withScanLatch(handler) {
  if (typeof handler !== "function") throw new TypeError("withScanLatch(handler) requires a function");
  return (request, env, ctx = {}) => dispatch(request, env, ctx, handler, null);
}

/**
 * Cloudflare Pages Functions middleware entry point.
 * `context.next(forwardedRequest)` continues to the protected Pages project.
 */
export function onRequest(context) {
  const cfg = context && typeof context === "object" ? context : {};
  const waitUntil = typeof cfg.waitUntil === "function"
    ? cfg.waitUntil.bind(cfg)
    : (task) => { Promise.resolve(task).catch(() => {}); };
  const next = typeof cfg.next === "function" ? cfg.next.bind(cfg) : null;
  return dispatch(cfg.request, cfg.env, { waitUntil }, null, next);
}

export { dispatch as __scanLatchDispatchForTests };
