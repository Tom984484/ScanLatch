/**
 * ScanLatch edge gate entry points:
 *   Workers: `export default { fetch: withScanLatch(yourHandler) }`
 *   Pages:   `export { onRequest } from ".../edge/src/index.js"`
 */

import { ConfigError, CONFIG_ERROR_HEADER, DbUnavailableError, assertDatabase, loadConfig } from "./config.js";
import { createRepository } from "./db.js";
import { acceptsHtml, matchesProtectPath, matchesPublicPath, rawPathOf, sanitizeNext, validatePath } from "./origin.js";
import {
  SESSION_COOKIE,
  authRequiredResponse,
  handleInternal,
  htmlResponse,
  readCookie,
} from "./routes.js";
import { verifySessionCookie } from "./crypto.js";
import { renderScannerPage } from "./ui.js";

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
  }
  return headers;
}

function forwardRequest(request, headers) {
  return new Request(request, { headers });
}

function withPrivateNoStore(response) {
  if (!response) return new Response("Not Found", { status: 404 });
  if (response.status === 101 || response.webSocket) return response;
  const headers = new Headers(response.headers);
  headers.set("Cache-Control", "private, no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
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
    return { role: "admin", actorId: session.actor_id, grantExp: null, sessionId };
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
    };
  }
  return null;
}

async function dispatch(request, env, ctx, handler, next) {
  let config;
  try {
    config = await loadConfig(env);
    await assertDatabase(config);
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

    // SCANLATCH_PROTECT_PATHS: when configured, only matching path prefixes go
    // through the gate. Every other path is forwarded straight to the business
    // handler — no QR page, no session check and no Cache-Control rewrite (so
    // public static assets keep their own caching headers). Forged
    // X-ScanLatch-* identity headers are still stripped before forwarding.
    if (config.protectPaths && !matchesProtectPath(path, config.protectPaths)) {
      const forwarded = forwardRequest(request, sanitizedHeaders(request.headers, null));
      if (typeof handler === "function") return await handler(forwarded, env, ctx);
      if (typeof next === "function") return await next(forwarded);
      return new Response("Not Found", { status: 404 });
    }

    // Public whitelist is exact method + exact canonical path. Identity headers
    // are stripped even here so a public handler can never trust a forged one.
    if (matchesPublicPath(request.method, path, config.publicPaths)) {
      const forwarded = forwardRequest(request, sanitizedHeaders(request.headers, null));
      let response;
      if (typeof handler === "function") response = await handler(forwarded, env, ctx);
      else if (typeof next === "function") response = await next(forwarded);
      else response = new Response("Not Found", { status: 404 });
      return withPrivateNoStore(response);
    }

    const now = Date.now();
    const cookieRaw = readCookie(request, SESSION_COOKIE);
    let identity = null;
    if (cookieRaw) identity = await authenticateSession(cookieRaw, config, repo, now);

    if (identity) {
      const forwarded = forwardRequest(request, sanitizedHeaders(request.headers, identity));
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
