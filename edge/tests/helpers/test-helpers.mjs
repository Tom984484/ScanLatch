import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  b64urlEncode,
  buildPayload,
  deriveDeviceIdentity,
  randomToken,
  sha256B64url,
  utf8,
} from "../../src/crypto.js";
import { resetCleanupThrottleForTests } from "../../src/db.js";

export const __dirname = dirname(fileURLToPath(import.meta.url));
export const ROOT = resolve(__dirname, "../../..");
export const ORIGIN = "https://panel.example.com";
export const SECRET = "test-session-secret-0123456789-abcdefghijklmnopqrstuvwxyz";

export function loadVectors() {
  return JSON.parse(readFileSync(resolve(ROOT, "vectors/SCANLATCH_TEST_VECTORS.json"), "utf8"));
}

/**
 * Full v2 schema as a migrated production database looks like: the v1 init
 * migration, the v2 policy migration, plus the two legacy-table columns that
 * ensureSchema() adds at runtime (SQLite cannot express ADD COLUMN IF NOT
 * EXISTS inside a migration file).
 */
export function loadSchema() {
  const init = readFileSync(resolve(ROOT, "edge/migrations/0001_init.sql"), "utf8");
  const policies = readFileSync(resolve(ROOT, "edge/migrations/0002_v2_policies.sql"), "utf8");
  return [
    init,
    // ensureSchema() adds the legacy columns at runtime before the v2 index
    // (which references grants.policy_id) can be created.
    "ALTER TABLE __scanlatch_grants ADD COLUMN policy_id TEXT;",
    "ALTER TABLE __scanlatch_sessions ADD COLUMN last_seen_at INTEGER;",
    policies,
    "CREATE INDEX IF NOT EXISTS idx_sl_grants_policy ON __scanlatch_grants (origin, policy_id);",
    "INSERT INTO __scanlatch_meta (key, value) VALUES ('schema_version', '2') ON CONFLICT(key) DO UPDATE SET value = '2';",
  ].join("\n");
}

/** The untouched v1.0.0 schema (used to test the runtime v1 -> v2 migration). */
export function loadSchemaV1() {
  return readFileSync(resolve(ROOT, "edge/migrations/0001_init.sql"), "utf8");
}

export function resetTestState() {
  resetCleanupThrottleForTests();
}

export async function createKeyIdentity(kid = null) {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const spkiB64 = b64urlEncode(spki);
  const identity = await deriveDeviceIdentity(spkiB64);
  return {
    kid,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    spkiB64,
    deviceId: identity.deviceId,
    fingerprint: identity.fingerprint,
    spki: `${kid}:${spkiB64}`,
  };
}

export function makeEnv(db, overrides = {}) {
  return {
    SCANLATCH_ORIGIN: ORIGIN,
    SCANLATCH_ADMIN_KEYS: "",
    SCANLATCH_SESSION_SECRET: SECRET,
    SCANLATCH_DB: db,
    SCANLATCH_MODE: "multi",
    ...overrides,
  };
}

export function makeCtx() {
  const tasks = [];
  const ctx = {
    tasks,
    waitUntil(promise) {
      tasks.push(promise);
    },
  };
  return { tasks, ctx };
}

export async function flushTasks(ctx = {}) {
  if (Array.isArray(ctx.tasks)) {
    await Promise.allSettled(ctx.tasks);
  }
  await new Promise((resolve) => setTimeout(resolve, 0));
}

export function requestHeaders(extra = {}) {
  return {
    "CF-Connecting-IP": "203.0.113.10",
    "CF-IPCountry": "US",
    "User-Agent": "ScanLatch-Test-Client/1.0",
    ...extra,
  };
}

/**
 * Build an Android-style signed request.
 * The returned request's body is byte-for-byte what body_sha256 covers.
 */
export async function buildSignedRequest({
  origin = ORIGIN,
  apiPath,
  action,
  actorId,
  privateKey,
  extraBody = {},
  payloadFields = {},
  nonce = randomToken(16),
  now = Date.now(),
  expMs = now + 55_000,
  headers = {},
}) {
  const bodyObject = {
    actor_id: actorId,
    ...extraBody,
    nonce,
    exp_ms: expMs,
  };
  const bodyString = JSON.stringify(bodyObject);
  const bodyBytes = utf8(bodyString);
  const bodySha = await sha256B64url(bodyBytes);
  const payload = buildPayload({
    actorId,
    action,
    origin,
    method: "POST",
    apiPath,
    sid: payloadFields.sid ?? "",
    verifyCode: payloadFields.verifyCode ?? "",
    targetDeviceId: payloadFields.targetDeviceId ?? "",
    decision: payloadFields.decision ?? "",
    grantExpMs: payloadFields.grantExpMs ?? "",
    nonce,
    expMs,
    bodySha256: bodySha,
  });
  const rawSig = new Uint8Array(await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    utf8(payload),
  ));
  const request = new Request(`${origin}${apiPath}`, {
    method: "POST",
    headers: requestHeaders({
      "Content-Type": "application/json",
      "X-ScanLatch-Signature": b64urlEncode(rawSig),
      ...headers,
    }),
    body: bodyString,
  });
  return { request, bodyString, body: bodyObject, payload, signature: b64urlEncode(rawSig), nonce, expMs };
}

export function cookieValue(response, name) {
  const cookies = response.headers.getSetCookie?.() ?? [];
  for (const cookie of cookies) {
    if (cookie.startsWith(`${name}=`)) return cookie.slice(name.length + 1).split(";")[0];
  }
  return null;
}

export function setCookieHeaders(response) {
  return response.headers.getSetCookie?.() ?? [];
}

export async function jsonBody(response) {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

export function browserRequest(path, { method = "GET", headers = {}, body, origin = ORIGIN } = {}) {
  const upper = method.toUpperCase();
  const finalHeaders = requestHeaders({ Origin: origin, Accept: "text/html", ...headers });
  if (upper === "GET" || upper === "HEAD" || body === undefined) {
    return new Request(`${origin}${path}`, { method: upper, headers: finalHeaders });
  }
  return new Request(`${origin}${path}`, {
    method: upper,
    headers: finalHeaders,
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

export function cookieHeader(cookies) {
  return Object.entries(cookies)
    .filter(([, value]) => value !== null && value !== undefined && value !== "")
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");
}

export async function createChallenge(app, { cookies = {}, ip = "203.0.113.10", next = "/dashboard" } = {}) {
  const request = browserRequest("/__scanlatch/challenge", {
    method: "POST",
    headers: {
      "CF-Connecting-IP": ip,
      "Content-Type": "application/json",
      Accept: "application/json",
      "X-Forwarded-For": "198.51.100.77",
      ...(cookies.BIND ? { Cookie: cookieHeader(cookies) } : {}),
    },
    body: { next },
  });
  const res = await app.fetch(request, app.env, app.ctx);
  const data = await jsonBody(res);
  const bind = cookieValue(res, "__Host-scanlatch_bind");
  return { res, data, bind, cookies: { ...cookies, ...(bind ? { BIND: bind } : {}) } };
}

export async function poll(app, { sid, cookies, next = "/dashboard", ip = "203.0.113.10", origin = ORIGIN }) {
  const cookieParts = [];
  if (cookies.BIND) cookieParts.push(`__Host-scanlatch_bind=${cookies.BIND}`);
  if (cookies.SESSION) cookieParts.push(`__Host-scanlatch_session=${cookies.SESSION}`);
  const request = browserRequest("/__scanlatch/poll", {
    method: "POST",
    headers: {
      "CF-Connecting-IP": ip,
      "Content-Type": "application/json",
      Accept: "application/json",
      ...(cookieParts.length ? { Cookie: cookieParts.join("; ") } : {}),
    },
    body: { sid, next },
    origin,
  });
  const res = await app.fetch(request, app.env, app.ctx);
  const data = await jsonBody(res);
  const session = cookieValue(res, "__Host-scanlatch_session");
  return { res, data, session };
}
