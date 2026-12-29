import test from "node:test";
import assert from "node:assert/strict";
import { MockD1 } from "./helpers/mock-d1.mjs";
import {
  ORIGIN,
  SECRET,
  createKeyIdentity,
  loadSchema,
  makeEnv,
  makeCtx,
  requestHeaders,
} from "./helpers/test-helpers.mjs";
import { withScanLatch } from "../src/index.js";
import { ensureSchema } from "../src/db.js";

const admin = await createKeyIdentity("admin-one");
const schema = loadSchema();

function freshDb() {
  const db = new MockD1();
  db.exec(schema);
  return db;
}

function goodEnv(overrides = {}) {
  const db = freshDb();
  return makeEnv(db, { SCANLATCH_ADMIN_KEYS: admin.spki, ...overrides });
}

function makeApp(env, handler = async () => new Response("PASS", { status: 200 })) {
  const { ctx } = makeCtx();
  return { env, ctx, fetch: withScanLatch(handler) };
}

async function call(env, path = "/", init = {}) {
  const app = makeApp(env);
  const request = new Request(`${ORIGIN}${path}`, {
    method: "GET",
    headers: requestHeaders({ Accept: "text/html" }),
    ...init,
  });
  return app.fetch(request, env, app.ctx);
}

test("Fail-Closed 503 matrix: each missing/invalid required binding gets its exact code header", async () => {
  const base = goodEnv();
  const cases = [
    ["invalid_origin_config", { ...base, SCANLATCH_ORIGIN: undefined }],
    ["invalid_origin_config", { ...base, SCANLATCH_ORIGIN: "http://panel.example.com" }],
    ["invalid_admin_keys", { ...base, SCANLATCH_ADMIN_KEYS: undefined }],
    ["invalid_admin_keys", { ...base, SCANLATCH_ADMIN_KEYS: "bad:not-base64url" }],
    ["invalid_admin_keys", { ...base, SCANLATCH_ADMIN_KEYS: "ab:abc" }],
    ["invalid_session_secret", { ...base, SCANLATCH_SESSION_SECRET: undefined }],
    ["invalid_session_secret", { ...base, SCANLATCH_SESSION_SECRET: "too-short-secret" }],
    ["db_unavailable", { ...base, SCANLATCH_DB: undefined }],
    ["invalid_mode_config", { ...base, SCANLATCH_MODE: "wild" }],
  ];

  for (const [code, env] of cases) {
    for (const path of ["/", "/health", "/__scanlatch/login"]) {
      const res = await call(env, path, {
        headers: requestHeaders({ Accept: "text/html" }),
      });
      assert.equal(res.status, 503, `${code} on ${path}`);
      assert.equal(res.headers.get("X-ScanLatch-Config-Error"), code);
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      const body = await res.text();
      assert.equal(JSON.parse(body).error, code);
      assert.ok(!body.includes(SECRET), "response must never echo SCANLATCH_SESSION_SECRET");
      assert.ok(!body.includes(admin.spkiB64), "response must never echo admin key material");
      assert.ok(!body.includes(String(env.SCANLATCH_SESSION_SECRET ?? "too-short-secret")) || code !== "invalid_session_secret");
    }
  }
});

test("invalid origin config rejects public paths too", async () => {
  const env = goodEnv({
    SCANLATCH_ORIGIN: "javascript:alert(1)",
    SCANLATCH_PUBLIC_PATHS: "GET:/health",
  });
  let handlerCalled = false;
  const app = makeApp(env, async () => {
    handlerCalled = true;
    return new Response("PASS");
  });
  const res = await app.fetch(
    new Request(`${ORIGIN}/health`, { headers: requestHeaders() }),
    env,
    app.ctx,
  );
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "invalid_origin_config");
  assert.equal(handlerCalled, false);
});

test("D1 missing or throwing during health-check fails closed with db_unavailable", async () => {
  const env = goodEnv();
  env.SCANLATCH_DB.failAll = true;
  const res = await call(env, "/__scanlatch/login");
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "db_unavailable");
  assert.ok(!(await res.text()).includes("D1_ERROR"));
});

test("D1 failure after the health-check also returns 503 db_unavailable", async () => {
  const env = goodEnv();
  // Prime the idempotent schema task first so this test exercises a runtime
  // query failure (not a migration failure) after the health-check.
  await ensureSchema(env.SCANLATCH_DB);
  env.SCANLATCH_DB.queryCount = 0;
  // SELECT 1 consumes the first query; the next challenge count consumes the second; third throws.
  env.SCANLATCH_DB.failAfterQueries = 2;
  const request = new Request(`${ORIGIN}/__scanlatch/challenge`, {
    method: "POST",
    headers: requestHeaders({
      Origin: ORIGIN,
      Accept: "application/json",
      "Content-Type": "application/json",
    }),
    body: "{}",
  });
  const app = makeApp(env);
  const res = await app.fetch(request, env, app.ctx);
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "db_unavailable");
});

test("origin/host bypass attempts return 403 origin_mismatch (preview, workers.dev, forged Origin/Origin header)", async () => {
  const env = goodEnv({ SCANLATCH_PUBLIC_PATHS: "GET:/health" });

  const previewUrl = new Request("https://scanlatch.pages.dev/health", {
    headers: requestHeaders(),
  });
  const app = makeApp(env);
  const previewRes = await app.fetch(previewUrl, env, app.ctx);
  assert.equal(previewRes.status, 403);
  assert.equal(previewRes.headers.get("X-ScanLatch-Config-Error"), "origin_mismatch");
  assert.equal((await previewRes.json()).error, "origin_mismatch");

  const workersDev = new Request("https://scanlatch.example.workers.dev/health", {
    headers: requestHeaders(),
  });
  const workersRes = await app.fetch(workersDev, env, app.ctx);
  assert.equal(workersRes.status, 403);

  const forgedOrigin = new Request(`${ORIGIN}/health`, {
    headers: requestHeaders({ Origin: "https://evil.example" }),
  });
  const forgedOriginRes = await app.fetch(forgedOrigin, env, app.ctx);
  assert.equal(forgedOriginRes.status, 403);
  assert.equal(forgedOriginRes.headers.get("X-ScanLatch-Config-Error"), "origin_mismatch");

  const spoofedHost = new Request(`${ORIGIN}/health`, {
    headers: requestHeaders({ Host: "panel.example.com.evil.example" }),
  });
  const spoofedHostRes = await app.fetch(spoofedHost, env, app.ctx);
  assert.equal(spoofedHostRes.status, 403);
});

test("Host header may spell out the origin's default port; other hosts or ports stay rejected", async () => {
  const env = goodEnv();
  const withDefaultPort = await call(env, "/", {
    headers: requestHeaders({ Accept: "text/html", Host: "panel.example.com:443" }),
  });
  assert.equal(withDefaultPort.status, 200);
  assert.match(withDefaultPort.headers.get("content-type"), /^text\/html/);

  for (const host of [
    "panel.example.com:80",
    "panel.example.com:8443",
    "panel.example.com.evil.example:443",
    "evil.example:443",
    // Boundary cases: no suffix-stripping is allowed any more.
    ":443",
    "   ",
    "",
    "panel.example.com:8443:443",
    "panel.example.com:443:443",
    ":443panel.example.com",
  ]) {
    const res = await call(env, "/", {
      headers: requestHeaders({ Accept: "text/html", Host: host }),
    });
    assert.equal(res.status, 403, `Host ${host} must be rejected`);
    assert.equal((await res.json()).error, "origin_mismatch");
  }
});

test("preview environment with missing env stays 503, not 403/200", async () => {
  const env = goodEnv({ SCANLATCH_ORIGIN: undefined });
  const app = makeApp(env);
  const res = await app.fetch(new Request("https://abc.scanlatch.pages.dev/", {
    headers: requestHeaders({ Accept: "text/html" }),
  }), env, app.ctx);
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "invalid_origin_config");
});

test("SCANLATCH_SESSION_TTL is strict Fail-Closed: malformed values return 503 invalid_session_ttl", async () => {
  const badValues = ["abc", "12abc", "1.5", "-60", "0", "0x10", "1e3", "+30", "60s"];
  for (const value of badValues) {
    const env = goodEnv({ SCANLATCH_SESSION_TTL: value });
    const res = await call(env, "/", { headers: requestHeaders({ Accept: "text/html" }) });
    assert.equal(res.status, 503, `TTL ${JSON.stringify(value)} must fail closed`);
    assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "invalid_session_ttl");
    assert.equal((await res.json()).error, "invalid_session_ttl");
  }

  // Unset/empty keeps the documented default; valid integers are accepted.
  for (const value of [undefined, "", "60", "86400"]) {
    const env = goodEnv({ SCANLATCH_SESSION_TTL: value });
    const res = await call(env, "/__scanlatch/login", { headers: requestHeaders({ Accept: "text/html" }) });
    assert.equal(res.status, 200, `TTL ${JSON.stringify(value)} should be accepted`);
  }
});
