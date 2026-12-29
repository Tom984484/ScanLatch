import test from "node:test";
import assert from "node:assert/strict";
import { MockD1 } from "./helpers/mock-d1.mjs";
import { ORIGIN, SECRET, createKeyIdentity, loadSchema, makeEnv, makeCtx, requestHeaders } from "./helpers/test-helpers.mjs";
import { ensureSchema } from "../src/db.js";
import { configHashForTests } from "../src/config.js";
import { signSessionCookie } from "../src/crypto.js";
import demoWorker from "../dist/demo-worker.js";

const admin = await createKeyIdentity("admin-demo");

function demoEnv(overrides = {}) {
  // Deliberately EMPTY database: ensureSchema() must bootstrap every table.
  const db = new MockD1();
  return makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_PUBLIC_PATHS: "GET:/health",
    ...overrides,
  });
}

async function callDemo(env, path, init = {}) {
  const { ctx } = makeCtx();
  return demoWorker.fetch(new Request(`${ORIGIN}${path}`, init), env, ctx);
}

test("demo worker bundle: ensureSchema bootstraps an empty D1 once; /health is public; scanner page and 401 stay fail-closed", async () => {
  const env = demoEnv();
  const db = env.SCANLATCH_DB;

  // Public whitelist path works without any session and without any manual migration.
  const healthRes = await callDemo(env, "/health", { headers: requestHeaders({ Accept: "application/json" }) });
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.ok, true);
  assert.equal(health.public, true);
  assert.equal(health.version, "2.0.0");
  assert.equal(health.d1.ok, true);
  assert.equal(db.batchCalls, 2, "schema bootstrap (DDL + post-alter index) runs once per isolate");

  const tables = db.sqlite
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '__scanlatch_%' ORDER BY name")
    .all()
    .map((row) => row.name);
  assert.deepEqual(tables, [
    "__scanlatch_apply_rate",
    "__scanlatch_audit",
    "__scanlatch_challenges",
    "__scanlatch_grants",
    "__scanlatch_meta",
    "__scanlatch_nonces",
    "__scanlatch_policies",
    "__scanlatch_requests",
    "__scanlatch_sessions",
  ]);

  // Schema bootstrap is cached on the same binding object across requests.
  await callDemo(env, "/health", { headers: requestHeaders({ Accept: "application/json" }) });
  await callDemo(env, "/health", { headers: requestHeaders({ Accept: "application/json" }) });
  assert.equal(db.batchCalls, 2);
  assert.equal(db.sqlite.prepare("SELECT value FROM __scanlatch_meta WHERE key = 'schema_version'").get().value, "2");

  // Second request reuses the cached schema task.
  const healthAgain = await callDemo(env, "/health", { headers: requestHeaders({ Accept: "application/json" }) });
  assert.equal(healthAgain.status, 200);
  assert.equal(db.batchCalls, 2);

  // Protected JSON API without a session is 401 auth_required (not the scanner page).
  const meRes = await callDemo(env, "/api/me", { headers: requestHeaders({ Accept: "application/json" }) });
  assert.equal(meRes.status, 401);
  assert.equal((await meRes.json()).error, "auth_required");

  // Protected page without a session serves the self-contained scanner page.
  const gateRes = await callDemo(env, "/", { headers: requestHeaders({ Accept: "text/html" }) });
  assert.equal(gateRes.status, 200);
  assert.match(gateRes.headers.get("content-type"), /^text\/html/);
  const gateHtml = await gateRes.text();
  assert.ok(gateHtml.includes("/__scanlatch/challenge"));
  const linkTags = gateHtml.match(/<link\b[^>]*>/gi) ?? [];
  assert.equal(linkTags.length, 1, "only the inline favicon link is allowed");
  assert.match(linkTags[0], /^<link rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml,/);
  assert.ok(!linkTags.some((tag) => /https?:\/\//i.test(tag)), "scanner page stays self-contained (zero external links)");
});

test("demo worker bundle: authenticated status page exposes trusted headers, /api/me is 200, logout re-gates immediately", async () => {
  const env = demoEnv();
  const db = env.SCANLATCH_DB;
  await callDemo(env, "/health", { headers: requestHeaders({ Accept: "application/json" }) });

  const sessionId = "demo-session-id-0001";
  const adminKeysHash = await configHashForTests(admin.spki);
  db.sqlite.prepare(
    `INSERT INTO __scanlatch_sessions
      (origin, session_id, role, actor_id, grant_version, admin_keys_hash, expires_at, revoked_at, created_at, client_ip, client_ua)
     VALUES (?, ?, 'admin', ?, 0, ?, ?, NULL, ?, '203.0.113.10', 'ScanLatch-Test')`,
  ).run(ORIGIN, sessionId, admin.kid, adminKeysHash, Date.now() + 3_600_000, Date.now());
  const cookie = `__Host-scanlatch_session=${await signSessionCookie(sessionId, SECRET, ORIGIN)}`;

  // Status page (server-rendered from middleware headers).
  const pageRes = await callDemo(env, "/", {
    headers: requestHeaders({ Accept: "text/html", Cookie: cookie }),
  });
  assert.equal(pageRes.status, 200);
  const page = await pageRes.text();
  assert.ok(page.includes("X-ScanLatch-Role"));
  assert.ok(page.includes("X-ScanLatch-Actor-Id"));
  assert.ok(page.includes("X-ScanLatch-Grant-Exp"));
  assert.ok(page.includes("X-ScanLatch-Policy"));
  assert.ok(page.includes("ScanLatch v2.0.0"));
  assert.ok(page.includes(admin.kid), "actor id rendered from the trusted header");
  assert.ok(page.includes("/api/me"), "protected API test button present");
  assert.ok(page.includes("/__scanlatch/logout"), "logout button present");
  assert.ok(page.includes("D1"), "D1 connectivity shown");

  // Protected API returns 200 with the identity the middleware injected.
  const meRes = await callDemo(env, "/api/me", {
    headers: requestHeaders({ Accept: "application/json", Cookie: cookie, "X-ScanLatch-Role": "forged" }),
  });
  assert.equal(meRes.status, 200);
  const me = await meRes.json();
  assert.equal(me.authenticated, true);
  assert.equal(me.role, "admin");
  assert.equal(me.actor_id, admin.kid);
  assert.equal(me.policy, "admin");
  assert.equal(me.d1.ok, true);

  // Logout revokes the session server-side; the very next request is gated again.
  const logoutRes = await callDemo(env, "/__scanlatch/logout", {
    method: "POST",
    headers: requestHeaders({
      Origin: ORIGIN,
      Accept: "application/json",
      "Content-Type": "application/json",
      Cookie: cookie,
    }),
    body: "{}",
  });
  assert.equal(logoutRes.status, 200);
  const revoked = db.sqlite.prepare("SELECT revoked_at FROM __scanlatch_sessions WHERE origin = ? AND session_id = ?").get(ORIGIN, sessionId);
  assert.notEqual(revoked.revoked_at, null);

  const afterLogout = await callDemo(env, "/api/me", {
    headers: requestHeaders({ Accept: "application/json", Cookie: cookie }),
  });
  assert.equal(afterLogout.status, 401);
  assert.equal((await afterLogout.json()).error, "auth_required");

  const afterLogoutPage = await callDemo(env, "/", {
    headers: requestHeaders({ Accept: "text/html", Cookie: cookie }),
  });
  assert.equal(afterLogoutPage.status, 200);
  const afterHtml = await afterLogoutPage.text();
  assert.ok(afterHtml.includes("/__scanlatch/challenge"), "browser is sent back to the scanner page");
  assert.ok(!afterHtml.includes("门禁已放行"));
});

test("ensureSchema (edge/src/db.js) is idempotent and matches the SQL migration schema", async () => {
  const fresh = new MockD1();
  await ensureSchema(fresh);
  assert.equal(fresh.batchCalls, 2, "one DDL batch + one post-alter (index) batch");
  await ensureSchema(fresh);
  assert.equal(fresh.batchCalls, 2, "second call is served from the per-isolate cache");

  const migrated = new MockD1();
  migrated.exec(loadSchema());
  const names = (db) =>
    db.sqlite
      .prepare("SELECT type, name FROM sqlite_master WHERE name LIKE '__scanlatch_%' OR name LIKE 'idx_sl_%' ORDER BY type, name")
      .all()
      .map((row) => `${row.type}:${row.name}`);
  assert.deepEqual(names(fresh), names(migrated));
  assert.equal(
    fresh.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_meta WHERE key = 'schema_version'").get().c,
    1,
  );
});

test("demo bundle fails invalid config before touching D1 (no outer ensureSchema wrapper)", async () => {
  const env = demoEnv({ SCANLATCH_ORIGIN: "not-a-valid-origin" });
  const res = await callDemo(env, "/health", { headers: requestHeaders({ Accept: "application/json" }) });
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "invalid_origin_config");
  assert.equal(env.SCANLATCH_DB.batchCalls, 0);
  assert.equal(env.SCANLATCH_DB.queryCount, 0);
});
