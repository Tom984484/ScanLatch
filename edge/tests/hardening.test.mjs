import test from "node:test";
import assert from "node:assert/strict";
import { MockD1 } from "./helpers/mock-d1.mjs";
import {
  ORIGIN,
  buildSignedRequest,
  createChallenge,
  createKeyIdentity,
  flushTasks,
  loadSchema,
  makeCtx,
  makeEnv,
  poll,
  requestHeaders,
  resetTestState,
} from "./helpers/test-helpers.mjs";
import { withScanLatch } from "../src/index.js";
import { rawPathOf, validatePath, parsePublicPaths } from "../src/origin.js";
import { isSafeWebhookUrl, sendWebhook, buildApplyNotification } from "../src/webhook.js";

const adminA = await createKeyIdentity("admin-alpha");
const adminB = await createKeyIdentity("admin-beta");
const device = await createKeyIdentity(null);
const schema = loadSchema();

function setup({ admins = `${adminA.spki},${adminB.spki}`, overrides = {}, handler } = {}) {
  resetTestState();
  const db = new MockD1();
  db.exec(schema);
  const captured = [];
  const env = makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: admins,
    SCANLATCH_MODE: "multi",
    ...overrides,
  });
  const { ctx } = makeCtx();
  const app = {
    env,
    ctx,
    db,
    captured,
    fetch: withScanLatch(handler ?? (async (request) => {
      captured.push({ headers: Object.fromEntries(request.headers.entries()), url: request.url, method: request.method });
      return new Response("PASS", { status: 200 });
    })),
  };
  return app;
}

async function signedFetch(app, opts) {
  const built = await buildSignedRequest(opts);
  const res = await app.fetch(built.request, app.env, app.ctx);
  return { ...built, res, data: await res.clone().json().catch(() => null) };
}

async function createPendingRequest(app, identity = device, remark = "并发审批测试") {
  const challenge = await createChallenge(app);
  const apply = await signedFetch(app, {
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: identity.deviceId,
    privateKey: identity.privateKey,
    extraBody: { device_pubkey: identity.spkiB64, remark },
  });
  assert.equal(apply.res.status, 200, JSON.stringify(apply.data));
  return { challenge, apply };
}

test("two admins concurrently approving the same request: exactly one 200, the other 409, single grant and single decision audit", async () => {
  const app = setup();
  const { challenge } = await createPendingRequest(app);
  const now = Date.now();
  const expA = now + 3600_000;
  const expB = now + 7200_000;

  const [reqA, reqB] = await Promise.all([
    buildSignedRequest({
      apiPath: "/__scanlatch/admin/decide",
      action: "admin_decide",
      actorId: adminA.kid,
      privateKey: adminA.privateKey,
      extraBody: { target_device_id: device.deviceId, decision: "approve", grant_exp_ms: expA },
      payloadFields: { targetDeviceId: device.deviceId, decision: "approve", grantExpMs: expA },
    }),
    buildSignedRequest({
      apiPath: "/__scanlatch/admin/decide",
      action: "admin_decide",
      actorId: adminB.kid,
      privateKey: adminB.privateKey,
      extraBody: { target_device_id: device.deviceId, decision: "approve", grant_exp_ms: expB },
      payloadFields: { targetDeviceId: device.deviceId, decision: "approve", grantExpMs: expB },
    }),
  ]);

  const [resA, resB] = await Promise.all([
    app.fetch(reqA.request, app.env, app.ctx),
    app.fetch(reqB.request, app.env, app.ctx),
  ]);
  const statuses = [resA.status, resB.status].sort((a, b) => a - b);
  assert.deepEqual(statuses, [200, 409]);
  const conflict = resA.status === 409 ? resA : resB;
  assert.equal((await conflict.json()).error, "already_decided");

  const requests = app.db.sqlite.prepare("SELECT * FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").all(ORIGIN, device.deviceId);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].status, "approved");
  assert.ok(["admin-alpha", "admin-beta"].includes(requests[0].decided_by_kid));

  const grants = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").all(ORIGIN, device.deviceId);
  assert.equal(grants.length, 1);
  assert.equal(grants[0].status, "active");
  assert.equal(grants[0].grant_version, 1);
  assert.equal(grants[0].expires_at, requests[0].decided_by_kid === "admin-alpha" ? expA : expB);

  const audits = app.db.sqlite.prepare("SELECT * FROM __scanlatch_audit WHERE origin = ? AND event_type = 'grant_decided' AND target_id = ?").all(ORIGIN, device.deviceId);
  assert.equal(audits.length, 1, "loser must not write a second decision audit");
  assert.equal(audits[0].actor_id, requests[0].decided_by_kid);

  // Both signed nonces are consumed; neither can be replayed.
  const nonceCount = Number(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_nonces WHERE origin = ?").get(ORIGIN).c);
  assert.ok(nonceCount >= 3); // one apply nonce + both concurrent decision nonces

  const list = await signedFetch(app, {
    apiPath: "/__scanlatch/admin/list",
    action: "admin_list",
    actorId: adminA.kid,
    privateKey: adminA.privateKey,
  });
  assert.equal(list.res.status, 200);
  assert.equal(list.data.pending.length, 0);
  assert.equal(list.data.grants.length, 1);
  assert.equal(list.data.grants[0].device_id, device.deviceId);
});

test("reject → reapply → block lifecycle and blocked device cannot reapply", async () => {
  const app = setup();
  await createPendingRequest(app, device, "first try");

  const reject = await signedFetch(app, {
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    actorId: adminA.kid,
    privateKey: adminA.privateKey,
    extraBody: { target_device_id: device.deviceId, decision: "reject" },
    payloadFields: { targetDeviceId: device.deviceId, decision: "reject" },
  });
  assert.equal(reject.res.status, 200);
  assert.equal(app.db.sqlite.prepare("SELECT status, decided_by_kid FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId).status, "rejected");
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_grants").get().c, 0);

  const reapply = await signedFetch(app, {
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "second try" },
  });
  assert.equal(reapply.res.status, 200);
  assert.equal(reapply.data.status, "pending");
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId).c, 1);

  const block = await signedFetch(app, {
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    actorId: adminB.kid,
    privateKey: adminB.privateKey,
    extraBody: { target_device_id: device.deviceId, decision: "block" },
    payloadFields: { targetDeviceId: device.deviceId, decision: "block" },
  });
  assert.equal(block.res.status, 200);
  const req = app.db.sqlite.prepare("SELECT status, decided_by_kid FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(req.status, "blocked");
  assert.equal(req.decided_by_kid, adminB.kid);

  const challenge = await createChallenge(app);
  const liveProbe = await app.fetch(
    new Request(`${ORIGIN}/__scanlatch/probe`, {
      method: "POST",
      headers: requestHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
      body: JSON.stringify({ sid: challenge.data.sid, device_pubkey: device.spkiB64 }),
    }),
    app.env,
    app.ctx,
  );
  assert.equal((await liveProbe.json()).status, "blocked");

  const reapplyBlocked = await signedFetch(app, {
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "should fail" },
  });
  assert.equal(reapplyBlocked.res.status, 403);
  assert.equal(reapplyBlocked.data.error, "access_denied");
});

test("challenge per-IP hard cap: five live challenges allowed, sixth returns 429 rate_limited with Retry-After", async () => {
  const app = setup();
  const ip = "198.51.100.44";
  for (let i = 0; i < 5; i++) {
    const result = await createChallenge(app, { ip });
    assert.equal(result.res.status, 200, `challenge ${i + 1}`);
  }
  const sixth = await createChallenge(app, { ip });
  assert.equal(sixth.res.status, 429);
  assert.equal(sixth.data.error, "rate_limited");
  assert.ok(Number(sixth.res.headers.get("Retry-After")) >= 1);

  const otherIp = await createChallenge(app, { ip: "198.51.100.45" });
  assert.equal(otherIp.res.status, 200);
});

test("pending queue cap: 50 pending requests -> new device gets 429 queue_full with Retry-After", async () => {
  const app = setup();
  const insert = app.db.sqlite.prepare(
    `INSERT INTO __scanlatch_requests
      (origin, device_id, device_pubkey, fingerprint, remark, status, client_ip, decided_by_kid, created_at, updated_at)
     VALUES (?, ?, ?, ?, '', 'pending', '198.51.100.1', NULL, ?, ?)`,
  );
  const now = Date.now();
  for (let i = 0; i < 50; i++) {
    insert.run(ORIGIN, `queued_device_${String(i).padStart(3, "0")}`, "spki", "AAAA-0000", now, now);
  }
  const apply = await signedFetch(app, {
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "queue full" },
  });
  assert.equal(apply.res.status, 429);
  assert.equal(apply.data.error, "queue_full");
  assert.ok(Number(apply.res.headers.get("Retry-After")) >= 1);
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId).c, 0);
});

test("apply per-IP rate limit: sixth distinct applicant within ten minutes gets 429 rate_limited", async () => {
  const app = setup();
  const identities = [];
  for (let i = 0; i < 6; i++) identities.push(await createKeyIdentity(null));
  const ip = "203.0.113.200";
  for (let i = 0; i < 5; i++) {
    const res = await signedFetch(app, {
      apiPath: "/__scanlatch/apply",
      action: "access_apply",
      actorId: identities[i].deviceId,
      privateKey: identities[i].privateKey,
      extraBody: { device_pubkey: identities[i].spkiB64, remark: `device ${i}` },
      headers: { "CF-Connecting-IP": ip },
    });
    assert.equal(res.res.status, 200, `apply ${i} should pass`);
  }
  const sixth = await signedFetch(app, {
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: identities[5].deviceId,
    privateKey: identities[5].privateKey,
    extraBody: { device_pubkey: identities[5].spkiB64, remark: "device 6" },
    headers: { "CF-Connecting-IP": ip },
  });
  assert.equal(sixth.res.status, 429);
  assert.equal(sixth.data.error, "rate_limited");
});

test("public path whitelist: exact method+path only, identity headers stripped, ambiguous paths rejected", async () => {
  const app = setup({
    overrides: { SCANLATCH_PUBLIC_PATHS: "GET:/health,POST:/webhook/stripe" },
  });

  const health = await app.fetch(
    new Request(`${ORIGIN}/health?probe=1`, {
      headers: requestHeaders({
        Accept: "application/json",
        "X-ScanLatch-Role": "admin",
        "X-ScanLatch-Actor-Id": "forged",
        "X-ScanLatch-Grant-Exp": "123",
      }),
    }),
    app.env,
    app.ctx,
  );
  assert.equal(health.status, 200);
  assert.equal(health.headers.get("cache-control"), "private, no-store");
  assert.equal(app.captured.at(-1).headers["x-scanlatch-role"], undefined);
  assert.equal(app.captured.at(-1).headers["x-scanlatch-actor-id"], undefined);
  assert.equal(app.captured.at(-1).headers["x-scanlatch-grant-exp"], undefined);

  const webhook = await app.fetch(
    new Request(`${ORIGIN}/webhook/stripe`, {
      method: "POST",
      headers: requestHeaders({ "Content-Type": "application/json", "X-ScanLatch-Role": "admin" }),
      body: "{}",
    }),
    app.env,
    app.ctx,
  );
  assert.equal(webhook.status, 200);
  assert.equal(app.captured.at(-1).method, "POST");
  assert.equal(app.captured.at(-1).headers["x-scanlatch-role"], undefined);

  for (const [method, path] of [
    ["GET", "/webhook/stripe"],
    ["POST", "/health"],
    ["GET", "/healthz"],
    ["GET", "/health/"],
    ["GET", "/health/../secret"],
    ["GET", "/health%2fsecret"],
    ["GET", "/health%2e%2e/secret"],
  ]) {
    const res = await app.fetch(
      new Request(`${ORIGIN}${path}`, {
        method,
        headers: requestHeaders({ Accept: "application/json" }),
        ...(method === "POST" ? { body: "{}" } : {}),
      }),
      app.env,
      app.ctx,
    );
    assert.ok([400, 401].includes(res.status), `${method} ${path} must not be public, got ${res.status}`);
    if (res.status === 401) assert.equal((await res.json()).error, "auth_required");
  }

  // Request URL parser may fold dot-segments; validatePath/rawPathOf still reject raw ambiguity directly.
  assert.equal(validatePath("/health/%2e%2e/admin"), null);
  assert.equal(validatePath("/a/../b"), null);
  assert.equal(validatePath("/a/./b"), null);
  assert.equal(validatePath("/a//b"), null);
  assert.equal(validatePath("/a/%2f/b"), null);
  assert.equal(validatePath("/a\\b"), null);
  assert.equal(validatePath("/a%00b"), null);
  assert.equal(validatePath("/ok/path"), "/ok/path");
  assert.equal(rawPathOf("https://panel.example.com/a/%2e%2e/b?x=1"), "/a/%2e%2e/b");

  const parsed = parsePublicPaths("GET:/health, POST:/webhook/stripe, bad, GET:/x/../y, GET:https://evil");
  assert.equal(parsed.has("GET:/health"), true);
  assert.equal(parsed.has("POST:/webhook/stripe"), true);
  assert.equal(parsed.size, 2);
});

test("ctx.waitUntil cleanup removes expired challenges, nonces and sessions without delaying response", async () => {
  const app = setup();
  const expired = Date.now() - 10_000;
  app.db.sqlite.prepare(
    `INSERT INTO __scanlatch_challenges
      (origin, sid, bind_hash, verify_code, status, client_ip, client_geo, client_ua, created_at, expires_at)
     VALUES (?, 'expiredsid_expiredsid00', 'hash', '00-00', 'pending', '', '', '', ?, ?)`,
  ).run(ORIGIN, expired - 1000, expired);
  app.db.sqlite.prepare("INSERT INTO __scanlatch_nonces (origin, nonce, expires_at) VALUES (?, 'expired_nonce_123456', ?)").run(ORIGIN, expired);
  app.db.sqlite.prepare(
    `INSERT INTO __scanlatch_sessions
      (origin, session_id, role, actor_id, grant_version, admin_keys_hash, expires_at, revoked_at, created_at, client_ip, client_ua)
     VALUES (?, 'expired_session', 'admin', ?, 0, 'hash', ?, NULL, ?, '', '')`,
  ).run(ORIGIN, adminA.kid, expired, expired - 1000);

  app.ctx.tasks.length = 0;
  const challenge = await createChallenge(app);
  assert.equal(challenge.res.status, 200);
  assert.ok(app.ctx.tasks.length >= 1, "cleanup scheduled via waitUntil");
  await flushTasks(app.ctx);

  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_challenges WHERE sid = 'expiredsid_expiredsid00'").get().c, 0);
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_nonces WHERE nonce = 'expired_nonce_123456'").get().c, 0);
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_sessions WHERE session_id = 'expired_session'").get().c, 0);
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_challenges WHERE sid = ?").get(challenge.data.sid).c, 1);
});

test("webhook SSRF guard: HTTPS public hosts only; private, loopback, metadata, credentials and redirects rejected", async () => {
  const allowed = [
    "https://hooks.example.com/scanlatch",
    "https://8.8.8.8/hook",
    "https://[2606:4700:4700::1111]/hook",
  ];
  for (const url of allowed) assert.equal(isSafeWebhookUrl(url), true, `allowed: ${url}`);

  const blocked = [
    "http://hooks.example.com/scanlatch",
    "https://localhost/hook",
    "https://127.0.0.1/hook",
    "https://2130706433/hook",
    "https://0x7f000001/hook",
    "https://10.0.0.1/hook",
    "https://172.16.0.1/hook",
    "https://192.168.1.1/hook",
    "https://169.254.169.254/latest/meta-data",
    "https://100.64.0.1/hook",
    "https://[::1]/hook",
    "https://[fc00::1]/hook",
    "https://[fe80::1]/hook",
    "https://[::ffff:127.0.0.1]/hook",
    "https://metadata.google.internal/computeMetadata/v1",
    "https://service.internal/hook",
    "https://hooks.example.com:8443/hook",
    "https://user:pass@hooks.example.com/hook",
    "ftp://hooks.example.com/hook",
    "not a url",
  ];
  for (const url of blocked) assert.equal(isSafeWebhookUrl(url), false, `blocked: ${url}`);

  let calls = 0;
  let captured = null;
  const fakeFetch = async (url, init) => {
    calls += 1;
    captured = { url, init };
    return new Response(null, { status: 204 });
  };
  assert.equal(await sendWebhook("http://127.0.0.1/x", "no", { fetchImpl: fakeFetch }), false);
  assert.equal(calls, 0, "unsafe URL never reaches fetch");

  assert.equal(await sendWebhook("https://hooks.example.com/notify", "hello", { fetchImpl: fakeFetch }), true);
  assert.equal(calls, 1);
  assert.equal(captured.init.method, "POST");
  assert.equal(captured.init.redirect, "manual");
  assert.equal(captured.init.headers["content-type"], "text/plain; charset=utf-8");
  assert.ok(captured.init.signal instanceof AbortSignal);

  const redirectFetch = async () => new Response(null, { status: 302, headers: { Location: "http://127.0.0.1/" } });
  assert.equal(await sendWebhook("https://hooks.example.com/notify", "hello", { fetchImpl: redirectFetch }), false);

  const text = buildApplyNotification({
    origin: ORIGIN,
    fingerprint: "A3F9-8C21",
    remark: "line1\r\nline2",
    createdAt: 1766930400000,
  });
  assert.ok(text.includes("https://panel.example.com"));
  assert.ok(text.includes("A3F9-8C21"));
  assert.ok(!text.includes("\r"));
  assert.ok(!/approve|token=/i.test(text));
});

test("new application triggers optional webhook via waitUntil; failure never breaks the API", async () => {
  resetTestState();
  const db = new MockD1();
  db.exec(schema);
  const env = makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: adminA.spki,
    SCANLATCH_MODE: "multi",
    SCANLATCH_NOTIFY_WEBHOOK: "https://hooks.example.com/notify",
  });
  const { ctx } = makeCtx();
  const app = { env, ctx, db, fetch: withScanLatch(async () => new Response("PASS")) };

  const originalFetch = globalThis.fetch;
  let webhookCall = null;
  globalThis.fetch = async (url, init) => {
    webhookCall = { url: String(url), init };
    return new Response(null, { status: 204 });
  };
  try {
    const apply = await signedFetch(app, {
      apiPath: "/__scanlatch/apply",
      action: "access_apply",
      actorId: device.deviceId,
      privateKey: device.privateKey,
      extraBody: { device_pubkey: device.spkiB64, remark: "notify me" },
      headers: { "CF-Connecting-IP": "203.0.113.90" },
    });
    assert.equal(apply.res.status, 200);
    await flushTasks(ctx);
    assert.ok(webhookCall, "webhook was invoked asynchronously");
    assert.equal(webhookCall.url, "https://hooks.example.com/notify");
    assert.equal(webhookCall.init.redirect, "manual");
    assert.ok(webhookCall.init.body.includes("A3F9-8C21") || webhookCall.init.body.includes(device.fingerprint));
    assert.ok(webhookCall.init.body.includes("notify me"));
    assert.ok(!/\/__scanlatch\/|approve\?/i.test(webhookCall.init.body));
  } finally {
    globalThis.fetch = originalFetch;
  }
});
