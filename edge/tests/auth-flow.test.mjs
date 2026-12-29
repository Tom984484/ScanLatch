import test from "node:test";
import assert from "node:assert/strict";
import { MockD1 } from "./helpers/mock-d1.mjs";
import {
  ORIGIN,
  buildSignedRequest,
  cookieHeader,
  createChallenge,
  createKeyIdentity,
  jsonBody,
  loadSchema,
  makeCtx,
  makeEnv,
  poll,
  requestHeaders,
  resetTestState,
  setCookieHeaders,
  browserRequest,
} from "./helpers/test-helpers.mjs";
import { withScanLatch } from "../src/index.js";

const admin = await createKeyIdentity("admin-one");
const device = await createKeyIdentity(null);
const schema = loadSchema();

function setup(overrides = {}) {
  resetTestState();
  const db = new MockD1();
  db.exec(schema);
  const captured = [];
  const env = makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "multi",
    ...overrides,
  });
  const { ctx } = makeCtx();
  const handler = async (request, envArg, ctxArg) => {
    captured.push({
      headers: Object.fromEntries(request.headers.entries()),
      url: request.url,
      method: request.method,
      ctxSame: ctxArg === ctx,
    });
    return new Response("PROTECTED_OK", {
      status: 200,
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "cache-control": "public, max-age=3600",
        "x-app-header": "preserved",
      },
    });
  };
  const app = { env, ctx, db, fetch: withScanLatch(handler), captured };
  return app;
}

function getProtected(app, path, headers = {}) {
  return app.fetch(
    new Request(`${ORIGIN}${path}`, {
      method: "GET",
      headers: requestHeaders({ Accept: "application/json", ...headers }),
    }),
    app.env,
    app.ctx,
  );
}

async function postJson(app, path, body, headers = {}) {
  return app.fetch(
    new Request(`${ORIGIN}${path}`, {
      method: "POST",
      headers: requestHeaders({ "Content-Type": "application/json", Accept: "application/json", ...headers }),
      body: JSON.stringify(body),
    }),
    app.env,
    app.ctx,
  );
}

test("unauthenticated split: GET+HTML gets zero-external-link scanner page without D1 writes; API/Upgrade gets 401 JSON", async () => {
  const app = setup();
  const before = app.db.snapshotCounts();

  const page = await app.fetch(
    new Request(`${ORIGIN}/dashboard?tab=2`, {
      headers: requestHeaders({ Accept: "text/html,application/xhtml+xml", "X-Forwarded-For": "1.2.3.4" }),
    }),
    app.env,
    app.ctx,
  );
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-type"), /^text\/html/);
  assert.equal(page.headers.get("cache-control"), "no-store");
  assert.equal(page.headers.get("x-frame-options"), "DENY");
  const csp = page.headers.get("content-security-policy");
  for (const piece of [
    "default-src 'none'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'unsafe-inline'",
    "img-src data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
  ]) {
    assert.ok(csp.includes(piece), `CSP missing ${piece}`);
  }
  const html = await page.text();
  assert.ok(html.includes("扫闩"));
  assert.ok(html.includes("qrcodegen"));
  const linkTags = html.match(/<link\b[^>]*>/gi) ?? [];
  assert.equal(linkTags.length, 1, "only the inline favicon link is allowed");
  assert.match(linkTags[0], /^<link rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml,/);
  assert.ok(!linkTags.some((tag) => /https?:\/\//i.test(tag)), "no external stylesheets/fonts");
  // Resource loads only — the footer's static <a href> links are navigation, not external assets.
  assert.ok(
    !/<(?:script|link|img|iframe|source|video|audio|embed|object|track)\b[^>]*\b(?:src|href)\s*=\s*["']https?:\/\//i.test(html),
    "no external asset-loading URLs",
  );
  assert.ok(!/@import\b/i.test(html));
  assert.ok(!/url\(\s*["']?https?:/i.test(html));
  assert.ok(!html.includes("__ORIGIN_JSON__") && !html.includes("__NEXT_JSON__"));
  assert.deepEqual(app.db.snapshotCounts(), before, "GET login page must not write D1");
  assert.equal(app.captured.length, 0);

  const api = await getProtected(app, "/api/data");
  assert.equal(api.status, 401);
  assert.deepEqual(await jsonBody(api), { error: "auth_required", login_url: "/__scanlatch/login" });
  assert.equal(api.headers.get("cache-control"), "private, no-store");

  const post = await app.fetch(
    new Request(`${ORIGIN}/api/data`, {
      method: "POST",
      headers: requestHeaders({ Accept: "text/html" }),
      body: "{}",
    }),
    app.env,
    app.ctx,
  );
  assert.equal(post.status, 401);

  const upgrade = await app.fetch(
    new Request(`${ORIGIN}/ws`, {
      headers: requestHeaders({ Accept: "text/html", Upgrade: "websocket", Connection: "Upgrade" }),
    }),
    app.env,
    app.ctx,
  );
  assert.equal(upgrade.status, 401, "WebSocket Upgrade is never served the HTML page");
});

test("login page sanitizes next and challenge requires same-origin Origin", async () => {
  const app = setup();
  const login = await app.fetch(
    new Request(`${ORIGIN}/__scanlatch/login?next=${encodeURIComponent("https://evil.example/steal")}`, {
      headers: requestHeaders({ Accept: "text/html" }),
    }),
    app.env,
    app.ctx,
  );
  assert.equal(login.status, 200);
  const html = await login.text();
  assert.ok(!html.includes("evil.example"));
  assert.ok(html.includes('var NEXT = "/";'));

  const noOrigin = await postJson(app, "/__scanlatch/challenge", { next: "https://evil.example" });
  assert.equal(noOrigin.status, 403);
  assert.equal((await noOrigin.json()).error, "origin_mismatch");

  const evilNext = await app.fetch(
    new Request(`${ORIGIN}/__scanlatch/challenge`, {
      method: "POST",
      headers: requestHeaders({
        Origin: ORIGIN,
        "Content-Type": "application/json",
        Accept: "application/json",
        "CF-Connecting-IP": "198.51.100.20",
      }),
      body: JSON.stringify({ next: "https://evil.example/steal" }),
    }),
    app.env,
    app.ctx,
  );
  assert.equal(evilNext.status, 200);
  const data = await evilNext.json();
  assert.equal(data.next, "/");
  assert.match(data.verify_code, /^\d{2}-\d{2}$/);
  assert.equal(data.qr.v, 1);
  assert.equal(data.qr.origin, ORIGIN);
  assert.equal(data.qr.sid, data.sid);
  assert.equal(data.qr.code, data.verify_code);
  assert.equal(data.qr.exp, data.exp);
});

test("browser binding prevents cross-browser claim and IP uses CF-Connecting-IP only", async () => {
  const app = setup();
  const first = await createChallenge(app, { ip: "203.0.113.31" });
  assert.equal(first.res.status, 200);
  const sid = first.data.sid;

  const row = app.db.sqlite.prepare("SELECT * FROM __scanlatch_challenges WHERE origin = ? AND sid = ?").get(ORIGIN, sid);
  assert.equal(row.client_ip, "203.0.113.31");
  assert.notEqual(row.client_ip, "198.51.100.77", "X-Forwarded-For must be ignored");
  assert.equal(row.client_geo, "US");
  assert.equal(row.status, "pending");
  assert.equal(row.bind_hash.length, 43);
  const bindHeaders = setCookieHeaders(first.res).filter((c) => c.startsWith("__Host-scanlatch_bind="));
  assert.equal(bindHeaders.length, 1);
  assert.match(bindHeaders[0], /HttpOnly; Secure; SameSite=Lax; Path=\/; Max-Age=120/);

  // Attacker browser: no binding cookie.
  const stolen = await poll(app, { sid, cookies: {}, origin: ORIGIN });
  assert.equal(stolen.res.status, 403);
  assert.equal(stolen.data.error, "browser_binding_mismatch");

  // Different browser gets its own valid binding cookie; it cannot poll the first sid.
  const second = await createChallenge(app, { ip: "203.0.113.32" });
  assert.equal(second.res.status, 200);
  const cross = await poll(app, { sid, cookies: { BIND: second.bind } });
  assert.equal(cross.res.status, 403);
  assert.equal(cross.data.error, "browser_binding_mismatch");
  const unchanged = app.db.sqlite.prepare("SELECT status, approved_device_id FROM __scanlatch_challenges WHERE origin = ? AND sid = ?").get(ORIGIN, sid);
  assert.equal(unchanged.status, "pending");
});

test("admin login flow: approve, atomic poll consumption, trusted headers, forged header stripping, replay", async () => {
  const app = setup();
  const challenge = await createChallenge(app);
  const sid = challenge.data.sid;
  const code = challenge.data.verify_code;

  const approve = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { sid, verify_code: code },
    payloadFields: { sid, verifyCode: code },
  });
  const approveReplayRequest = approve.request.clone();
  const approveRes = await app.fetch(approve.request, app.env, app.ctx);
  assert.equal(approveRes.status, 200, JSON.stringify(await approveRes.clone().json()));
  const approveData = await approveRes.json();
  assert.equal(approveData.role, "admin");
  assert.equal(approveData.actor_id, admin.kid);

  const approvedRow = app.db.sqlite.prepare("SELECT * FROM __scanlatch_challenges WHERE origin = ? AND sid = ?").get(ORIGIN, sid);
  assert.equal(approvedRow.status, "approved");
  assert.equal(approvedRow.approved_role, "admin");
  assert.equal(approvedRow.approved_device_id, admin.kid);
  assert.equal(approvedRow.approved_grant_version, null);

  // Same nonce again -> replay_detected before touching the challenge.
  const replay = await app.fetch(approveReplayRequest, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");

  // Fresh nonce on a consumed/approved challenge -> challenge_expired after approval.
  const secondTry = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { sid, verify_code: code },
    payloadFields: { sid, verifyCode: code },
  });

  const polled = await poll(app, { sid, cookies: challenge.cookies, next: "/dashboard?tab=2" });
  assert.equal(polled.res.status, 200, JSON.stringify(polled.data));
  assert.equal(polled.data.status, "approved");
  assert.equal(polled.data.role, "admin");
  assert.equal(polled.data.next, "/dashboard?tab=2");
  assert.ok(polled.session && polled.session.includes("."));
  const pollCookies = setCookieHeaders(polled.res);
  assert.ok(pollCookies.some((c) => /^__Host-scanlatch_session=.+; HttpOnly; Secure; SameSite=Lax; Path=\/; Max-Age=\d+/.test(c)));
  assert.ok(pollCookies.some((c) => /^__Host-scanlatch_bind=; HttpOnly; Secure; SameSite=Lax; Path=\/; Max-Age=0/.test(c)));

  const consumed = app.db.sqlite.prepare("SELECT status FROM __scanlatch_challenges WHERE origin = ? AND sid = ?").get(ORIGIN, sid);
  assert.equal(consumed.status, "consumed");
  const sessionRow = app.db.sqlite.prepare("SELECT * FROM __scanlatch_sessions WHERE origin = ?").get(ORIGIN);
  assert.equal(sessionRow.role, "admin");
  assert.equal(sessionRow.actor_id, admin.kid);
  assert.equal(sessionRow.grant_version, 0);
  assert.ok(sessionRow.admin_keys_hash.length >= 43);
  assert.equal(sessionRow.expires_at, polled.data.expires_at);

  // A concurrent / repeated poll is one-time: old binding no longer works on consumed challenge.
  const pollAgain = await poll(app, { sid, cookies: challenge.cookies });
  assert.equal(pollAgain.res.status, 410);
  assert.equal(pollAgain.data.error, "challenge_expired");

  // Now the HTTP approval has been marked approved; a brand new nonce must return 410.
  const afterApproved = await app.fetch(secondTry.request, app.env, app.ctx);
  assert.equal(afterApproved.status, 410);
  assert.equal((await afterApproved.json()).error, "challenge_expired");

  // Protected request: forged X-ScanLatch-* headers are stripped before trusted identity is written.
  const pageRes = await getProtected(app, "/dashboard", {
    Accept: "text/html",
    Cookie: `__Host-scanlatch_session=${polled.session}`,
    "X-ScanLatch-Role": "member",
    "X-ScanLatch-Actor-Id": "attacker-controlled",
    "X-ScanLatch-Grant-Exp": "9999999999999",
    "X-ScanLatch-Evil": "forged",
  });
  assert.equal(pageRes.status, 200);
  assert.equal(await pageRes.text(), "PROTECTED_OK");
  assert.equal(pageRes.headers.get("cache-control"), "private, no-store");
  assert.equal(pageRes.headers.get("x-app-header"), "preserved");
  const forwarded = app.captured.at(-1);
  assert.equal(forwarded.headers["x-scanlatch-role"], "admin");
  assert.equal(forwarded.headers["x-scanlatch-actor-id"], admin.kid);
  assert.equal(forwarded.headers["x-scanlatch-grant-exp"] ?? "", "");
  assert.equal(forwarded.headers["x-scanlatch-evil"], undefined);
  assert.equal(forwarded.ctxSame, true);

  // Tampered session HMAC is not accepted.
  const tampered = await getProtected(app, "/dashboard", {
    Cookie: `__Host-scanlatch_session=${polled.session.slice(0, -2)}xx`,
  });
  assert.equal(tampered.status, 401);

  // Admin key rotation (hash change) immediately invalidates existing admin sessions.
  const rotatedEnv = { ...app.env, SCANLATCH_ADMIN_KEYS: "rotated-admin:" + (await createKeyIdentity("rotated-admin")).spkiB64 };
  const rotatedRes = await app.fetch(
    new Request(`${ORIGIN}/dashboard`, {
      headers: requestHeaders({
        Cookie: `__Host-scanlatch_session=${polled.session}`,
        Accept: "application/json",
      }),
    }),
    rotatedEnv,
    app.ctx,
  );
  assert.equal(rotatedRes.status, 401);
});

test("multi-mode member: TOFU apply, admin approve, member session, renew, instant revoke", async () => {
  const app = setup();
  const challenge = await createChallenge(app);
  const sid = challenge.data.sid;
  const code = challenge.data.verify_code;

  const probeNo = await postJson(app, "/__scanlatch/probe", {
    sid,
    device_pubkey: device.spkiB64,
  }, { "CF-Connecting-IP": "203.0.113.10" });
  assert.equal(probeNo.status, 200);
  const probeNoData = await probeNo.json();
  assert.equal(probeNoData.status, "none");
  assert.equal(probeNoData.mode, "multi");
  assert.equal(probeNoData.verify_code, code);
  assert.equal(probeNoData.device_id, device.deviceId);
  assert.equal(probeNoData.fingerprint, device.fingerprint);
  assert.equal(probeNoData.client_ip, "203.0.113.10");
  assert.equal(probeNoData.client_geo, "US");
  assert.equal(probeNoData.client_ua, "ScanLatch-Test-Client/1.0");
  assert.ok(probeNoData.serverNow > 0);

  const remarkRaw = "  我的\n备用机\u0000 <b>请核对</b> " + "x".repeat(130);
  const apply = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: remarkRaw },
    headers: { "CF-Connecting-IP": "203.0.113.50" },
  });
  const applyRes = await app.fetch(apply.request, app.env, app.ctx);
  assert.equal(applyRes.status, 200, JSON.stringify(await applyRes.clone().json()));
  assert.equal((await applyRes.json()).status, "pending");

  const reqRow = app.db.sqlite.prepare("SELECT * FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(reqRow.status, "pending");
  assert.equal(reqRow.fingerprint, device.fingerprint);
  assert.equal(reqRow.device_pubkey, device.spkiB64);
  assert.equal(reqRow.client_ip, "203.0.113.50");
  assert.ok(reqRow.remark.length <= 100);
  assert.ok(!/[\n\u0000]/.test(reqRow.remark));
  assert.equal(reqRow.remark.startsWith("我的 备用机 <b>"), true);

  // Idempotent second apply by same device must not create a duplicate row.
  const applyAgain = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "更新后的备注" },
    headers: { "CF-Connecting-IP": "203.0.113.50" },
  });
  const applyAgainRes = await app.fetch(applyAgain.request, app.env, app.ctx);
  assert.equal(applyAgainRes.status, 200);
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId).c, 1);

  const probePending = await postJson(app, "/__scanlatch/probe", { sid, device_pubkey: device.spkiB64 });
  assert.equal((await probePending.json()).status, "pending");

  // Non-admin cannot list admin data.
  const rogueList = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/list",
    action: "admin_list",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64 },
  });
  const rogueRes = await app.fetch(rogueList.request, app.env, app.ctx);
  assert.equal(rogueRes.status, 401);

  const list = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/list",
    action: "admin_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
  });
  const listReplayRequest = list.request.clone();
  const listRes = await app.fetch(list.request, app.env, app.ctx);
  assert.equal(listRes.status, 200, JSON.stringify(await listRes.clone().json()));
  const listData = await listRes.json();
  assert.equal(listData.pending_count, 1);
  assert.equal(listData.pending[0].device_id, device.deviceId);
  assert.equal(listData.pending[0].fingerprint, device.fingerprint);
  // Replayed admin nonce is rejected.
  const listReplay = await app.fetch(listReplayRequest, app.env, app.ctx);
  assert.equal(listReplay.status, 401);
  assert.equal((await listReplay.json()).error, "replay_detected");

  const now = Date.now();
  const firstGrantExp = now + 60 * 60 * 1000;
  const decide = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: {
      target_device_id: device.deviceId,
      decision: "approve",
      grant_exp_ms: firstGrantExp,
    },
    payloadFields: {
      targetDeviceId: device.deviceId,
      decision: "approve",
      grantExpMs: firstGrantExp,
    },
  });
  const decideRes = await app.fetch(decide.request, app.env, app.ctx);
  assert.equal(decideRes.status, 200, JSON.stringify(await decideRes.clone().json()));
  const decideData = await decideRes.json();
  assert.equal(decideData.decision, "approve");

  const grant1 = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(grant1.status, "active");
  assert.equal(grant1.grant_version, 1);
  assert.equal(grant1.expires_at, firstGrantExp);
  assert.equal(grant1.granted_by_kid, admin.kid);
  assert.equal(grant1.remark, "更新后的备注");

  const probeMember = await postJson(app, "/__scanlatch/probe", { sid, device_pubkey: device.spkiB64 });
  assert.equal((await probeMember.json()).status, "member");

  // Member approves the browser login with its device key.
  const approveMember = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid, verify_code: code },
    payloadFields: { sid, verifyCode: code },
    headers: { "CF-Connecting-IP": "203.0.113.60" },
  });
  const approveMemberRes = await app.fetch(approveMember.request, app.env, app.ctx);
  assert.equal(approveMemberRes.status, 200, JSON.stringify(await approveMemberRes.clone().json()));
  assert.equal((await approveMemberRes.json()).role, "member");

  const polled = await poll(app, { sid, cookies: challenge.cookies });
  assert.equal(polled.res.status, 200, JSON.stringify(polled.data));
  assert.equal(polled.data.role, "member");
  assert.equal(polled.data.expires_at, firstGrantExp, "session expiry capped by grant expiry");
  const memberSessionCookie = polled.session;

  const memberPage = await getProtected(app, "/dashboard", {
    Cookie: `__Host-scanlatch_session=${memberSessionCookie}`,
  });
  assert.equal(memberPage.status, 200);
  const memberFwd = app.captured.at(-1);
  assert.equal(memberFwd.headers["x-scanlatch-role"], "member");
  assert.equal(memberFwd.headers["x-scanlatch-actor-id"], device.deviceId);
  assert.equal(memberFwd.headers["x-scanlatch-grant-exp"], String(firstGrantExp));

  // Renewal via /admin/revoke (action=admin_revoke, decision=renew): extends expiry without version bump.
  const renewedExp = now + 7 * 24 * 3600 * 1000;
  const renew = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: {
      target_device_id: device.deviceId,
      decision: "renew",
      grant_exp_ms: renewedExp,
    },
    payloadFields: {
      targetDeviceId: device.deviceId,
      decision: "renew",
      grantExpMs: renewedExp,
    },
  });
  const renewRes = await app.fetch(renew.request, app.env, app.ctx);
  assert.equal(renewRes.status, 200, JSON.stringify(await renewRes.clone().json()));
  const grantRenewed = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(grantRenewed.expires_at, renewedExp);
  assert.equal(grantRenewed.grant_version, 1);
  assert.equal(grantRenewed.status, "active");

  // Existing session survives a renewal (version unchanged, expiry still future).
  const afterRenew = await getProtected(app, "/dashboard", {
    Cookie: `__Host-scanlatch_session=${memberSessionCookie}`,
  });
  assert.equal(afterRenew.status, 200);

  // Immediate revoke: grant revoked, grant_version+1, member sessions revoked in one batch.
  const revoke = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { target_device_id: device.deviceId, decision: "revoke" },
    payloadFields: { targetDeviceId: device.deviceId, decision: "revoke", grantExpMs: "" },
  });
  const revokeRes = await app.fetch(revoke.request, app.env, app.ctx);
  assert.equal(revokeRes.status, 200, JSON.stringify(await revokeRes.clone().json()));
  const grantRevoked = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(grantRevoked.status, "revoked");
  assert.equal(grantRevoked.grant_version, 2);
  const memberSessions = app.db.sqlite.prepare("SELECT * FROM __scanlatch_sessions WHERE origin = ? AND actor_id = ?").all(ORIGIN, device.deviceId);
  assert.ok(memberSessions.length >= 1);
  assert.ok(memberSessions.every((s) => s.revoked_at !== null));

  const afterRevoke = await getProtected(app, "/dashboard", {
    Cookie: `__Host-scanlatch_session=${memberSessionCookie}`,
  });
  assert.equal(afterRevoke.status, 401);
  assert.equal((await afterRevoke.json()).error, "auth_required");

  const afterRevokeHtml = await app.fetch(
    new Request(`${ORIGIN}/dashboard`, {
      headers: requestHeaders({
        Cookie: `__Host-scanlatch_session=${memberSessionCookie}`,
        Accept: "text/html",
      }),
    }),
    app.env,
    app.ctx,
  );
  assert.equal(afterRevokeHtml.status, 200);
  assert.match(afterRevokeHtml.headers.get("content-type"), /^text\/html/);

  // A revoked member can no longer approve a new login challenge.
  const fresh = await createChallenge(app);
  const approveRevoked = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid: fresh.data.sid, verify_code: fresh.data.verify_code },
    payloadFields: { sid: fresh.data.sid, verifyCode: fresh.data.verify_code },
  });
  const approveRevokedRes = await app.fetch(approveRevoked.request, app.env, app.ctx);
  assert.equal(approveRevokedRes.status, 403);
  assert.equal((await approveRevokedRes.json()).error, "device_revoked");

  // Admin list exposes the revoked grant and audit history.
  const list2 = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/list",
    action: "admin_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
  });
  const list2Res = await app.fetch(list2.request, app.env, app.ctx);
  assert.equal(list2Res.status, 200);
  const list2Data = await list2Res.json();
  assert.equal(list2Data.pending.length, 0);
  assert.equal(list2Data.grants.find((g) => g.device_id === device.deviceId).status, "revoked");
  const eventTypes = new Set(list2Data.audit.map((e) => e.event_type));
  for (const expected of ["challenge_issued", "access_applied", "grant_decided", "session_issued", "session_revoked"]) {
    assert.ok(eventTypes.has(expected), `audit is missing ${expected}`);
  }

  // Regression (M2): revoke also marks the request row, and a revoked member
  // can re-apply, re-enter the pending queue and be approved again.
  const reqAfterRevoke = app.db.sqlite.prepare("SELECT status FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(reqAfterRevoke.status, "revoked");

  const reapply = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "re-apply after revoke" },
  });
  const reapplyRes = await app.fetch(reapply.request, app.env, app.ctx);
  assert.equal(reapplyRes.status, 200, JSON.stringify(await reapplyRes.clone().json()));
  assert.equal((await reapplyRes.json()).status, "pending");
  const reqPendingAgain = app.db.sqlite.prepare("SELECT status, decided_by_kid FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(reqPendingAgain.status, "pending");
  assert.equal(reqPendingAgain.decided_by_kid, null);

  const listReapply = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/list",
    action: "admin_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
  });
  const listReapplyRes = await app.fetch(listReapply.request, app.env, app.ctx);
  assert.equal(listReapplyRes.status, 200);
  const listReapplyData = await listReapplyRes.json();
  assert.ok(listReapplyData.pending.some((p) => p.device_id === device.deviceId), "revoked member re-appears in the pending queue");

  const approveAgain = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { target_device_id: device.deviceId, decision: "approve" },
    payloadFields: { targetDeviceId: device.deviceId, decision: "approve" },
  });
  const approveAgainRes = await app.fetch(approveAgain.request, app.env, app.ctx);
  assert.equal(approveAgainRes.status, 200, JSON.stringify(await approveAgainRes.clone().json()));
  const grantAfterReapprove = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(grantAfterReapprove.status, "active");
  assert.equal(grantAfterReapprove.grant_version, 3);

  // The member can approve the browser login again with a new grant version.
  const approveMemberAgain = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid: fresh.data.sid, verify_code: fresh.data.verify_code },
    payloadFields: { sid: fresh.data.sid, verifyCode: fresh.data.verify_code },
  });
  const approveMemberAgainRes = await app.fetch(approveMemberAgain.request, app.env, app.ctx);
  assert.equal(approveMemberAgainRes.status, 200, JSON.stringify(await approveMemberAgainRes.clone().json()));
  assert.equal((await approveMemberAgainRes.json()).role, "member");
});

test("single mode rejects member apply and probe reports single mode", async () => {
  const app = setup({ SCANLATCH_MODE: "single" });
  const challenge = await createChallenge(app);
  const probe = await postJson(app, "/__scanlatch/probe", {
    sid: challenge.data.sid,
    device_pubkey: device.spkiB64,
  });
  assert.equal(probe.status, 200);
  const probeData = await probe.json();
  assert.equal(probeData.mode, "single");
  assert.equal(probeData.status, "none");

  const apply = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "should be denied" },
  });
  const applyRes = await app.fetch(apply.request, app.env, app.ctx);
  assert.equal(applyRes.status, 403);
  assert.equal((await applyRes.json()).error, "single_mode_only");
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_requests").get().c, 0);
});

test("single mode blocks historic member sessions, member approvals and member session issuance", async () => {
  const app = setup();
  const challenge = await createChallenge(app);
  const sid = challenge.data.sid;
  const code = challenge.data.verify_code;

  // Build up a fully approved, logged-in member while the site is still multi.
  const apply = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "historic member" },
  });
  assert.equal((await app.fetch(apply.request, app.env, app.ctx)).status, 200);
  const decide = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { target_device_id: device.deviceId, decision: "approve" },
    payloadFields: { targetDeviceId: device.deviceId, decision: "approve" },
  });
  assert.equal((await app.fetch(decide.request, app.env, app.ctx)).status, 200);
  const approveMember = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid, verify_code: code },
    payloadFields: { sid, verifyCode: code },
  });
  assert.equal((await app.fetch(approveMember.request, app.env, app.ctx)).status, 200);
  const polled = await poll(app, { sid, cookies: challenge.cookies });
  assert.equal(polled.res.status, 200);
  assert.equal(polled.data.role, "member");
  const memberCookie = `__Host-scanlatch_session=${polled.session}`;
  assert.equal((await getProtected(app, "/dashboard", { Cookie: memberCookie })).status, 200);

  // A second challenge is already approved by that member but not polled yet.
  const staged = await createChallenge(app);
  const stageApprove = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid: staged.data.sid, verify_code: staged.data.verify_code },
    payloadFields: { sid: staged.data.sid, verifyCode: staged.data.verify_code },
  });
  assert.equal((await app.fetch(stageApprove.request, app.env, app.ctx)).status, 200);

  // Flip the site to single mode (admin-only).
  app.env = makeEnv(app.db, { SCANLATCH_ADMIN_KEYS: admin.spki, SCANLATCH_MODE: "single" });

  // 1. The historic member session no longer authenticates.
  const afterSwitch = await getProtected(app, "/dashboard", { Cookie: memberCookie });
  assert.equal(afterSwitch.status, 401);
  assert.equal((await afterSwitch.json()).error, "auth_required");

  // 2. Probe no longer reports the historic grant as member.
  const probe = await postJson(app, "/__scanlatch/probe", {
    sid: staged.data.sid,
    device_pubkey: device.spkiB64,
  });
  assert.equal(probe.status, 200);
  assert.equal((await probe.json()).status, "none");

  // 3. Polling the pre-approved challenge cannot mint a member session.
  const blockedPoll = await poll(app, { sid: staged.data.sid, cookies: staged.cookies });
  assert.equal(blockedPoll.res.status, 403);
  assert.equal(blockedPoll.data.error, "single_mode_only");
  assert.equal(blockedPoll.session, null);

  // 4. A member key cannot approve a login challenge in single mode.
  const fresh = await createChallenge(app);
  const memberApprove = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid: fresh.data.sid, verify_code: fresh.data.verify_code },
    payloadFields: { sid: fresh.data.sid, verifyCode: fresh.data.verify_code },
  });
  const memberApproveRes = await app.fetch(memberApprove.request, app.env, app.ctx);
  assert.equal(memberApproveRes.status, 403);
  assert.equal((await memberApproveRes.json()).error, "single_mode_only");

  // 5. Admin login still works in single mode.
  const adminChallenge = await createChallenge(app);
  const adminApprove = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { sid: adminChallenge.data.sid, verify_code: adminChallenge.data.verify_code },
    payloadFields: { sid: adminChallenge.data.sid, verifyCode: adminChallenge.data.verify_code },
  });
  assert.equal((await app.fetch(adminApprove.request, app.env, app.ctx)).status, 200);
  const adminPoll = await poll(app, { sid: adminChallenge.data.sid, cookies: adminChallenge.cookies });
  assert.equal(adminPoll.res.status, 200);
  assert.equal(adminPoll.data.role, "admin");
  assert.equal(
    (await getProtected(app, "/dashboard", { Cookie: `__Host-scanlatch_session=${adminPoll.session}` })).status,
    200,
  );
});

test("expired member grant: probe drops to none and /apply re-opens a pending request (no deadlock)", async () => {
  const app = setup();
  const applicant = await createKeyIdentity(null);

  const firstApply = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: applicant.deviceId,
    privateKey: applicant.privateKey,
    extraBody: { device_pubkey: applicant.spkiB64, remark: "first" },
    headers: { "CF-Connecting-IP": "203.0.113.70" },
  });
  assert.equal((await app.fetch(firstApply.request, app.env, app.ctx)).status, 200);

  const decide = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { target_device_id: applicant.deviceId, decision: "approve" },
    payloadFields: { targetDeviceId: applicant.deviceId, decision: "approve" },
  });
  assert.equal((await app.fetch(decide.request, app.env, app.ctx)).status, 200);

  // Simulate the temporary grant running out (same row a time-based expiry leaves).
  app.db.sqlite
    .prepare("UPDATE __scanlatch_grants SET expires_at = ? WHERE origin = ? AND device_id = ?")
    .run(Date.now() - 1000, ORIGIN, applicant.deviceId);

  const probeChallenge = await createChallenge(app);
  const probe = await postJson(app, "/__scanlatch/probe", {
    sid: probeChallenge.data.sid,
    device_pubkey: applicant.spkiB64,
  });
  assert.equal(probe.status, 200);
  assert.equal((await probe.json()).status, "none", "an expired grant is not an active membership");

  const reapply = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: applicant.deviceId,
    privateKey: applicant.privateKey,
    extraBody: { device_pubkey: applicant.spkiB64, remark: "renew me" },
    headers: { "CF-Connecting-IP": "203.0.113.71" },
  });
  const reapplyRes = await app.fetch(reapply.request, app.env, app.ctx);
  assert.equal(reapplyRes.status, 200, JSON.stringify(await reapplyRes.clone().json()));
  assert.equal((await reapplyRes.json()).status, "pending", "an expired grant must not keep the request approved");

  const row = app.db.sqlite
    .prepare("SELECT status, client_ip, decided_by_kid, remark FROM __scanlatch_requests WHERE origin = ? AND device_id = ?")
    .get(ORIGIN, applicant.deviceId);
  assert.equal(row.status, "pending");
  assert.equal(row.client_ip, "203.0.113.71", "client_ip is refreshed on conflict");
  assert.equal(row.decided_by_kid, null);
  assert.equal(row.remark, "renew me");

  // The admin can approve the re-application and the member is active again.
  const decideAgain = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { target_device_id: applicant.deviceId, decision: "approve" },
    payloadFields: { targetDeviceId: applicant.deviceId, decision: "approve" },
  });
  assert.equal((await app.fetch(decideAgain.request, app.env, app.ctx)).status, 200);
  const grant = app.db.sqlite
    .prepare("SELECT status, expires_at FROM __scanlatch_grants WHERE origin = ? AND device_id = ?")
    .get(ORIGIN, applicant.deviceId);
  assert.equal(grant.status, "active");
  assert.equal(grant.expires_at, null);
  const probeAfter = await postJson(app, "/__scanlatch/probe", {
    sid: probeChallenge.data.sid,
    device_pubkey: applicant.spkiB64,
  });
  assert.equal((await probeAfter.json()).status, "member");
});

test("reserved /__scanlatch namespace cannot be reached through letter case or percent-encoding", async () => {
  const app = setup();
  for (const path of [
    "/__ScanLatch/login",
    "/__SCANLATCH/login",
    "/%5f_scanlatch/login",
    "/%5f%5fscanlatch/poll",
    "/__scanLatch",
  ]) {
    const res = await app.fetch(
      new Request(`${ORIGIN}${path}`, {
        method: "POST",
        headers: requestHeaders({ Accept: "application/json", "Content-Type": "application/json" }),
        body: "{}",
      }),
      app.env,
      app.ctx,
    );
    assert.equal(res.status, 400, `${path} must be rejected outright`);
    assert.equal((await res.json()).error, "invalid_path");
  }
  assert.equal(app.captured.length, 0, "no variant of the reserved namespace may reach upstream");

  // The canonical lowercase path still works (and is handled by the gate, not upstream).
  const canonical = await postJson(app, "/__scanlatch/probe", { sid: "bad" });
  assert.equal(canonical.status, 400);
  assert.equal((await canonical.json()).error, "invalid_request");
  assert.equal(app.captured.length, 0);
});

test("logout is POST+same-origin, revokes session server-side, and GET logout is rejected", async () => {
  const app = setup();
  const challenge = await createChallenge(app);
  const approve = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { sid: challenge.data.sid, verify_code: challenge.data.verify_code },
    payloadFields: { sid: challenge.data.sid, verifyCode: challenge.data.verify_code },
  });
  await app.fetch(approve.request, app.env, app.ctx);
  const polled = await poll(app, { sid: challenge.data.sid, cookies: challenge.cookies });
  assert.equal(polled.res.status, 200);

  const getLogout = await app.fetch(
    new Request(`${ORIGIN}/__scanlatch/logout`, {
      headers: requestHeaders({ Cookie: `__Host-scanlatch_session=${polled.session}`, Origin: ORIGIN }),
    }),
    app.env,
    app.ctx,
  );
  assert.equal(getLogout.status, 405);

  const crossSiteLogout = await postJson(app, "/__scanlatch/logout", {}, {
    Origin: "https://evil.example",
    Cookie: `__Host-scanlatch_session=${polled.session}`,
  });
  assert.equal(crossSiteLogout.status, 403);

  const logout = await app.fetch(
    new Request(`${ORIGIN}/__scanlatch/logout`, {
      method: "POST",
      headers: requestHeaders({
        Origin: ORIGIN,
        "Content-Type": "application/json",
        Accept: "application/json",
        Cookie: `__Host-scanlatch_session=${polled.session}`,
      }),
      body: "{}",
    }),
    app.env,
    app.ctx,
  );
  assert.equal(logout.status, 200);
  const cookies = setCookieHeaders(logout);
  assert.ok(cookies.some((c) => /^__Host-scanlatch_session=;.*Max-Age=0/.test(c)));
  const sessionRow = app.db.sqlite.prepare("SELECT revoked_at FROM __scanlatch_sessions WHERE origin = ?").get(ORIGIN);
  assert.notEqual(sessionRow.revoked_at, null);

  const after = await getProtected(app, "/dashboard", {
    Cookie: `__Host-scanlatch_session=${polled.session}`,
  });
  assert.equal(after.status, 401);
});

test("admin purge: atomic site-wide revoke kills member and admin browser sessions, grants and pending requests", async () => {
  const app = setup();
  const pendingApplicant = await createKeyIdentity(null);

  // Member gets approved and holds a live browser session.
  const challenge = await createChallenge(app);
  const apply = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "purge-test" },
  });
  const applyRes = await app.fetch(apply.request, app.env, app.ctx);
  assert.equal(applyRes.status, 200);

  // A second applicant stays in the pending queue.
  const applyPending = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: pendingApplicant.deviceId,
    privateKey: pendingApplicant.privateKey,
    extraBody: { device_pubkey: pendingApplicant.spkiB64, remark: "still-pending" },
  });
  assert.equal((await app.fetch(applyPending.request, app.env, app.ctx)).status, 200);

  const decide = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { target_device_id: device.deviceId, decision: "approve" },
    payloadFields: { targetDeviceId: device.deviceId, decision: "approve" },
  });
  assert.equal((await app.fetch(decide.request, app.env, app.ctx)).status, 200);

  const approveMember = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid: challenge.data.sid, verify_code: challenge.data.verify_code },
    payloadFields: { sid: challenge.data.sid, verifyCode: challenge.data.verify_code },
  });
  assert.equal((await app.fetch(approveMember.request, app.env, app.ctx)).status, 200);
  const memberPoll = await poll(app, { sid: challenge.data.sid, cookies: challenge.cookies });
  assert.equal(memberPoll.res.status, 200);
  const memberCookie = `__Host-scanlatch_session=${memberPoll.session}`;
  assert.equal((await getProtected(app, "/dashboard", { Cookie: memberCookie })).status, 200);

  // Admin browser session is live too.
  const adminChallenge = await createChallenge(app);
  const approveAdmin = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { sid: adminChallenge.data.sid, verify_code: adminChallenge.data.verify_code },
    payloadFields: { sid: adminChallenge.data.sid, verifyCode: adminChallenge.data.verify_code },
  });
  assert.equal((await app.fetch(approveAdmin.request, app.env, app.ctx)).status, 200);
  const adminPoll = await poll(app, { sid: adminChallenge.data.sid, cookies: adminChallenge.cookies });
  assert.equal(adminPoll.res.status, 200);
  const adminCookie = `__Host-scanlatch_session=${adminPoll.session}`;
  assert.equal((await getProtected(app, "/dashboard", { Cookie: adminCookie })).status, 200);

  // An approved-but-unconsumed challenge is a live session grant until polled.
  const orphan = await createChallenge(app);
  const approveOrphan = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { sid: orphan.data.sid, verify_code: orphan.data.verify_code },
    payloadFields: { sid: orphan.data.sid, verifyCode: orphan.data.verify_code },
  });
  assert.equal((await app.fetch(approveOrphan.request, app.env, app.ctx)).status, 200);
  assert.equal(
    app.db.sqlite
      .prepare("SELECT status FROM __scanlatch_challenges WHERE origin = ? AND sid = ?")
      .get(ORIGIN, orphan.data.sid).status,
    "approved",
  );

  // A member-signed purge is rejected: only admin kids may purge.
  const roguePurge = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/purge",
    action: "admin_purge",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64 },
  });
  const rogueRes = await app.fetch(roguePurge.request, app.env, app.ctx);
  assert.equal(rogueRes.status, 401);
  assert.equal((await rogueRes.json()).error, "invalid_signature");

  const beforePurge = app.db.sqlite
    .prepare("SELECT status, grant_version FROM __scanlatch_grants WHERE origin = ? AND device_id = ?")
    .get(ORIGIN, device.deviceId);
  assert.equal(beforePurge.status, "active");
  assert.equal(beforePurge.grant_version, 1);

  const purge = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/purge",
    action: "admin_purge",
    actorId: admin.kid,
    privateKey: admin.privateKey,
  });
  const purgeRequest = purge.request.clone();
  const purgeRes = await app.fetch(purge.request, app.env, app.ctx);
  assert.equal(purgeRes.status, 200, JSON.stringify(await purgeRes.clone().json()));
  const purgeData = await purgeRes.json();
  assert.equal(purgeData.ok, true);
  assert.equal(purgeData.action, "purge");
  assert.equal(purgeData.origin, ORIGIN);

  // Nonce replay is rejected after the atomic batch.
  const replay = await app.fetch(purgeRequest, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");

  // Grants: every row revoked, grant_version bumped.
  const grant = app.db.sqlite
    .prepare("SELECT status, grant_version FROM __scanlatch_grants WHERE origin = ? AND device_id = ?")
    .get(ORIGIN, device.deviceId);
  assert.equal(grant.status, "revoked");
  assert.equal(grant.grant_version, beforePurge.grant_version + 1);

  // Requests: pending and approved both become revoked.
  const reqApproved = app.db.sqlite.prepare("SELECT status FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  const reqPending = app.db.sqlite.prepare("SELECT status FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, pendingApplicant.deviceId);
  assert.equal(reqApproved.status, "revoked");
  assert.equal(reqPending.status, "revoked");

  // Every live session (member and admin) is revoked.
  const sessions = app.db.sqlite.prepare("SELECT role, revoked_at FROM __scanlatch_sessions WHERE origin = ?").all(ORIGIN);
  assert.ok(sessions.length >= 2);
  assert.ok(sessions.every((row) => row.revoked_at !== null), "all browser sessions are kicked immediately");
  const kickedMember = await getProtected(app, "/dashboard", { Cookie: memberCookie });
  assert.equal(kickedMember.status, 401);
  assert.equal((await kickedMember.json()).error, "auth_required");
  const kickedAdmin = await getProtected(app, "/dashboard", { Cookie: adminCookie });
  assert.equal(kickedAdmin.status, 401);

  // Every pending/approved challenge is denied by the purge, so polling an
  // already-approved challenge can never mint a fresh session.
  const orphanRow = app.db.sqlite
    .prepare("SELECT status FROM __scanlatch_challenges WHERE origin = ? AND sid = ?")
    .get(ORIGIN, orphan.data.sid);
  assert.equal(orphanRow.status, "denied");
  const orphanPoll = await poll(app, { sid: orphan.data.sid, cookies: orphan.cookies });
  assert.equal(orphanPoll.res.status, 403);
  assert.equal(orphanPoll.data.error, "access_denied");
  assert.equal(orphanPoll.session, null, "no session cookie may be issued after a purge");
  const liveChallengeStatuses = app.db.sqlite
    .prepare("SELECT status FROM __scanlatch_challenges WHERE origin = ? AND status IN ('pending', 'approved')")
    .all(ORIGIN);
  assert.equal(liveChallengeStatuses.length, 0);

  // The revoked member lost authorization: cannot approve a new login.
  const fresh = await createChallenge(app);
  const approveAfterPurge = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid: fresh.data.sid, verify_code: fresh.data.verify_code },
    payloadFields: { sid: fresh.data.sid, verifyCode: fresh.data.verify_code },
  });
  const approveAfterPurgeRes = await app.fetch(approveAfterPurge.request, app.env, app.ctx);
  assert.equal(approveAfterPurgeRes.status, 403);
  assert.equal((await approveAfterPurgeRes.json()).error, "device_revoked");

  // Audit row records the site purge.
  const audit = app.db.sqlite.prepare("SELECT * FROM __scanlatch_audit WHERE origin = ? AND event_type = 'site_purged'").all(ORIGIN);
  assert.equal(audit.length, 1);
  assert.equal(audit[0].actor_id, admin.kid);
  assert.equal(JSON.parse(audit[0].detail_json).reason, "admin_purge");
});

test("optional SCANLATCH_SITE_NAME is sanitized, capped at 40 chars and echoed by probe/admin_list/login page", async () => {
  const rawName = "  Ops\u0007  Panel\n\t" + "x".repeat(60);
  const expected = ("Ops Panel " + "x".repeat(60)).slice(0, 40);
  const app = setup({ SCANLATCH_SITE_NAME: rawName });

  const challenge = await createChallenge(app);
  const probe = await postJson(app, "/__scanlatch/probe", { sid: challenge.data.sid });
  assert.equal(probe.status, 200);
  assert.equal((await probe.json()).site_name, expected);

  const list = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/list",
    action: "admin_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
  });
  const listRes = await app.fetch(list.request, app.env, app.ctx);
  assert.equal(listRes.status, 200);
  assert.equal((await listRes.json()).site_name, expected);

  const page = await app.fetch(
    new Request(`${ORIGIN}/login`, { headers: requestHeaders({ Accept: "text/html" }) }),
    app.env,
    app.ctx,
  );
  const html = await page.text();
  assert.ok(html.includes(`var SITE_NAME = ${JSON.stringify(expected)};`));
  assert.ok(!html.includes("\u0007"), "control characters never reach the page");

  // Unset => empty string, and no control characters leak from a non-string value.
  const plain = setup();
  const plainChallenge = await createChallenge(plain);
  const plainProbe = await postJson(plain, "/__scanlatch/probe", { sid: plainChallenge.data.sid });
  assert.equal((await plainProbe.json()).site_name, "");
});
