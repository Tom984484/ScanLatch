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
import { auditCategoryPredicate } from "../src/protocol.js";

const admin = await createKeyIdentity("admin-member-site");
const schema = loadSchema();
const OTHER_ORIGIN = "https://other.example.com";
const SITE_NAME = "成员测试站";
const NOTIFY_URL = "https://hooks.example.com/notify";

/* --------------------------------- harness -------------------------------- */

function setup(overrides = {}) {
  resetTestState();
  const db = new MockD1();
  db.exec(schema);
  const env = makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "multi",
    SCANLATCH_SITE_NAME: SITE_NAME,
    ...overrides,
  });
  const { ctx, tasks } = makeCtx();
  const app = { env, ctx, tasks, db, fetch: withScanLatch(async () => new Response("UPSTREAM_OK")) };
  return app;
}

async function adminAction(app, { apiPath, action, extraBody = {}, payloadFields = {}, actor = admin }) {
  const built = await buildSignedRequest({
    apiPath,
    action,
    actorId: actor.kid,
    privateKey: actor.privateKey,
    extraBody,
    payloadFields,
  });
  return app.fetch(built.request, app.env, app.ctx);
}

function upsertPolicy(app, policy) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/policy/upsert",
    action: "admin_policy_upsert",
    extraBody: policy,
    payloadFields: { targetDeviceId: policy.policy_id },
  });
}

async function applyMember(app, device, remark = "member-site test") {
  const built = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark },
  });
  return app.fetch(built.request, app.env, app.ctx);
}

async function decide(app, targetDeviceId, decision, { policyId, grantExpMs } = {}) {
  const extraBody = { target_device_id: targetDeviceId, decision };
  const payloadFields = { targetDeviceId, decision };
  if (policyId !== undefined) extraBody.policy_id = policyId;
  if (grantExpMs !== undefined && grantExpMs !== null) {
    extraBody.grant_exp_ms = grantExpMs;
    payloadFields.grantExpMs = String(grantExpMs);
  }
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    extraBody,
    payloadFields,
  });
}

function revokeMember(app, targetDeviceId) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    extraBody: { target_device_id: targetDeviceId, decision: "revoke" },
    payloadFields: { targetDeviceId, decision: "revoke" },
  });
}

async function memberSigned(app, device, { apiPath, action, origin = ORIGIN, env, extraBody = {} }) {
  const built = await buildSignedRequest({
    origin,
    apiPath,
    action,
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, ...extraBody },
  });
  // Keep the original request unconsumed so callers can replay it byte-for-byte.
  const res = await app.fetch(built.request.clone(), env ?? app.env, app.ctx);
  return { res, request: built.request, nonce: built.nonce };
}

const memberStatus = (app, device, opts = {}) => memberSigned(app, device, {
  apiPath: "/__scanlatch/member/status",
  action: "member_status",
  ...opts,
});
const memberLeave = (app, device, opts = {}) => memberSigned(app, device, {
  apiPath: "/__scanlatch/member/leave",
  action: "member_leave",
  ...opts,
});

async function loginMember(app, device) {
  const challenge = await createChallenge(app);
  const approve = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, sid: challenge.data.sid, verify_code: challenge.data.verify_code },
    payloadFields: { sid: challenge.data.sid, verifyCode: challenge.data.verify_code },
  });
  const approved = await app.fetch(approve.request, app.env, app.ctx);
  assert.equal(approved.status, 200, JSON.stringify(await approved.clone().json()));
  const polled = await poll(app, { sid: challenge.data.sid, cookies: challenge.cookies });
  assert.equal(polled.res.status, 200, JSON.stringify(polled.data));
  assert.ok(polled.session, "member session cookie");
  return polled.session;
}

function logoutRequest(cookie, accept = "application/json") {
  const headers = requestHeaders({
    Origin: ORIGIN,
    Accept: accept,
    "Content-Type": "application/json",
    Cookie: `__Host-scanlatch_session=${cookie}`,
  });
  return new Request(`${ORIGIN}/__scanlatch/logout`, {
    method: "POST",
    headers,
    body: accept === "application/json" ? "{}" : undefined,
  });
}

function grantRow(app, deviceId) {
  return app.db.sqlite.prepare(
    "SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?",
  ).get(ORIGIN, deviceId);
}
function requestRow(app, deviceId) {
  return app.db.sqlite.prepare(
    "SELECT * FROM __scanlatch_requests WHERE origin = ? AND device_id = ?",
  ).get(ORIGIN, deviceId);
}
function auditRows(app, eventType, targetId) {
  return app.db.sqlite.prepare(
    "SELECT * FROM __scanlatch_audit WHERE origin = ? AND event_type = ? AND target_id = ? ORDER BY id",
  ).all(ORIGIN, eventType, targetId);
}
function countAudit(app, eventType) {
  return Number(app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ? AND event_type = ?",
  ).get(ORIGIN, eventType).c);
}

/* ------------------------------ member/status ----------------------------- */

test("member/status: signed read-only endpoint covers unknown → pending → rejected → active → revoked, blocked, burns the nonce", async () => {
  const app = setup();
  assert.equal((await upsertPolicy(app, {
    policy_id: "p1", name: "只读模板", allow_paths: ["/a"], deny_paths: [], methods: ["*"],
  })).status, 200);
  const member = await createKeyIdentity(null);

  // unknown: a valid member signature for a device with no grant/request row
  let r = await memberStatus(app, member);
  assert.equal(r.res.status, 200);
  let j = await r.res.json();
  assert.equal(j.ok, true);
  assert.equal(j.origin, ORIGIN);
  assert.equal(j.site_name, SITE_NAME);
  assert.equal(j.mode, "multi");
  assert.equal(j.device_id, member.deviceId);
  assert.equal(j.fingerprint, member.fingerprint);
  assert.equal(j.status, "unknown");
  assert.equal(j.policy_id, null);
  assert.equal(j.policy_name, null);
  assert.equal(j.expires_at, null);
  assert.ok(Number.isSafeInteger(j.serverNow) && j.serverNow > 0);

  // the same signed request cannot be replayed (nonce consumed by the read)
  const replay = await app.fetch(r.request, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");

  // pending
  assert.equal((await applyMember(app, member, "第一次申请")).status, 200);
  j = await (await memberStatus(app, member)).res.json();
  assert.equal(j.status, "pending");

  // rejected
  assert.equal((await decide(app, member.deviceId, "reject")).status, 200);
  j = await (await memberStatus(app, member)).res.json();
  assert.equal(j.status, "rejected");

  // re-apply → pending → approve with a template and an expiry
  assert.equal((await applyMember(app, member, "再次申请")).status, 200);
  j = await (await memberStatus(app, member)).res.json();
  assert.equal(j.status, "pending");
  const exp = Date.now() + 3_600_000;
  assert.equal((await decide(app, member.deviceId, "approve", { policyId: "p1", grantExpMs: exp })).status, 200);
  j = await (await memberStatus(app, member)).res.json();
  assert.equal(j.status, "active");
  assert.equal(j.policy_id, "p1");
  assert.equal(j.policy_name, "只读模板");
  assert.equal(Number(j.expires_at), exp);

  // admin revoke → revoked
  assert.equal((await revokeMember(app, member.deviceId)).status, 200);
  j = await (await memberStatus(app, member)).res.json();
  assert.equal(j.status, "revoked");

  // blocked (a separate device)
  const blocked = await createKeyIdentity(null);
  assert.equal((await applyMember(app, blocked, "请拉黑我")).status, 200);
  assert.equal((await decide(app, blocked.deviceId, "block")).status, 200);
  const bj = await (await memberStatus(app, blocked)).res.json();
  assert.equal(bj.status, "blocked");

  // the new audit events are part of the access category
  const accessCategory = auditCategoryPredicate("access").params;
  assert.equal(accessCategory.includes("member_left"), true);
  assert.equal(accessCategory.includes("member_apply_withdrawn"), true);
});

test("member/status is origin-isolated: the same signer on another origin sees unknown while the original grant stays active", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member, "origin isolation")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
  assert.equal((await (await memberStatus(app, member)).res.json()).status, "active");

  const otherEnv = makeEnv(app.db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "multi",
    SCANLATCH_ORIGIN: OTHER_ORIGIN,
    SCANLATCH_SITE_NAME: "另一站点",
  });
  const other = await memberStatus(app, member, { origin: OTHER_ORIGIN, env: otherEnv });
  assert.equal(other.res.status, 200);
  const oj = await other.res.json();
  assert.equal(oj.origin, OTHER_ORIGIN);
  assert.equal(oj.site_name, "另一站点");
  assert.equal(oj.status, "unknown");
  assert.equal(oj.policy_id, null);

  // the original origin's grant is untouched
  assert.equal((await (await memberStatus(app, member)).res.json()).status, "active");
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_grants WHERE origin = ?").get(OTHER_ORIGIN).c, 0);
});

/* ------------------------------ member/leave ------------------------------ */

test("member/leave (active member): one batch revokes grant+version, request and sessions, writes audit and consumes the nonce", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  await upsertPolicy(app, { policy_id: "p1", name: "只读模板", allow_paths: ["/a"], deny_paths: [], methods: ["*"] });
  assert.equal((await applyMember(app, member, "我要退出")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve", { policyId: "p1" })).status, 200);
  const cookie1 = await loginMember(app, member);
  const cookie2 = await loginMember(app, member);
  // both sessions were valid before the leave
  const liveBefore = app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_sessions WHERE origin = ? AND actor_id = ? AND revoked_at IS NULL",
  ).get(ORIGIN, member.deviceId).c;
  assert.equal(Number(liveBefore), 2);
  const before = grantRow(app, member.deviceId);
  assert.equal(before.status, "active");
  const versionBefore = Number(before.grant_version);

  const leave = await memberLeave(app, member);
  assert.equal(leave.res.status, 200);
  const lj = await leave.res.json();
  assert.equal(lj.ok, true);
  assert.equal(lj.prior_status, "active");
  assert.equal(lj.changed, true);
  assert.equal(lj.device_id, member.deviceId);
  assert.equal(lj.fingerprint, member.fingerprint);

  const after = grantRow(app, member.deviceId);
  assert.equal(after.status, "revoked");
  assert.equal(Number(after.grant_version), versionBefore + 1);
  assert.equal(requestRow(app, member.deviceId).status, "revoked");
  const liveAfter = app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_sessions WHERE origin = ? AND actor_id = ? AND revoked_at IS NULL",
  ).get(ORIGIN, member.deviceId).c;
  assert.equal(Number(liveAfter), 0, "every live session of the leaving member is revoked");

  const audits = auditRows(app, "member_left", member.deviceId);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].actor_id, member.deviceId);
  const detail = JSON.parse(audits[0].detail_json);
  assert.equal(detail.fingerprint, member.fingerprint);
  assert.equal(detail.remark, "我要退出");
  assert.equal(detail.prior_status, "active");
  assert.equal(countAudit(app, "member_apply_withdrawn"), 0);

  // nonce was consumed in the same batch
  const nonceRows = app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_nonces WHERE origin = ? AND nonce = ?",
  ).get(ORIGIN, leave.nonce).c;
  assert.equal(Number(nonceRows), 1);
  const replay = await app.fetch(leave.request, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");

  // the revoked member's browser cookie no longer passes the gate
  for (const cookie of [cookie1, cookie2]) {
    const gated = await app.fetch(new Request(`${ORIGIN}/dashboard`, {
      headers: requestHeaders({ Accept: "application/json", Cookie: `__Host-scanlatch_session=${cookie}` }),
    }), app.env, app.ctx);
    assert.equal(gated.status, 401);
  }

  // status now reports revoked; a second leave is an idempotent no-op
  assert.equal((await (await memberStatus(app, member)).res.json()).status, "revoked");
  const again = await memberLeave(app, member);
  assert.equal(again.res.status, 200);
  const aj = await again.res.json();
  assert.equal(aj.prior_status, "none");
  assert.equal(aj.changed, false);
  assert.equal(countAudit(app, "member_left"), 1);
});

test("member/leave (pending applicant): withdraws the request, removes it from the admin pending queue, audits and burns the nonce", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member, "请撤回我的申请")).status, 200);
  const before = await (await adminAction(app, { apiPath: "/__scanlatch/admin/list", action: "admin_list" })).json();
  assert.equal(before.pending_count, 1);
  assert.equal(before.pending[0].device_id, member.deviceId);

  const leave = await memberLeave(app, member);
  assert.equal(leave.res.status, 200);
  const lj = await leave.res.json();
  assert.equal(lj.prior_status, "pending");
  assert.equal(lj.changed, true);

  assert.equal(requestRow(app, member.deviceId).status, "revoked");
  assert.equal(grantRow(app, member.deviceId), undefined);
  const after = await (await adminAction(app, { apiPath: "/__scanlatch/admin/list", action: "admin_list" })).json();
  assert.equal(after.pending_count, 0);
  assert.equal(after.pending.length, 0, "withdrawn request is no longer in the pending queue");

  const audits = auditRows(app, "member_apply_withdrawn", member.deviceId);
  assert.equal(audits.length, 1);
  const detail = JSON.parse(audits[0].detail_json);
  assert.equal(detail.fingerprint, member.fingerprint);
  assert.equal(detail.remark, "请撤回我的申请");
  assert.equal(detail.prior_status, "pending");
  assert.equal(countAudit(app, "member_left"), 0);

  const nonceRows = app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_nonces WHERE origin = ? AND nonce = ?",
  ).get(ORIGIN, leave.nonce).c;
  assert.equal(Number(nonceRows), 1);
  const replay = await app.fetch(leave.request, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");

  assert.equal((await (await memberStatus(app, member)).res.json()).status, "revoked");
  // the withdrawn applicant can re-apply and re-enter the pending queue
  assert.equal((await applyMember(app, member, "重新申请")).status, 200);
  assert.equal((await (await memberStatus(app, member)).res.json()).status, "pending");
});

test("member/leave notifies the admin webhook via waitUntil; webhook failure never blocks the 200", async () => {
  const app = setup({ SCANLATCH_NOTIFY_WEBHOOK: NOTIFY_URL });
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(null, { status: 204 });
  };
  try {
    // pending -> withdraw notification
    const pending = await createKeyIdentity(null);
    assert.equal((await applyMember(app, pending, "撤回备注")).status, 200);
    await flushTasks(app.ctx);
    calls.length = 0;
    const withdraw = await memberLeave(app, pending);
    assert.equal(withdraw.res.status, 200);
    await flushTasks(app.ctx);
    assert.equal(calls.length, 1, "one webhook for the withdrawal");
    assert.equal(calls[0].url, NOTIFY_URL);
    assert.equal(calls[0].init.redirect, "manual");
    let body = calls[0].init.body;
    assert.ok(body.includes("成员主动退出站点"));
    assert.ok(body.includes("撤回申请"));
    assert.ok(body.includes("撤回待审批申请"));
    assert.ok(body.includes(`站点: ${ORIGIN}`));
    assert.ok(body.includes("pending"));
    assert.ok(body.includes(pending.fingerprint));
    assert.ok(body.includes("撤回备注"));
    assert.match(body, /时间\(UTC\): \d{4}-\d{2}-\d{2}T/);

    // active -> leave notification
    const active = await createKeyIdentity(null);
    assert.equal((await applyMember(app, active, "退出备注")).status, 200);
    assert.equal((await decide(app, active.deviceId, "approve")).status, 200);
    await flushTasks(app.ctx);
    calls.length = 0;
    const leave = await memberLeave(app, active);
    assert.equal(leave.res.status, 200);
    await flushTasks(app.ctx);
    assert.equal(calls.length, 1, "one webhook for the leave");
    body = calls[0].init.body;
    assert.ok(body.includes("主动退出站点"));
    assert.ok(body.includes("active（已授权）"));
    assert.ok(body.includes(active.fingerprint));
    assert.ok(body.includes("退出备注"));

    // failing webhook: the leave still succeeds
    globalThis.fetch = async () => { throw new Error("webhook down"); };
    const failing = await createKeyIdentity(null);
    assert.equal((await applyMember(app, failing, "失败通知")).status, 200);
    const failedLeave = await memberLeave(app, failing);
    assert.equal(failedLeave.res.status, 200);
    const fj = await failedLeave.res.json();
    assert.equal(fj.ok, true);
    assert.equal(fj.prior_status, "pending");
    await flushTasks(app.ctx);
    assert.equal(requestRow(app, failing.deviceId).status, "revoked");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("member browser logout notifies the admin webhook (site, member id, 16-hex handle, IP); failing webhook never blocks 200 or 303", async () => {
  const app = setup({ SCANLATCH_NOTIFY_WEBHOOK: NOTIFY_URL });
  const originalFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return new Response(null, { status: 204 });
  };
  try {
    const member = await createKeyIdentity(null);
    assert.equal((await applyMember(app, member, "logout webhook")).status, 200);
    assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
    const cookie = await loginMember(app, member);
    await flushTasks(app.ctx);
    calls.length = 0;

    const res = await app.fetch(logoutRequest(cookie, "application/json"), app.env, app.ctx);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).ok, true);
    await flushTasks(app.ctx);
    assert.equal(calls.length, 1, "member logout sends exactly one webhook");
    assert.equal(calls[0].url, NOTIFY_URL);
    assert.equal(calls[0].init.redirect, "manual");
    const body = calls[0].init.body;

    const audit = app.db.sqlite.prepare(
      "SELECT target_id FROM __scanlatch_audit WHERE origin = ? AND event_type = 'session_revoked' ORDER BY id DESC LIMIT 1",
    ).get(ORIGIN);
    assert.match(audit.target_id, /^[0-9a-f]{16}$/);
    const rawSessionId = decodeURIComponent(cookie).split(".")[0];
    assert.ok(body.includes("成员主动退出登录"));
    assert.ok(body.includes(`站点: ${ORIGIN}`));
    assert.ok(body.includes(member.deviceId));
    assert.ok(body.includes(audit.target_id));
    assert.ok(body.includes("203.0.113.10"));
    assert.ok(!body.includes(rawSessionId), "the notification never contains the raw session_id");
    assert.deepEqual(
      app.db.sqlite.prepare("SELECT revoked_at FROM __scanlatch_sessions WHERE origin = ? AND actor_id = ? AND role = 'member'").all(ORIGIN, member.deviceId).map((r) => r.revoked_at === null),
      [false],
      "existing session_revoked row still revokes the session",
    );

    // failing webhook: HTML logout still returns 303 to the scanner page
    globalThis.fetch = async () => { throw new Error("webhook down"); };
    const member2 = await createKeyIdentity(null);
    assert.equal((await applyMember(app, member2, "logout html")).status, 200);
    assert.equal((await decide(app, member2.deviceId, "approve")).status, 200);
    const cookie2 = await loginMember(app, member2);
    const res2 = await app.fetch(logoutRequest(cookie2, "text/html,application/xhtml+xml"), app.env, app.ctx);
    assert.equal(res2.status, 303);
    assert.equal(res2.headers.get("location"), "/__scanlatch/login");
    await flushTasks(app.ctx);
    const revoked = app.db.sqlite.prepare(
      "SELECT revoked_at FROM __scanlatch_sessions WHERE origin = ? AND actor_id = ? AND role = 'member'",
    ).get(ORIGIN, member2.deviceId);
    assert.notEqual(revoked.revoked_at, null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("expired temp grant: /member/status is revoked → pending after re-apply (single mode stays non-pending); leave withdraws via member_apply_withdrawn, never member_left", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member, "临时授权")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve", { grantExpMs: Date.now() + 3_600_000 })).status, 200);

  // Let the stored grant run out (same row a time-based expiry leaves).
  const past = Date.now() - 1_000;
  app.db.sqlite.prepare("UPDATE __scanlatch_grants SET expires_at = ? WHERE origin = ? AND device_id = ?")
    .run(past, ORIGIN, member.deviceId);

  let j = await (await memberStatus(app, member)).res.json();
  assert.equal(j.status, "revoked", "an expired grant is not active");
  assert.equal(Number(j.expires_at), past);

  // Re-apply after expiry → pending, while the expired grant row still says active.
  assert.equal((await applyMember(app, member, "过期后重申")).status, 200);
  assert.equal(requestRow(app, member.deviceId).status, "pending");
  assert.equal(grantRow(app, member.deviceId).status, "active");
  j = await (await memberStatus(app, member)).res.json();
  assert.equal(j.status, "pending", "a pending re-application must win over the expired grant");

  // single mode never reports a historical pending request (same rule as /probe)
  const singleEnv = makeEnv(app.db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "single",
    SCANLATCH_SITE_NAME: SITE_NAME,
  });
  const single = await memberStatus(app, member, { env: singleEnv });
  assert.equal(single.res.status, 200);
  assert.equal((await single.res.json()).status, "revoked");
  const pendingOnly = await createKeyIdentity(null);
  assert.equal((await applyMember(app, pendingOnly, "仅待审")).status, 200);
  const singlePending = await memberStatus(app, pendingOnly, { env: singleEnv });
  assert.equal((await singlePending.res.json()).status, "unknown", "single mode hides historical pending");

  // Leave now withdraws the pending request; it must not report member_left.
  const leave = await memberLeave(app, member);
  assert.equal(leave.res.status, 200);
  const lj = await leave.res.json();
  assert.equal(lj.prior_status, "pending");
  assert.equal(lj.changed, true);
  assert.equal(requestRow(app, member.deviceId).status, "revoked");
  assert.equal(grantRow(app, member.deviceId).status, "active", "the expired grant row is untouched");
  assert.equal(auditRows(app, "member_apply_withdrawn", member.deviceId).length, 1);
  assert.equal(auditRows(app, "member_left", member.deviceId).length, 0);

  // An expired grant with no pending request: leave is a no-op, not member_left.
  const stale = await createKeyIdentity(null);
  assert.equal((await applyMember(app, stale, "过期无待审")).status, 200);
  assert.equal((await decide(app, stale.deviceId, "approve", { grantExpMs: Date.now() + 3_600_000 })).status, 200);
  app.db.sqlite.prepare("UPDATE __scanlatch_grants SET expires_at = ? WHERE origin = ? AND device_id = ?")
    .run(Date.now() - 1_000, ORIGIN, stale.deviceId);
  const staleLeave = await memberLeave(app, stale);
  assert.equal(staleLeave.res.status, 200);
  const sj = await staleLeave.res.json();
  assert.equal(sj.prior_status, "none");
  assert.equal(sj.changed, false);
  assert.equal(auditRows(app, "member_left", stale.deviceId).length, 0);
  assert.equal(auditRows(app, "member_apply_withdrawn", stale.deviceId).length, 0);
  assert.equal(grantRow(app, stale.deviceId).status, "active");
  assert.equal((await (await memberStatus(app, stale)).res.json()).status, "revoked");
});

test("admin revoke: the audit-gated session revoke does not depend on the request row (missing request row still kills live sessions)", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member, "无申请行")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
  await loginMember(app, member);
  // Simulate a legacy grant whose request row is absent.
  app.db.sqlite.prepare("DELETE FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").run(ORIGIN, member.deviceId);
  const liveBefore = app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_sessions WHERE origin = ? AND actor_id = ? AND revoked_at IS NULL",
  ).get(ORIGIN, member.deviceId).c;
  assert.equal(Number(liveBefore), 1);

  const revoke = await revokeMember(app, member.deviceId);
  assert.equal(revoke.status, 200);
  const liveAfter = app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_sessions WHERE origin = ? AND actor_id = ? AND revoked_at IS NULL",
  ).get(ORIGIN, member.deviceId).c;
  assert.equal(Number(liveAfter), 0, "sessions are revoked even when the request row is missing");
  assert.equal(auditRows(app, "session_revoked", member.deviceId).length, 1);
});
