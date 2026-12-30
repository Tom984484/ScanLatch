import test from "node:test";
import assert from "node:assert/strict";
import { MockD1 } from "./helpers/mock-d1.mjs";
import {
  ORIGIN,
  buildSignedRequest,
  createKeyIdentity,
  loadSchema,
  makeCtx,
  makeEnv,
  resetTestState,
} from "./helpers/test-helpers.mjs";
import { withScanLatch } from "../src/index.js";
import { auditCategoryPredicate } from "../src/protocol.js";

const admin = await createKeyIdentity("admin-grant-ops");
const schema = loadSchema();
const OTHER_ORIGIN = "https://other.example.com";
const SITE_NAME = "授权管理测试站";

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

async function adminAction(app, {
  apiPath,
  action,
  extraBody = {},
  payloadFields = {},
  actor = admin,
  origin = ORIGIN,
  env = app.env,
}) {
  const built = await buildSignedRequest({
    origin,
    apiPath,
    action,
    actorId: actor.kid,
    privateKey: actor.privateKey,
    extraBody,
    payloadFields,
  });
  // Keep the original request unconsumed so callers can replay it byte-for-byte.
  const res = await app.fetch(built.request.clone(), env, app.ctx);
  return { res, request: built.request };
}

function grantRemark(app, targetDeviceId, remark, opts = {}) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/remark",
    action: "admin_grant_remark",
    extraBody: { target_device_id: targetDeviceId, remark },
    payloadFields: { targetDeviceId, decision: "remark" },
    ...opts,
  });
}

function grantDelete(app, targetDeviceId, opts = {}) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/delete",
    action: "admin_grant_delete",
    extraBody: { target_device_id: targetDeviceId },
    payloadFields: { targetDeviceId, decision: "delete" },
    ...opts,
  });
}

async function applyMember(app, device, remark = "grant-ops test") {
  const built = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark },
  });
  return app.fetch(built.request, app.env, app.ctx);
}

async function decide(app, targetDeviceId, decision, { grantExpMs } = {}) {
  const extraBody = { target_device_id: targetDeviceId, decision };
  const payloadFields = { targetDeviceId, decision };
  if (grantExpMs !== undefined && grantExpMs !== null) {
    extraBody.grant_exp_ms = grantExpMs;
    payloadFields.grantExpMs = String(grantExpMs);
  }
  return (await adminAction(app, {
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    extraBody,
    payloadFields,
  })).res;
}

function revokeMember(app, targetDeviceId) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    extraBody: { target_device_id: targetDeviceId, decision: "revoke" },
    payloadFields: { targetDeviceId, decision: "revoke" },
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
function auditRows(app, eventType, targetId = null) {
  if (targetId === null) {
    return app.db.sqlite.prepare(
      "SELECT * FROM __scanlatch_audit WHERE origin = ? AND event_type = ? ORDER BY id",
    ).all(ORIGIN, eventType);
  }
  return app.db.sqlite.prepare(
    "SELECT * FROM __scanlatch_audit WHERE origin = ? AND event_type = ? AND target_id = ? ORDER BY id",
  ).all(ORIGIN, eventType, targetId);
}

/* ------------------------------ grant/remark ------------------------------ */

test("admin grant remark: edits the grant and the request mirror, audits prior/new remark, clears to empty and burns the nonce", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member, "原始备注")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
  assert.equal(grantRow(app, member.deviceId).remark, "原始备注");

  const first = await grantRemark(app, member.deviceId, "新备注：张三的办公手机");
  assert.equal(first.res.status, 200);
  const j = await first.res.json();
  assert.equal(j.ok, true);
  assert.equal(j.target_device_id, member.deviceId);
  assert.equal(j.remark, "新备注：张三的办公手机");
  assert.ok(Number.isSafeInteger(j.serverNow) && j.serverNow > 0);

  assert.equal(grantRow(app, member.deviceId).remark, "新备注：张三的办公手机");
  assert.equal(requestRow(app, member.deviceId).remark, "新备注：张三的办公手机");

  let audits = auditRows(app, "grant_remark_updated", member.deviceId);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].actor_id, admin.kid);
  const detail = JSON.parse(audits[0].detail_json);
  assert.equal(detail.decision, "grant_remark");
  assert.equal(detail.remark, "新备注：张三的办公手机");
  assert.equal(detail.prior_remark, "原始备注");

  // replay of the exact same signed request is rejected
  const replay = await app.fetch(first.request, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");

  // whitespace is normalised exactly like the stored v1 remark
  const spaced = await grantRemark(app, member.deviceId, "  多空格   与  多空格  ");
  assert.equal(spaced.res.status, 200);
  assert.equal((await spaced.res.json()).remark, "多空格 与 多空格");
  assert.equal(grantRow(app, member.deviceId).remark, "多空格 与 多空格");
  assert.equal(requestRow(app, member.deviceId).remark, "多空格 与 多空格");

  // "" clears the remark on both rows (allowed)
  const cleared = await grantRemark(app, member.deviceId, "");
  assert.equal(cleared.res.status, 200);
  assert.equal((await cleared.res.json()).remark, "");
  assert.equal(grantRow(app, member.deviceId).remark, "");
  assert.equal(requestRow(app, member.deviceId).remark, "");

  audits = auditRows(app, "grant_remark_updated", member.deviceId);
  assert.equal(audits.length, 3);
  const clearedDetail = JSON.parse(audits[2].detail_json);
  assert.equal(clearedDetail.remark, "");
  assert.equal(clearedDetail.prior_remark, "多空格 与 多空格");

  // the edit does not disturb the grant's status, version or expiry
  const row = grantRow(app, member.deviceId);
  assert.equal(row.status, "active");
  assert.equal(Number(row.grant_version), 1);
  assert.equal(row.expires_at, null);
  assert.equal(requestRow(app, member.deviceId).status, "approved");
});

test("admin grant remark validation: control characters / over-long / non-string are 400 invalid_remark and never touch the row", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member, "校验备注")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
  const before = grantRow(app, member.deviceId).remark;

  for (const bad of ["a\nb", "a\rb", "a\tb", "a\u0000b", "a\u007fb", "x".repeat(101)]) {
    const r = await grantRemark(app, member.deviceId, bad);
    assert.equal(r.res.status, 400, JSON.stringify(bad).slice(0, 40));
    assert.equal((await r.res.json()).error, "invalid_remark");
  }
  for (const bad of [null, 123, ["x"], { a: 1 }]) {
    const r = await grantRemark(app, member.deviceId, bad);
    assert.equal(r.res.status, 400);
    assert.equal((await r.res.json()).error, "invalid_remark");
  }
  assert.equal(grantRow(app, member.deviceId).remark, before, "rejected edits leave the stored remark intact");
  assert.equal(requestRow(app, member.deviceId).remark, before);
  assert.equal(auditRows(app, "grant_remark_updated", member.deviceId).length, 0, "no audit row for rejected edits");

  // boundary: exactly 100 characters is accepted and stored untruncated
  const ok = await grantRemark(app, member.deviceId, "y".repeat(100));
  assert.equal(ok.res.status, 200);
  assert.equal((await ok.res.json()).remark, "y".repeat(100));
  assert.equal(grantRow(app, member.deviceId).remark.length, 100);

  // missing / malformed target_device_id → 400 invalid_request
  const missing = await adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/remark",
    action: "admin_grant_remark",
    extraBody: { remark: "x" },
    payloadFields: { decision: "remark" },
  });
  assert.equal(missing.res.status, 400);
  assert.equal((await missing.res.json()).error, "invalid_request");

  const malformed = await adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/remark",
    action: "admin_grant_remark",
    extraBody: { target_device_id: "bad id!", remark: "x" },
    payloadFields: { targetDeviceId: "bad id!", decision: "remark" },
  });
  assert.equal(malformed.res.status, 400);
  assert.equal((await malformed.res.json()).error, "invalid_request");
});

test("admin grant remark: an unknown device is 404 grant_not_found and the nonce is still burned", async () => {
  const app = setup();
  const ghost = await createKeyIdentity(null);

  const r = await grantRemark(app, ghost.deviceId, "不存在的设备");
  assert.equal(r.res.status, 404);
  assert.equal((await r.res.json()).error, "grant_not_found");

  assert.equal(grantRow(app, ghost.deviceId), undefined);
  assert.equal(requestRow(app, ghost.deviceId), undefined);
  assert.equal(auditRows(app, "grant_remark_updated", ghost.deviceId).length, 0);

  // the nonce was inserted in the same batch → byte-identical replay rejected
  const replay = await app.fetch(r.request, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");
});

/* ------------------------------ grant/delete ------------------------------ */

test("admin grant delete: removes only a revoked grant + its revoked request row, audits the deleted row, and burns the nonce", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member, "待删除的成员")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
  const revoked = await revokeMember(app, member.deviceId);
  assert.equal(revoked.res.status, 200);
  assert.equal(grantRow(app, member.deviceId).status, "revoked");
  assert.equal(requestRow(app, member.deviceId).status, "revoked");

  const del = await grantDelete(app, member.deviceId);
  assert.equal(del.res.status, 200);
  const j = await del.res.json();
  assert.equal(j.ok, true);
  assert.equal(j.target_device_id, member.deviceId);
  assert.equal(j.deleted, 1);
  assert.ok(Number.isSafeInteger(j.serverNow) && j.serverNow > 0);

  assert.equal(grantRow(app, member.deviceId), undefined, "the revoked grant row is gone");
  assert.equal(requestRow(app, member.deviceId), undefined, "the revoked request row is gone too");

  const audits = auditRows(app, "grant_deleted", member.deviceId);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].actor_id, admin.kid);
  const detail = JSON.parse(audits[0].detail_json);
  assert.equal(detail.decision, "grant_delete");
  assert.equal(detail.fingerprint, member.fingerprint);
  assert.equal(detail.remark, "待删除的成员");
  assert.equal(detail.prior_status, "revoked");
  assert.equal(Number(detail.grant_version), 2);

  // exact replay rejected
  const replay = await app.fetch(del.request, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");

  // deleting again is 404 and writes no second audit row
  const again = await grantDelete(app, member.deviceId);
  assert.equal(again.res.status, 404);
  assert.equal((await again.res.json()).error, "grant_not_found");
  assert.equal(auditRows(app, "grant_deleted", member.deviceId).length, 1);

  // the member can cleanly re-apply and be approved again after the delete
  assert.equal((await applyMember(app, member, "重新申请")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
  assert.equal(grantRow(app, member.deviceId).status, "active");
});

test("admin grant delete refuses active (409 grant_not_active) and blocked (409 grant_blocked) rows and leaves everything intact", async () => {
  const app = setup();
  const active = await createKeyIdentity(null);
  assert.equal((await applyMember(app, active, "活跃成员")).status, 200);
  assert.equal((await decide(app, active.deviceId, "approve")).status, 200);

  const r1 = await grantDelete(app, active.deviceId);
  assert.equal(r1.res.status, 409);
  assert.equal((await r1.res.json()).error, "grant_not_active");
  assert.equal(grantRow(app, active.deviceId).status, "active");
  assert.equal(requestRow(app, active.deviceId).status, "approved");
  assert.equal(auditRows(app, "grant_deleted", active.deviceId).length, 0);

  // blocked device: it must already hold a grant row (approved → revoked) and
  // re-apply; blocking that pending request flips the grant row to 'blocked'.
  const blocked = await createKeyIdentity(null);
  assert.equal((await applyMember(app, blocked, "拉黑成员")).status, 200);
  assert.equal((await decide(app, blocked.deviceId, "approve")).status, 200);
  assert.equal((await revokeMember(app, blocked.deviceId)).res.status, 200);
  assert.equal((await applyMember(app, blocked, "再次申请")).status, 200);
  assert.equal((await decide(app, blocked.deviceId, "block")).status, 200);
  assert.equal(grantRow(app, blocked.deviceId).status, "blocked");
  assert.equal(requestRow(app, blocked.deviceId).status, "blocked");

  const r2 = await grantDelete(app, blocked.deviceId);
  assert.equal(r2.res.status, 409);
  assert.equal((await r2.res.json()).error, "grant_blocked");
  assert.equal(grantRow(app, blocked.deviceId).status, "blocked");
  assert.equal(requestRow(app, blocked.deviceId).status, "blocked");
  assert.equal(auditRows(app, "grant_deleted", blocked.deviceId).length, 0);

  // a blocked device still cannot re-apply: deleting never launders the block
  const reapply = await applyMember(app, blocked, "试图绕过拉黑");
  assert.equal(reapply.status, 403);
  assert.equal((await reapply.json()).error, "access_denied");

  // unknown device → 404
  const ghost = await createKeyIdentity(null);
  const r3 = await grantDelete(app, ghost.deviceId);
  assert.equal(r3.res.status, 404);
  assert.equal((await r3.res.json()).error, "grant_not_found");

  // invalid target → 400
  const bad = await adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/delete",
    action: "admin_grant_delete",
    extraBody: { target_device_id: "x" },
    payloadFields: { targetDeviceId: "x", decision: "delete" },
  });
  assert.equal(bad.res.status, 400);
  assert.equal((await bad.res.json()).error, "invalid_request");
});

/* ------------------------- domain & origin isolation ---------------------- */

test("grant remark/delete are origin-isolated, signed-admin-only and bound to their action + decision domain", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member, "origin 隔离")).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
  assert.equal((await revokeMember(app, member.deviceId)).res.status, 200);
  assert.equal(grantRow(app, member.deviceId).status, "revoked");

  // Same admin key, same device id, but signed for another origin sharing the
  // database: nothing is found and the original revoke/delete state is intact.
  const otherEnv = makeEnv(app.db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "multi",
    SCANLATCH_ORIGIN: OTHER_ORIGIN,
    SCANLATCH_SITE_NAME: "另一站点",
  });
  const foreignDel = await grantDelete(app, member.deviceId, { origin: OTHER_ORIGIN, env: otherEnv });
  assert.equal(foreignDel.res.status, 404);
  assert.equal((await foreignDel.res.json()).error, "grant_not_found");
  assert.equal(grantRow(app, member.deviceId).status, "revoked");

  const foreignRemark = await grantRemark(app, member.deviceId, "跨域篡改", { origin: OTHER_ORIGIN, env: otherEnv });
  assert.equal(foreignRemark.res.status, 404);
  assert.equal((await foreignRemark.res.json()).error, "grant_not_found");
  assert.equal(grantRow(app, member.deviceId).remark, "origin 隔离");

  // A member device key (not in SCANLATCH_ADMIN_KEYS) can never call either
  // admin action: the signer lookup fails before anything else.
  const forged = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/grant/delete",
    action: "admin_grant_delete",
    actorId: member.deviceId,
    privateKey: member.privateKey,
    extraBody: { target_device_id: member.deviceId },
    payloadFields: { targetDeviceId: member.deviceId, decision: "delete" },
  });
  const forgedRes = await app.fetch(forged.request, app.env, app.ctx);
  assert.equal(forgedRes.status, 401);
  assert.equal((await forgedRes.json()).error, "invalid_signature");
  assert.equal(grantRow(app, member.deviceId).status, "revoked");

  // The signed `decision` field is part of the domain: a delete request signed
  // with a different decision is rejected as an invalid signature.
  const wrongDecision = await adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/delete",
    action: "admin_grant_delete",
    extraBody: { target_device_id: member.deviceId },
    payloadFields: { targetDeviceId: member.deviceId, decision: "revoke" },
  });
  assert.equal(wrongDecision.res.status, 401);
  assert.equal((await wrongDecision.res.json()).error, "invalid_signature");
  assert.equal(grantRow(app, member.deviceId).status, "revoked");

  // Both new audit event types belong to the admin category.
  const adminCategory = auditCategoryPredicate("admin").params;
  assert.equal(adminCategory.includes("grant_remark_updated"), true);
  assert.equal(adminCategory.includes("grant_deleted"), true);
  assert.equal(auditCategoryPredicate("admin").sql.includes("event_type IN"), true);
});
