import test from "node:test";
import assert from "node:assert/strict";
import { MockD1 } from "./helpers/mock-d1.mjs";
import {
  ORIGIN,
  buildSignedRequest,
  createChallenge,
  createKeyIdentity,
  loadSchema,
  makeCtx,
  makeEnv,
  requestHeaders,
  resetTestState,
} from "./helpers/test-helpers.mjs";
import { withScanLatch } from "../src/index.js";
import { createRepository, resetCleanupThrottleForTests, scheduleCleanup } from "../src/db.js";

const admin = await createKeyIdentity("admin-audit");
const device = await createKeyIdentity(null);
const schema = loadSchema();
const OTHER_ORIGIN = "https://other.example.com";

function setup(overrides = {}) {
  resetTestState();
  const db = new MockD1();
  db.exec(schema);
  const env = makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "multi",
    ...overrides,
  });
  const { ctx } = makeCtx();
  const handler = async () => new Response("PROTECTED_OK", { status: 200 });
  const app = { env, ctx, db, fetch: withScanLatch(handler) };
  return app;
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

function insertAudit(db, { origin = ORIGIN, eventType, actorId = "actor", createdAt, targetId = "", detail = "{}" }) {
  db.sqlite
    .prepare(
      `INSERT INTO __scanlatch_audit
        (origin, event_type, actor_id, target_id, detail_json, client_ip, created_at)
       VALUES (?, ?, ?, ?, ?, '203.0.113.7', ?)`,
    )
    .run(origin, eventType, actorId, targetId, detail, createdAt);
}

async function signedAuditList(app, { category, limit, beforeId } = {}) {
  const extraBody = {};
  if (category !== undefined) extraBody.category = category;
  if (limit !== undefined) extraBody.limit = limit;
  if (beforeId !== undefined) extraBody.before_id = beforeId;
  const categoryForSign = category === undefined || category === null || category === "" ? "all" : category;
  const limitForSign = limit === undefined || limit === null || limit === "" ? 30 : limit;
  const req = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/audit",
    action: "admin_audit_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody,
    payloadFields: {
      targetDeviceId: beforeId === undefined || beforeId === null || beforeId === "" ? "" : String(beforeId),
      decision: categoryForSign,
      grantExpMs: String(limitForSign),
    },
  });
  const clone = req.request.clone();
  const res = await app.fetch(req.request, app.env, app.ctx);
  return { req, clone, res };
}

async function signedAuditDelete(app, extraBody, payloadFields = {}) {
  const req = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/audit/delete",
    action: "admin_audit_delete",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody,
    payloadFields,
  });
  const clone = req.request.clone();
  const res = await app.fetch(req.request, app.env, app.ctx);
  return { req, clone, res };
}

test("SCANLATCH_AUDIT_RETENTION_DAYS is strict Fail-Closed (default 7, range 1..365)", async () => {
  const badValues = ["abc", "7d", "1.5", "0", "-1", "366", "999", "0x10", "1e2", "+7", "1.0"];
  for (const value of badValues) {
    const app = setup({ SCANLATCH_AUDIT_RETENTION_DAYS: value });
    const res = await app.fetch(
      new Request(`${ORIGIN}/__scanlatch/login`, { headers: requestHeaders({ Accept: "text/html" }) }),
      app.env,
      app.ctx,
    );
    assert.equal(res.status, 503, `retention ${JSON.stringify(value)} must fail closed`);
    assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "invalid_audit_retention_days");
    assert.equal((await res.json()).error, "invalid_audit_retention_days");
  }
  for (const value of [undefined, "", "1", "7", "365"]) {
    const app = setup({ SCANLATCH_AUDIT_RETENTION_DAYS: value });
    const res = await app.fetch(
      new Request(`${ORIGIN}/__scanlatch/login`, { headers: requestHeaders({ Accept: "text/html" }) }),
      app.env,
      app.ctx,
    );
    assert.equal(res.status, 200, `retention ${JSON.stringify(value)} should be accepted`);
  }
});

test("cleanupExpired prunes audit rows older than retention for the current origin only", async () => {
  const db = new MockD1();
  db.exec(schema);
  const now = 1_800_000_000_000;
  const day = 24 * 60 * 60 * 1000;
  const repo = createRepository(db, ORIGIN);

  insertAudit(db, { eventType: "challenge_issued", createdAt: now - 8 * day }); // older than 7d -> deleted
  insertAudit(db, { eventType: "access_applied", createdAt: now - 7 * day + 1_000 }); // inside window -> kept
  insertAudit(db, { eventType: "access_applied", createdAt: now - 10_000 }); // recent audit row -> kept
  insertAudit(db, { origin: OTHER_ORIGIN, eventType: "challenge_issued", createdAt: now - 30 * day }); // other origin -> kept

  const insertApplyRate = (rowOrigin, clientIp, createdAt) =>
    db.sqlite
      .prepare("INSERT INTO __scanlatch_apply_rate (origin, client_ip, created_at) VALUES (?, ?, ?)")
      .run(rowOrigin, clientIp, createdAt);
  insertApplyRate(ORIGIN, "203.0.113.7", now - 61 * 60 * 1000); // older than 1h -> deleted
  insertApplyRate(ORIGIN, "203.0.113.7", now - 10_000); // inside the 1h tail -> kept
  insertApplyRate(OTHER_ORIGIN, "203.0.113.7", now - 2 * 60 * 60 * 1000); // other origin -> kept

  await repo.cleanupExpired(now, 7 * day);

  const rows = db.sqlite
    .prepare("SELECT event_type, created_at FROM __scanlatch_audit WHERE origin = ? ORDER BY created_at ASC")
    .all(ORIGIN);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].event_type, "access_applied");
  assert.ok(rows[0].created_at >= now - 7 * day, "row inside the retention window survives");
  assert.equal(rows[1].event_type, "access_applied");
  assert.equal(rows[1].created_at, now - 10_000, "recent rate-limit accounting row survives");
  const other = db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ?").get(OTHER_ORIGIN);
  assert.equal(other.c, 1, "other origins are never touched");

  const rateRows = db.sqlite
    .prepare("SELECT created_at FROM __scanlatch_apply_rate WHERE origin = ? ORDER BY created_at ASC")
    .all(ORIGIN);
  assert.equal(rateRows.length, 1, "apply-rate rows older than one hour are pruned");
  assert.equal(rateRows[0].created_at, now - 10_000, "recent apply-rate rows survive the 10-minute window");
  const otherRate = db.sqlite
    .prepare("SELECT COUNT(*) AS c FROM __scanlatch_apply_rate WHERE origin = ?")
    .get(OTHER_ORIGIN);
  assert.equal(otherRate.c, 1, "apply-rate cleanup is origin-scoped too");

  // Default retention argument is 7 days too.
  insertAudit(db, { origin: OTHER_ORIGIN, eventType: "site_purged", createdAt: now - 8 * day });
  const repoOther = createRepository(db, OTHER_ORIGIN);
  await repoOther.cleanupExpired(now);
  const otherAfter = db.sqlite
    .prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ?")
    .get(OTHER_ORIGIN);
  assert.equal(otherAfter.c, 0, "rows older than the default 7-day window are removed");
});

test("admin audit list: cursor pagination, category filters and strict parameter validation", async () => {
  const app = setup();
  const types = [
    "challenge_issued",
    "approval_submitted",
    "session_issued",
    "access_applied",
    "grant_decided",
    "site_purged",
    "session_revoked",
    "unexpected_denied",
  ];
  // Keep rows recent: the list handler schedules throttled retention cleanup.
  const base = Date.now() - 120_000;
  for (let i = 0; i < 16; i += 1) {
    insertAudit(app.db, { eventType: types[i % types.length], createdAt: base + i * 1000, detail: JSON.stringify({ i }) });
  }
  insertAudit(app.db, { origin: OTHER_ORIGIN, eventType: "challenge_issued", createdAt: base + 99000 });

  // Defaults: limit 30, category all, no cursor -> everything for this origin only.
  let { res } = await signedAuditList(app);
  assert.equal(res.status, 200);
  let data = await res.json();
  assert.equal(data.items.length, 16);
  assert.equal(data.has_more, false);
  assert.equal(data.next_before_id, null);
  assert.equal(data.category, "all");
  assert.equal(data.limit, 30);
  assert.ok(data.items.every((item) => typeof item.detail === "object"), "detail_json is parsed");
  assert.ok(data.items.every((item) => item.event_type !== undefined));
  const ids = data.items.map((item) => item.id);
  assert.deepEqual(ids, [...ids].sort((a, b) => b - a), "newest id first");
  assert.ok(data.items.every((item) => item.detail.i !== 99), "other origin rows are never returned");

  // Cursor walk with limit 5: 5 + 5 + 5 + 1, no gaps and no duplicates.
  const collected = [];
  let beforeId;
  let pages = 0;
  for (;;) {
    const page = await signedAuditList(app, { limit: 5, ...(beforeId !== undefined ? { beforeId } : {}) });
    assert.equal(page.res.status, 200);
    const body = await page.res.json();
    pages += 1;
    collected.push(...body.items.map((item) => item.id));
    if (!body.has_more) {
      assert.equal(body.next_before_id, null);
      break;
    }
    assert.equal(body.items.length, 5);
    assert.equal(body.next_before_id, body.items[4].id);
    beforeId = body.next_before_id;
    assert.ok(pages < 10, "pagination must terminate");
  }
  assert.equal(pages, 4);
  assert.equal(collected.length, 16);
  assert.equal(new Set(collected).size, 16);
  assert.deepEqual(collected, ids);

  // Category filters.
  const expectations = {
    login: 6,
    access: 4,
    admin: 2,
    security: 4,
  };
  for (const [category, expected] of Object.entries(expectations)) {
    const categoryRes = await signedAuditList(app, { category, limit: 100 });
    assert.equal(categoryRes.res.status, 200, category);
    const categoryData = await categoryRes.res.json();
    assert.equal(categoryData.items.length, expected, `category ${category}`);
    assert.equal(categoryData.category, category);
    assert.ok(categoryData.items.every((item) => item.detail.i !== 99));
  }
  const securityRes = await signedAuditList(app, { category: "security", limit: 100 });
  const securityData = await securityRes.res.json();
  assert.ok(securityData.items.some((item) => item.event_type === "unexpected_denied"), "security catches unknown event types");
  assert.ok(securityData.items.some((item) => item.event_type === "session_revoked"));

  // Strict validation.
  for (const [payload, missingCode] of [
    [{ category: "nope" }, "invalid_category"],
    [{ limit: 0 }, "invalid_limit"],
    [{ limit: 101 }, "invalid_limit"],
    [{ limit: 1.5 }, "invalid_limit"],
    [{ limit: "30" }, "invalid_limit"],
    [{ beforeId: 0 }, "invalid_request"],
    [{ beforeId: "5" }, "invalid_request"],
  ]) {
    const { res: badRes } = await signedAuditList(app, payload);
    assert.equal(badRes.status, 400, JSON.stringify(payload));
    assert.equal((await badRes.json()).error, missingCode, JSON.stringify(payload));
  }

  // Only admin kids may read: a member signature is rejected.
  const rogue = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/audit",
    action: "admin_audit_list",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64 },
  });
  assert.equal((await app.fetch(rogue.request, app.env, app.ctx)).status, 401);

  // Replay of a consumed list nonce is rejected.
  const replayable = await signedAuditList(app, { limit: 5 });
  const replay = await app.fetch(replayable.clone, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");
});

test("admin audit delete: ids / category / clear_all are origin-scoped, signed and nonce-protected", async () => {
  const app = setup();
  const base = Date.now() - 120_000;
  for (let i = 0; i < 10; i += 1) {
    insertAudit(app.db, {
      eventType: i % 3 === 0 ? "challenge_issued" : i % 3 === 1 ? "access_applied" : "session_revoked",
      createdAt: base + i * 1000,
      detail: JSON.stringify({ i }),
    });
  }
  insertAudit(app.db, { origin: OTHER_ORIGIN, eventType: "challenge_issued", createdAt: base });
  insertAudit(app.db, { origin: OTHER_ORIGIN, eventType: "access_applied", createdAt: base + 1000 });

  const allRows = app.db.sqlite
    .prepare("SELECT id, event_type FROM __scanlatch_audit WHERE origin = ? ORDER BY id ASC")
    .all(ORIGIN);
  const idsToDelete = [allRows[0].id, allRows[2].id].sort((a, b) => a - b);

  // Wrong action domain -> signature check fails.
  const wrongAction = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/audit/delete",
    action: "admin_audit_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { ids: idsToDelete },
  });
  assert.equal((await app.fetch(wrongAction.request, app.env, app.ctx)).status, 401);

  // Delete by ids.
  const byIds = await signedAuditDelete(
    app,
    { ids: idsToDelete },
    { targetDeviceId: idsToDelete.join(","), decision: "ids", grantExpMs: "" },
  );
  assert.equal(byIds.res.status, 200, JSON.stringify(await byIds.res.clone().json()));
  const byIdsData = await byIds.res.json();
  assert.equal(byIdsData.mode, "ids");
  assert.equal(byIdsData.deleted_count, 2);
  assert.equal(
    app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ?").get(ORIGIN).c,
    8,
  );
  assert.equal(
    app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ?").get(OTHER_ORIGIN).c,
    2,
    "other origin rows survive",
  );
  assert.equal(
    app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE id IN (?, ?)").get(...idsToDelete).c,
    0,
  );

  // Replay of the same delete request is rejected by the nonce.
  const replay = await app.fetch(byIds.clone, app.env, app.ctx);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, "replay_detected");

  // Delete by category: only login rows of this origin go away.
  const loginCount = app.db.sqlite
    .prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ? AND event_type IN ('challenge_issued','approval_submitted','session_issued')")
    .get(ORIGIN).c;
  assert.ok(loginCount >= 1);
  const byCategory = await signedAuditDelete(
    app,
    { category: "login" },
    { targetDeviceId: "login", decision: "category", grantExpMs: "" },
  );
  assert.equal(byCategory.res.status, 200);
  assert.equal((await byCategory.res.json()).deleted_count, loginCount);
  assert.equal(
    app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ? AND event_type = 'challenge_issued'").get(ORIGIN).c,
    0,
  );
  assert.ok(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ?").get(ORIGIN).c > 0);

  // clear_all wipes only the current origin.
  const remaining = app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ?").get(ORIGIN).c;
  const cleared = await signedAuditDelete(app, { clear_all: true }, { decision: "clear_all", grantExpMs: "" });
  assert.equal(cleared.res.status, 200);
  assert.equal((await cleared.res.json()).deleted_count, remaining);
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ?").get(ORIGIN).c, 0);
  assert.equal(app.db.sqlite.prepare("SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ?").get(OTHER_ORIGIN).c, 2);

  // Validation errors.
  for (const [payload, expectedCode] of [
    [{}, "invalid_request"],
    [{ ids: [] }, "invalid_request"],
    [{ ids: ["1"] }, "invalid_request"],
    [{ ids: [0] }, "invalid_request"],
    [{ ids: Array.from({ length: 101 }, (_, i) => i + 1) }, "invalid_request"],
    [{ category: "nope" }, "invalid_category"],
    [{ category: "all" }, "invalid_request"],
  ]) {
    const res = await postJson(app, "/__scanlatch/admin/audit/delete", { actor_id: admin.kid, ...payload });
    assert.equal(res.status, 400, JSON.stringify(payload));
    assert.equal((await res.json()).error, expectedCode, JSON.stringify(payload));
  }

  // Non-admin (member device key) cannot delete.
  const rogue = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/audit/delete",
    action: "admin_audit_delete",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, clear_all: true },
    payloadFields: { decision: "clear_all" },
  });
  assert.equal((await app.fetch(rogue.request, app.env, app.ctx)).status, 401);

  // Deleting with ids that match nothing still succeeds with deleted_count 0.
  const emptyDelete = await signedAuditDelete(
    app,
    { ids: [999999] },
    { targetDeviceId: "999999", decision: "ids", grantExpMs: "" },
  );
  assert.equal(emptyDelete.res.status, 200);
  assert.equal((await emptyDelete.res.json()).deleted_count, 0);
});

test("clearing audit logs (clear_all) never resets the /__scanlatch/apply per-IP rate limit", async () => {
  const app = setup();
  const ip = "203.0.113.88";
  const identities = [];
  for (let i = 0; i < 6; i += 1) identities.push(await createKeyIdentity(null));

  const applyFrom = async (identity, remark, clientIp = ip) => {
    const built = await buildSignedRequest({
      apiPath: "/__scanlatch/apply",
      action: "access_apply",
      actorId: identity.deviceId,
      privateKey: identity.privateKey,
      extraBody: { device_pubkey: identity.spkiB64, remark },
      headers: { "CF-Connecting-IP": clientIp },
    });
    const res = await app.fetch(built.request, app.env, app.ctx);
    const data = await res.clone().json().catch(() => null);
    return { res, data };
  };
  const countOrigin = (table) =>
    Number(app.db.sqlite.prepare(`SELECT COUNT(*) AS c FROM ${table} WHERE origin = ?`).get(ORIGIN).c);
  const rateRows = (clientIp) =>
    Number(
      app.db.sqlite
        .prepare("SELECT COUNT(*) AS c FROM __scanlatch_apply_rate WHERE origin = ? AND client_ip = ?")
        .get(ORIGIN, clientIp).c,
    );

  // Five distinct applicants from one IP fill the 10-minute window.
  for (let i = 0; i < 5; i += 1) {
    const { res } = await applyFrom(identities[i], `device ${i}`);
    assert.equal(res.status, 200, `apply ${i} should pass`);
  }
  assert.equal(rateRows(ip), 5, "admitted applications land in the dedicated ledger");
  assert.equal(countOrigin("__scanlatch_audit"), 5, "access_applied audit rows are still written");

  // Admin wipes every audit row of this origin (clear_all). The audit log is
  // only a human-facing event stream — the throttle ledger must stay intact.
  const cleared = await signedAuditDelete(app, { clear_all: true }, { decision: "clear_all", grantExpMs: "" });
  assert.equal(cleared.res.status, 200);
  assert.equal((await cleared.res.json()).deleted_count, 5);
  assert.equal(countOrigin("__scanlatch_audit"), 0);
  assert.equal(rateRows(ip), 5, "admin_audit_delete must never touch __scanlatch_apply_rate");

  // Same IP, same window: the sixth applicant is still throttled.
  const sixth = await applyFrom(identities[5], "device 5");
  assert.equal(sixth.res.status, 429);
  assert.equal(sixth.data.error, "rate_limited");
  assert.equal(rateRows(ip), 5, "a rejected application does not append to the ledger");
  assert.equal(countOrigin("__scanlatch_audit"), 0, "a throttled apply writes no audit row");

  // The throttle is per IP: another address is unaffected.
  const outsider = await createKeyIdentity(null);
  const other = await applyFrom(outsider, "other ip", "203.0.113.89");
  assert.equal(other.res.status, 200, JSON.stringify(other.data));
  assert.equal(rateRows("203.0.113.89"), 1);
});

test("scheduleCleanup forwards the configured audit retention to cleanupExpired", async () => {
  resetCleanupThrottleForTests();
  const seen = [];
  const repo = {
    cleanupExpired(now, retentionMs) {
      seen.push(retentionMs);
      return Promise.resolve();
    },
  };
  const tasks = [];
  const ctx = { waitUntil: (promise) => tasks.push(promise) };
  const now = Date.now();
  scheduleCleanup(ctx, repo, now, ORIGIN, 2 * 24 * 60 * 60 * 1000);
  assert.equal(seen.length, 1);
  assert.equal(seen[0], 2 * 24 * 60 * 60 * 1000, "retention from config is passed through");
  assert.equal(tasks.length, 1, "cleanup is still scheduled via ctx.waitUntil");
  await Promise.allSettled(tasks);
});
