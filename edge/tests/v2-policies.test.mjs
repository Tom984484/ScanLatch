import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MockD1 } from "./helpers/mock-d1.mjs";
import {
  ORIGIN,
  buildSignedRequest,
  createChallenge,
  createKeyIdentity,
  flushTasks,
  loadSchema,
  loadSchemaV1,
  makeCtx,
  makeEnv,
  poll,
  requestHeaders,
  resetTestState,
} from "./helpers/test-helpers.mjs";
import { withScanLatch, __setNowProviderForTests } from "../src/index.js";
import { changesOf, createRepository, ensureSchema } from "../src/db.js";
import { ConfigError } from "../src/config.js";
import {
  matchSegmentPrefix,
  matchesPathPrefix,
  normalizePath,
  parseCommaPaths,
  parseMethodPathList,
  validatePolicyMethods,
  validatePolicyPaths,
  validPolicyId,
} from "../src/path-policy.js";
import { acceptsHtml } from "../src/origin.js";
import { auditCategoryPredicate } from "../src/protocol.js";

const admin = await createKeyIdentity("admin-v2");
const schema = loadSchema();

/* --------------------------------- harness -------------------------------- */

function setup(overrides = {}, { upstreamHeaders = {} } = {}) {
  resetTestState();
  __setNowProviderForTests(null);
  const db = new MockD1();
  db.exec(schema);
  const captured = [];
  const handler = async (request) => {
    captured.push({ headers: Object.fromEntries(request.headers.entries()), url: request.url, method: request.method });
    return new Response("UPSTREAM_OK", {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=60", ...upstreamHeaders },
    });
  };
  const env = makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "multi",
    ...overrides,
  });
  const { ctx, tasks } = makeCtx();
  return { env, ctx, tasks, db, captured, fetch: withScanLatch(handler) };
}

function getApp(app, path, headers = {}) {
  return app.fetch(
    new Request(`${ORIGIN}${path}`, {
      method: "GET",
      headers: requestHeaders({ Accept: "application/json", ...headers }),
    }),
    app.env,
    app.ctx,
  );
}

async function adminAction(app, { apiPath, action, extraBody = {}, payloadFields = {}, actor = admin }) {
  const req = await buildSignedRequest({
    apiPath,
    action,
    actorId: actor.kid,
    privateKey: actor.privateKey,
    extraBody,
    payloadFields,
  });
  const res = await app.fetch(req.request, app.env, app.ctx);
  return res;
}

function upsertPolicy(app, policy) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/policy/upsert",
    action: "admin_policy_upsert",
    extraBody: policy,
    payloadFields: { targetDeviceId: policy.policy_id },
  });
}

function deletePolicy(app, policyId) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/policy/delete",
    action: "admin_policy_delete",
    extraBody: { policy_id: policyId },
    payloadFields: { targetDeviceId: policyId },
  });
}

function listPolicies(app) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/policy/list",
    action: "admin_policy_list",
  });
}

function listSessions(app) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/session/list",
    action: "admin_session_list",
  });
}

function revokeSession(app, body, signTarget, decision) {
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/session/revoke",
    action: "admin_session_revoke",
    extraBody: body,
    payloadFields: { targetDeviceId: signTarget, decision },
  });
}

async function applyMember(app, device) {
  const req = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: device.deviceId,
    privateKey: device.privateKey,
    extraBody: { device_pubkey: device.spkiB64, remark: "v2 test" },
  });
  return app.fetch(req.request, app.env, app.ctx);
}

async function decide(app, targetDeviceId, decision, policyField) {
  const extraBody = { target_device_id: targetDeviceId, decision };
  if (policyField !== undefined) extraBody.policy_id = policyField;
  return adminAction(app, {
    apiPath: "/__scanlatch/admin/decide",
    action: "admin_decide",
    extraBody,
    payloadFields: { targetDeviceId, decision },
  });
}

/** apply -> approve (optional policy_id) -> member signs the browser login -> session cookie. */
async function enrollMember(app, device, policyField) {
  const applyRes = await applyMember(app, device);
  assert.equal(applyRes.status, 200, `apply failed: ${applyRes.status}`);
  const approveRes = await decide(app, device.deviceId, "approve", policyField);
  assert.equal(approveRes.status, 200, `approve failed: ${JSON.stringify(await approveRes.clone().json())}`);
  return loginMember(app, device);
}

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

async function loginAdmin(app) {
  const challenge = await createChallenge(app);
  const approve = await buildSignedRequest({
    apiPath: "/__scanlatch/approve",
    action: "login_approve",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { sid: challenge.data.sid, verify_code: challenge.data.verify_code },
    payloadFields: { sid: challenge.data.sid, verifyCode: challenge.data.verify_code },
  });
  const approved = await app.fetch(approve.request, app.env, app.ctx);
  assert.equal(approved.status, 200);
  const polled = await poll(app, { sid: challenge.data.sid, cookies: challenge.cookies });
  assert.equal(polled.res.status, 200, JSON.stringify(polled.data));
  return polled.session;
}

const sessionCookie = (value) => ({ Cookie: `__Host-scanlatch_session=${value}` });

/* --------------------- path-policy: normalization & matching --------------- */

test("path-policy: normalizePath + single decode, hard rejections and encoding traps", () => {
  const ok = normalizePath("/docs/%E4%B8%AD%E6%96%87/page");
  assert.ok(ok);
  assert.equal(ok.raw, "/docs/%E4%B8%AD%E6%96%87/page");
  assert.equal(ok.decoded, "/docs/中文/page", "valid UTF-8 multi-byte percent-encoding is allowed");

  for (const bad of [
    "docs",                     // must start with /
    "/a//b",                    // double slash
    "/a\\b",                    // backslash
    "/a/./b",                   // dot segment
    "/a/../b",                  // dot-dot segment
    "/%2e%2e/x",                // encoded ..
    "/%2fadmin",                // encoded /
    "/%5cadmin",                // encoded backslash
    "/a%00b",                   // encoded NUL
    "/a%3fb",                   // encoded ?
    "/a%23b",                   // encoded #
    "/admin%252fusers",         // double encoding (%25)
    "/a\u0000b",
    "/a\u001fb",
    `/${"a".repeat(2049)}`,     // > 2048
  ]) {
    assert.equal(normalizePath(bad), null, JSON.stringify(bad));
  }
  assert.equal(normalizePath(null), null);
  assert.equal(normalizePath(123), null);
});

test("path-policy: case-insensitive segment-boundary prefixes on raw AND decoded forms", () => {
  assert.equal(matchSegmentPrefix("/admin", "/admin"), true);
  assert.equal(matchSegmentPrefix("/admin/users", "/admin"), true);
  assert.equal(matchSegmentPrefix("/administrator", "/admin"), false);
  assert.equal(matchSegmentPrefix("/Admin/Panel", "/admin"), true);
  assert.equal(matchSegmentPrefix("/", "/"), true);
  assert.equal(matchSegmentPrefix("admin", "/admin"), false);

  assert.equal(matchesPathPrefix("/%61dmin/users", ["/admin"]), true, "decoded form hits the prefix");
  assert.equal(matchesPathPrefix("/admin", ["/%61dmin"]), true, "encoded prefix still protects the decoded path");
  assert.equal(matchesPathPrefix("/ADMIN/x", ["/admin"]), true);
  assert.equal(matchesPathPrefix("/administrator", ["/admin"]), false);
  assert.equal(matchesPathPrefix("/public", ["/admin", "/api/admin"]), false);
  assert.equal(matchesPathPrefix("/api/admin/x", ["/admin", "/api/admin"]), true);
  assert.equal(matchesPathPrefix("/x", []), false);
});

test("path-policy: parseCommaPaths / parseMethodPathList / validatePolicyPaths / methods", () => {
  assert.equal(parseCommaPaths(undefined), null);
  assert.equal(parseCommaPaths("  "), null);
  assert.deepEqual([...parseCommaPaths("/admin/ , /api/admin")], ["/admin", "/api/admin"]);
  for (const bad of ["admin", "GET:/admin", "/admin?x=1", "/admin#f", "/a\\b", "/a:b", "/a/../b", "/%2fadmin", "/a//b", "/admin,"]) {
    assert.throws(() => parseCommaPaths(bad, { code: "invalid_admin_only_paths" }), (e) => e.code === "invalid_admin_only_paths");
  }

  const parsed = parseMethodPathList("GET:/health, post:/x, 1GET:/bad, GET:/a?b=1, GET:/%2f, /missing-method, GET:relative");
  assert.deepEqual(parsed.entries, [{ method: "GET", path: "/health" }, { method: "POST", path: "/x" }]);
  assert.equal(parsed.errors.length, 5);
  assert.ok(parsed.errors.some((e) => e.reason === "invalid_method"));
  assert.ok(parsed.errors.some((e) => e.reason === "query_or_fragment_not_allowed"));
  assert.ok(parsed.errors.some((e) => e.reason === "missing_method"));
  assert.ok(parsed.errors.some((e) => e.reason === "missing_slash"));
  assert.ok(parsed.errors.some((e) => e.reason === "invalid_path"));

  const strict = parseMethodPathList("get:/x", { strictMethods: true });
  assert.equal(strict.entries.length, 0);
  assert.equal(strict.errors[0].reason, "invalid_method");

  assert.deepEqual(validatePolicyPaths(["/app/", "/app", "/app/secret"]), { ok: true, paths: ["/app", "/app/secret"] });
  assert.deepEqual(validatePolicyPaths([]), { ok: true, paths: [] });
  for (const bad of [["relative"], ["/a?b=1"], ["/a#b"], ["/a\\b"], ["/a:b"], ["/a/../b"], ["/%2e%2e"], [42], "no-slash"]) {
    assert.equal(validatePolicyPaths(bad).ok, false, JSON.stringify(bad));
  }

  assert.deepEqual(validatePolicyMethods(["*"]), { ok: true, methods: ["*"] });
  assert.deepEqual(validatePolicyMethods(["GET", "POST", "GET"]), { ok: true, methods: ["GET", "POST"] });
  for (const bad of [[], ["get"], ["*", "GET"], ["FETCH"], "GET", [null]]) {
    assert.equal(validatePolicyMethods(bad).ok, false, JSON.stringify(bad));
  }

  assert.equal(validPolicyId("team-readonly"), true);
  assert.equal(validPolicyId("admin"), false, "reserved");
  assert.equal(validPolicyId("default"), false, "reserved");
  assert.equal(validPolicyId("BadCase"), false);
  assert.equal(validPolicyId(""), false);
  assert.equal(validPolicyId("x".repeat(49)), false);
});

/* ------------------ SCANLATCH_ADMIN_ONLY_PATHS configuration -------------- */

test("SCANLATCH_ADMIN_ONLY_PATHS: implicit protection, invalid config and PUBLIC conflict", async () => {
  // protectPaths only covers /portal, yet /admin is still gated because it is admin-only.
  const app = setup({ SCANLATCH_PROTECT_PATHS: "/portal", SCANLATCH_ADMIN_ONLY_PATHS: "/admin,/ops" });
  const gated = await getApp(app, "/admin/users");
  assert.equal(gated.status, 401, "admin-only paths are implicitly protected");
  assert.equal((await gated.json()).error, "auth_required");
  const ops = await getApp(app, "/OPS/run");
  assert.equal(ops.status, 401, "case-insensitive");
  const notAdminOnly = await getApp(app, "/administrator");
  assert.equal(await notAdminOnly.text(), "UPSTREAM_OK", "segment boundary is exact");
  const stillGated = await getApp(app, "/portal/x");
  assert.equal(stillGated.status, 401, "explicit PROTECT_PATHS still gates");
  const forwarded = await getApp(app, "/static/logo.png");
  assert.equal(await forwarded.text(), "UPSTREAM_OK");
  assert.equal(app.captured.length, 2);

  for (const value of ["admin", "GET:/admin", "/admin?x=1", "/admin#f", "/a\\b", "/a/../b", "/%2fadmin", "/a//b", "/admin,", ",/admin", "/a\u0000b"]) {
    const bad = setup({ SCANLATCH_ADMIN_ONLY_PATHS: value });
    const res = await getApp(bad, "/");
    assert.equal(res.status, 503, JSON.stringify(value));
    assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "invalid_admin_only_paths");
    assert.equal((await res.json()).error, "invalid_admin_only_paths");
  }

  for (const [publicPaths, adminOnly] of [
    ["GET:/admin/open", "/admin"],
    ["GET:/admin/open,POST:/x", "/admin,/ops"],
    ["GET:/%61dmin/open", "/admin"],
  ]) {
    const conflict = setup({ SCANLATCH_PUBLIC_PATHS: publicPaths, SCANLATCH_ADMIN_ONLY_PATHS: adminOnly });
    const res = await getApp(conflict, "/");
    assert.equal(res.status, 503, `${publicPaths} vs ${adminOnly}`);
    assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "conflicting_path_config");
    assert.equal((await res.json()).error, "conflicting_path_config");
  }

  // No conflict when the public path does not hit the admin-only prefix.
  const fine = setup({ SCANLATCH_PUBLIC_PATHS: "GET:/health", SCANLATCH_ADMIN_ONLY_PATHS: "/admin" });
  assert.equal(await (await getApp(fine, "/health")).text(), "UPSTREAM_OK");
});

/* ----------------------- policy-template authorization -------------------- */

test("member policy templates: deny > methods > allow, empty allow denies all, admin-only always 403", async () => {
  const app = setup({ SCANLATCH_ADMIN_ONLY_PATHS: "/ops" });
  assert.equal((await upsertPolicy(app, {
    policy_id: "reader",
    name: "只读应用",
    description: "GET /app only",
    allow_paths: ["/app"],
    deny_paths: ["/app/secret"],
    methods: ["GET"],
  })).status, 200);

  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member, "reader"));

  assert.equal((await getApp(app, "/app/page", cookie)).status, 200, "allowed path + method");
  const denied = await getApp(app, "/app/secret/x", cookie);
  assert.equal(denied.status, 403);
  assert.equal((await denied.json()).error, "policy_forbidden");
  assert.equal((await getApp(app, "/outside", cookie)).status, 403, "not in allow_paths");
  assert.equal((await getApp(app, "/app/x", { ...cookie })).status, 200);
  // methods: POST /app is not in ["GET"]
  const postDenied = await app.fetch(new Request(`${ORIGIN}/app/page`, {
    method: "POST",
    headers: requestHeaders({ Accept: "application/json", ...cookie }),
    body: "{}",
  }), app.env, app.ctx);
  assert.equal(postDenied.status, 403, "method not allowed by the template");
  // ADMIN_ONLY wins over any template
  assert.equal((await getApp(app, "/ops/panel", cookie)).status, 403);

  // deny > allow even when both match the same prefix
  assert.equal((await upsertPolicy(app, {
    policy_id: "deny-wins",
    name: "Deny wins",
    allow_paths: ["/app"],
    deny_paths: ["/app"],
    methods: ["*"],
  })).status, 200);
  const m2 = await createKeyIdentity(null);
  const c2 = sessionCookie(await enrollMember(app, m2, "deny-wins"));
  assert.equal((await getApp(app, "/app/page", c2)).status, 403, "deny_paths beats allow_paths");

  // empty allow_paths -> deny everything
  assert.equal((await upsertPolicy(app, {
    policy_id: "empty",
    name: "空模板",
    allow_paths: [],
    deny_paths: [],
    methods: ["*"],
  })).status, 200);
  const m3 = await createKeyIdentity(null);
  const c3 = sessionCookie(await enrollMember(app, m3, "empty"));
  const emptyRes = await getApp(app, "/anything", c3);
  assert.equal(emptyRes.status, 403);
  assert.equal((await emptyRes.json()).error, "policy_forbidden");
});

test("403 page: HTML when Accept has text/html, JSON otherwise; shows template + path only", async () => {
  const app = setup();
  await upsertPolicy(app, {
    policy_id: "strict",
    name: "严格模板",
    allow_paths: ["/allowed"],
    deny_paths: [],
    methods: ["*"],
  });
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member, "strict"));

  const html = await app.fetch(new Request(`${ORIGIN}/intranet/reports`, {
    headers: requestHeaders({ Accept: "text/html,application/xhtml+xml", ...cookie }),
  }), app.env, app.ctx);
  assert.equal(html.status, 403);
  assert.equal(html.headers.get("cache-control"), "no-store");
  assert.match(html.headers.get("content-type"), /^text\/html/);
  assert.equal(html.headers.get("referrer-policy"), "same-origin");
  assert.equal(html.headers.get("cross-origin-opener-policy"), "same-origin");
  assert.equal(html.headers.get("cross-origin-resource-policy"), "same-origin");
  assert.equal(html.headers.get("permissions-policy"), "camera=(), microphone=(), geolocation=()");
  const body = await html.text();
  assert.ok(body.includes("严格模板"), "template name is shown");
  assert.ok(body.includes("/intranet/reports"), "restricted path is shown");
  assert.ok(body.includes("退出登录") && body.includes("重新扫码切换账号"));
  assert.ok(body.includes('action="/__scanlatch/logout"'), "reuses the POST logout channel");
  assert.ok(!body.includes("/allowed"), "other template paths are never leaked");
  assert.ok(!body.includes(member.deviceId), "no actor identifiers in the page");

  const json = await getApp(app, "/intranet/reports", cookie);
  assert.equal(json.status, 403);
  assert.deepEqual(await json.json(), { error: "policy_forbidden" });
  assert.equal(app.captured.length, 0, "denied requests never reach upstream");
});

test("deleted template -> member fails closed 403; admin always passes and gets policy header", async () => {
  const app = setup({ SCANLATCH_ADMIN_ONLY_PATHS: "/ops" });
  await upsertPolicy(app, { policy_id: "temp", name: "临时", allow_paths: ["/app"], deny_paths: [], methods: ["*"] });
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member, "temp"));

  assert.equal((await getApp(app, "/app/x", cookie)).status, 200);

  // Delete straight from D1 (simulates an out-of-band / concurrently deleted row).
  app.db.sqlite.prepare("DELETE FROM __scanlatch_policies WHERE origin = ? AND policy_id = 'temp'").run(ORIGIN);
  const missing = await getApp(app, "/app/x", cookie);
  assert.equal(missing.status, 403, "missing template is a Fail-Closed 403");
  assert.equal((await missing.json()).error, "policy_forbidden");
  // Even a path that the (now gone) template would have allowed is denied.
  assert.equal((await getApp(app, "/anything-else", cookie)).status, 403);

  // Admin: full-site allow, including ADMIN_ONLY, and X-ScanLatch-Policy=admin.
  const adminCookie = sessionCookie(await loginAdmin(app));
  for (const path of ["/app/x", "/ops/panel", "/anywhere"]) {
    const res = await getApp(app, path, adminCookie);
    assert.equal(res.status, 200, path);
  }
  assert.equal(app.captured.at(-1).headers["x-scanlatch-role"], "admin");
  assert.equal(app.captured.at(-1).headers["x-scanlatch-policy"], "admin");
  assert.equal(app.captured.at(-1).headers["x-scanlatch-actor-id"], admin.kid);
});

test("member with grant.policy_id NULL keeps v1 compatible access (except ADMIN_ONLY)", async () => {
  const app = setup({ SCANLATCH_ADMIN_ONLY_PATHS: "/ops" });
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member)); // no policy_id field
  assert.equal((await getApp(app, "/anything", cookie)).status, 200);
  const policyHeader = app.captured.at(-1).headers["x-scanlatch-policy"];
  assert.equal(policyHeader, "default");
  assert.equal(app.captured.at(-1).headers["x-scanlatch-role"], "member");
  assert.equal((await getApp(app, "/ops/panel", cookie)).status, 403, "ADMIN_ONLY still applies without a template");
});

/* ------------------ bidirectional X-ScanLatch-* header hygiene -------------- */

test("forged X-ScanLatch-* request headers are stripped everywhere; upstream echoes are stripped too", async () => {
  const app = setup({ SCANLATCH_PROTECT_PATHS: "/app", SCANLATCH_PUBLIC_PATHS: "GET:/health" }, {
    upstreamHeaders: {
      "X-ScanLatch-Role": "admin",
      "X-ScanLatch-Policy": "forged",
      "x-scanlatch-actor-id": "forged",
      "x-app-header": "kept",
    },
  });
  const forged = {
    "X-ScanLatch-Role": "admin",
    "X-ScanLatch-Actor-Id": "forged",
    "X-ScanLatch-Grant-Exp": "999",
    "X-ScanLatch-Policy": "admin",
    "x-scanlatch-extra": "1",
  };

  // 1) unprotected path
  const open = await getApp(app, "/static/logo.png", forged);
  assert.equal(open.status, 200);
  assert.equal(open.headers.get("x-app-header"), "kept");
  assert.equal(open.headers.get("x-scanlatch-role"), null, "upstream echo stripped (unprotected)");
  assert.equal(open.headers.get("x-scanlatch-policy"), null);
  for (const key of Object.keys(app.captured.at(-1).headers)) {
    assert.ok(!key.startsWith("x-scanlatch-"), `forged ${key} leaked to upstream`);
  }

  // 2) public whitelist path
  const pub = await getApp(app, "/health", forged);
  assert.equal(pub.status, 200);
  assert.equal(pub.headers.get("x-scanlatch-role"), null, "upstream echo stripped (public)");
  for (const key of Object.keys(app.captured.at(-1).headers)) {
    assert.ok(!key.startsWith("x-scanlatch-"), `forged ${key} leaked to upstream (public)`);
  }

  // 3) authenticated member gets trusted values SET, not appended
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member));
  const authed = await getApp(app, "/app/x", { ...cookie, ...forged });
  assert.equal(authed.status, 200);
  assert.equal(authed.headers.get("x-scanlatch-role"), null, "upstream echo stripped (authenticated)");
  const seen = app.captured.at(-1).headers;
  assert.equal(seen["x-scanlatch-role"], "member");
  assert.equal(seen["x-scanlatch-actor-id"], member.deviceId);
  assert.equal(seen["x-scanlatch-policy"], "default");
  assert.equal(seen["x-scanlatch-extra"], undefined);
});

/* --------------------------- policy CRUD actions -------------------------- */

test("admin_policy_* CRUD: reserved ids, validation, created_at stability, 409 in-use, audit events", async () => {
  const app = setup();

  for (const bad of ["admin", "default", "BadCase", "", "a".repeat(49), 42]) {
    const res = await upsertPolicy(app, { policy_id: bad, name: "x", allow_paths: [], deny_paths: [], methods: ["*"] });
    assert.equal(res.status, 400, JSON.stringify(bad));
    assert.equal((await res.json()).error, "invalid_policy_id");
  }
  assert.equal((await upsertPolicy(app, { policy_id: "p1", name: "", allow_paths: [], deny_paths: [], methods: ["*"] })).status, 400);
  assert.equal((await (await upsertPolicy(app, { policy_id: "p1", name: "x", allow_paths: ["/a?b"], deny_paths: [], methods: ["*"] })).json()).error, "invalid_path");
  assert.equal((await (await upsertPolicy(app, { policy_id: "p1", name: "x", allow_paths: [], deny_paths: [], methods: ["get"] })).json()).error, "invalid_method");

  const created = await upsertPolicy(app, {
    policy_id: "p1",
    name: "模板一",
    description: "desc",
    allow_paths: ["/app/", "/app"],
    deny_paths: ["/app/secret"],
    methods: ["GET", "POST"],
  });
  assert.equal(created.status, 200);
  const createdBody = await created.json();
  assert.equal(createdBody.created, true);

  const row1 = app.db.sqlite.prepare("SELECT * FROM __scanlatch_policies WHERE origin = ? AND policy_id = 'p1'").get(ORIGIN);
  assert.equal(row1.allow_paths_json, JSON.stringify(["/app"]), "paths are normalized before storage");
  assert.equal(row1.methods_json, JSON.stringify(["GET", "POST"]));

  // list
  const list = await listPolicies(app);
  assert.equal(list.status, 200);
  const listBody = await list.json();
  assert.equal(listBody.count, 1);
  assert.equal(listBody.policies[0].policy_id, "p1");
  assert.deepEqual(listBody.policies[0].allow_paths, ["/app"]);
  assert.equal(listBody.policies[0].active_grants, 0);

  // update: created_at kept, updated_at bumped
  await new Promise((r) => setTimeout(r, 3));
  const updated = await upsertPolicy(app, {
    policy_id: "p1",
    name: "模板一改",
    allow_paths: ["/app", "/api"],
    deny_paths: [],
    methods: ["*"],
  });
  const updatedBody = await updated.json();
  assert.equal(updatedBody.created, false);
  const row2 = app.db.sqlite.prepare("SELECT * FROM __scanlatch_policies WHERE origin = ? AND policy_id = 'p1'").get(ORIGIN);
  assert.equal(row2.created_at, row1.created_at, "created_at is never rewritten");
  assert.ok(row2.updated_at >= row1.updated_at);

  // in-use -> 409 with active_grants count
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member, "p1"));
  const listed = await (await listPolicies(app)).json();
  assert.equal(listed.policies.find((p) => p.policy_id === "p1").active_grants, 1);

  const blocked = await deletePolicy(app, "p1");
  assert.equal(blocked.status, 409);
  assert.deepEqual(await blocked.json(), { error: "policy_in_use", active_grants: 1 });
  assert.ok(app.db.sqlite.prepare("SELECT 1 AS x FROM __scanlatch_policies WHERE policy_id = 'p1'").get());

  // revoke the grant -> delete succeeds
  const revoke = await adminAction(app, {
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    extraBody: { target_device_id: member.deviceId, decision: "revoke" },
    payloadFields: { targetDeviceId: member.deviceId, decision: "revoke" },
  });
  assert.equal(revoke.status, 200);
  const deleted = await deletePolicy(app, "p1");
  assert.equal(deleted.status, 200);
  assert.equal(app.db.sqlite.prepare("SELECT 1 AS x FROM __scanlatch_policies WHERE policy_id = 'p1'").get(), undefined);
  assert.equal((await deletePolicy(app, "p1")).status, 404, "deleting a missing template is policy_not_found");
  assert.equal((await (await deletePolicy(app, "p1")).json()).error, "policy_not_found");

  // revoked member's session is dead immediately
  assert.equal((await getApp(app, "/app/x", cookie)).status, 401);

  // audit events and category membership
  const types = app.db.sqlite.prepare("SELECT DISTINCT event_type FROM __scanlatch_audit WHERE origin = ?").all(ORIGIN).map((r) => r.event_type);
  assert.ok(types.includes("policy_upserted"));
  assert.ok(types.includes("policy_deleted"));
  assert.equal(auditCategoryPredicate("admin").params.includes("policy_upserted"), true);
  assert.equal(auditCategoryPredicate("admin").params.includes("policy_deleted"), true);
  assert.equal(auditCategoryPredicate("security").params.includes("session_revoked"), true);
});

test("admin actions are domain-isolated: replay + unknown action rejected, non-admin keys rejected", async () => {
  const app = setup();
  const req = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/policy/list",
    action: "admin_policy_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
  });
  // replay the exact signed request twice: second must be replay_detected
  const first = await app.fetch(req.request.clone(), app.env, app.ctx);
  assert.equal(first.status, 200);
  const second = await app.fetch(req.request.clone(), app.env, app.ctx);
  assert.equal(second.status, 401);
  assert.equal((await second.json()).error, "replay_detected");

  // a member key (not in SCANLATCH_ADMIN_KEYS) can never call an admin_* action
  const member = await createKeyIdentity(null);
  const forged = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/policy/list",
    action: "admin_policy_list",
    actorId: member.deviceId,
    privateKey: member.privateKey,
  });
  const res = await app.fetch(forged.request, app.env, app.ctx);
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error, "invalid_signature");

  // a body `role` field is never consulted
  const withRole = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/policy/list",
    action: "admin_policy_list",
    actorId: member.deviceId,
    privateKey: member.privateKey,
    extraBody: { role: "admin", actor_role: "admin" },
  });
  assert.equal((await app.fetch(withRole.request, app.env, app.ctx)).status, 401);
});

/* ------------------- admin_decide policy_id backward compat ---------------- */

test("admin_decide policy_id: undefined keeps, null/'' clears, valid sets, missing -> 404, bad -> 400", async () => {
  const app = setup();
  await upsertPolicy(app, { policy_id: "p1", name: "P1", allow_paths: ["/a"], deny_paths: [], methods: ["*"] });
  await upsertPolicy(app, { policy_id: "p2", name: "P2", allow_paths: ["/b"], deny_paths: [], methods: ["*"] });
  const device = await createKeyIdentity(null);

  // 1) approve WITH policy_id p1
  assert.equal((await applyMember(app, device)).status, 200);
  assert.equal((await decide(app, device.deviceId, "approve", "p1")).status, 200);
  let grant = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(grant.policy_id, "p1");

  // 2) v1.0.0 client re-approves without the field: policy_id must be preserved
  const v1 = await decide(app, device.deviceId, "approve");
  assert.equal(v1.status, 409, "already decided, but the grant must be untouched");
  grant = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(grant.policy_id, "p1", "undefined policy_id never clears an existing template");

  // 3) explicit null clears to SQL NULL
  const cleared = await decide(app, device.deviceId, "approve", null);
  assert.equal(cleared.status, 409);
  grant = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device.deviceId);
  assert.equal(grant.policy_id, "p1", "a v1 approve on a non-pending request changes nothing at all");

  // 4) fresh pending request: approve with "" -> NULL
  const device2 = await createKeyIdentity(null);
  await applyMember(app, device2);
  assert.equal((await decide(app, device2.deviceId, "approve", "")).status, 200);
  grant = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device2.deviceId);
  assert.equal(grant.policy_id, null);

  // 5) fresh pending request: approve with policy_id -> set; then switch via admin_grant_policy
  const device3 = await createKeyIdentity(null);
  await applyMember(app, device3);
  assert.equal((await decide(app, device3.deviceId, "approve", "p1")).status, 200);
  grant = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device3.deviceId);
  assert.equal(grant.policy_id, "p1");

  const memberCookie = sessionCookie(await loginMember(app, device3));
  assert.equal((await getApp(app, "/a/x", memberCookie)).status, 200);
  assert.equal((await getApp(app, "/b/x", memberCookie)).status, 403);

  const switchRes = await adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/policy",
    action: "admin_grant_policy",
    extraBody: { target_device_id: device3.deviceId, policy_id: "p2" },
    payloadFields: { targetDeviceId: device3.deviceId, decision: "policy" },
  });
  assert.equal(switchRes.status, 200);
  // same live session: the next request immediately follows the new template
  assert.equal((await getApp(app, "/b/x", memberCookie)).status, 200);
  assert.equal((await getApp(app, "/a/x", memberCookie)).status, 403);

  // 6) unknown template -> 404 policy_not_found (and nothing written)
  const device4 = await createKeyIdentity(null);
  await applyMember(app, device4);
  const missing = await decide(app, device4.deviceId, "approve", "ghost");
  assert.equal(missing.status, 404);
  assert.equal((await missing.json()).error, "policy_not_found");
  grant = app.db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, device4.deviceId);
  assert.equal(grant, undefined, "no grant row is written when the template does not exist");

  // 7) reserved / malformed policy_id -> 400 invalid_policy_id
  const device5 = await createKeyIdentity(null);
  await applyMember(app, device5);
  for (const bad of ["admin", "default", "Bad", 5, {}, []]) {
    const res = await decide(app, device5.deviceId, "approve", bad);
    assert.equal(res.status, 400, JSON.stringify(bad));
    assert.equal((await res.json()).error, "invalid_policy_id");
  }
  // policy_id on a non-approve decision -> 400
  const rejected = await decide(app, device5.deviceId, "reject", "p1");
  assert.equal(rejected.status, 400);
});

/* -------------------------- online sessions ------------------------------- */

test("admin_session_list: masked handles only, no session_id/cookie, ua_hint, excludes revoked/expired", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  const memberSession = await enrollMember(app, member);
  const memberCookie = sessionCookie(memberSession);
  assert.equal((await getApp(app, "/app/x", memberCookie)).status, 200);

  const res = await listSessions(app);
  assert.equal(res.status, 200);
  const text = await res.text();
  assert.ok(!text.includes(memberSession), "raw session cookie never returned");
  const body = JSON.parse(text);
  assert.equal(body.count, 1);
  const s = body.sessions[0];
  assert.equal(s.role, "member");
  assert.equal(s.actor_id, member.deviceId);
  assert.equal(s.session_handle, await expectedHandle(memberSession.split(".")[0]));
  assert.match(s.session_handle, /^[0-9a-f]{16}$/);
  assert.ok(typeof s.ua_hint === "string" && s.ua_hint.length > 0 && s.ua_hint.length <= 48);
  assert.ok(s.last_seen_at === null || typeof s.last_seen_at === "number");
  assert.equal(s.session_id, undefined);
  assert.equal(s.cookie, undefined);
  assert.equal(JSON.stringify(s).includes(memberSession.split(".")[0]), false, "no raw session_id anywhere");

  // ua_hint is a compact "browser · platform"
  app.db.sqlite.prepare("UPDATE __scanlatch_sessions SET client_ua = ? WHERE origin = ?").run(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    ORIGIN,
  );
  const hinted = await (await listSessions(app)).json();
  assert.equal(hinted.sessions[0].ua_hint, "Chrome · Windows");

  // revoked / expired rows are never listed
  app.db.sqlite.prepare("DELETE FROM __scanlatch_sessions WHERE origin = ?").run(ORIGIN);
  const insert = app.db.sqlite.prepare(
    `INSERT INTO __scanlatch_sessions
      (origin, session_id, role, actor_id, grant_version, admin_keys_hash, expires_at, revoked_at, created_at, client_ip, client_ua, last_seen_at)
     VALUES (?, ?, ?, ?, 0, 'x', ?, ?, ?, '1.1.1.1', 'UA', NULL)`,
  );
  const now = Date.now();
  insert.run(ORIGIN, "active-session-id", "admin", admin.kid, now + 60000, null, now);
  insert.run(ORIGIN, "revoked-session-id", "admin", admin.kid, now + 60000, now - 1000, now);
  insert.run(ORIGIN, "expired-session-id", "admin", admin.kid, now - 1000, null, now);
  const after = await (await listSessions(app)).json();
  assert.equal(after.count, 1);
  assert.equal(after.sessions[0].actor_id, admin.kid);
  assert.equal(after.sessions[0].role, "admin");
  assert.equal(after.sessions[0].policy_id, null);
});

async function expectedHandle(sessionId) {
  const { sha256, utf8, bytesToHex } = await import("../src/crypto.js");
  return bytesToHex(await sha256(utf8(`${ORIGIN}:${sessionId}`))).slice(0, 16);
}

test("admin_session_revoke: by handle kills one device immediately, by actor_id kills them all", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  const cookieA = sessionCookie(await enrollMember(app, member));
  const cookieB = sessionCookie(await loginMember(app, member)); // second browser session, same actor

  assert.equal((await getApp(app, "/x", cookieA)).status, 200);
  assert.equal((await getApp(app, "/x", cookieB)).status, 200);

  const listed = await (await listSessions(app)).json();
  const two = listed.sessions.filter((s) => s.actor_id === member.deviceId);
  assert.equal(two.length, 2, "two live sessions for the member");

  // revoke ONE session by handle
  const cookieASession = cookieA.Cookie.split("=")[1].split(".")[0];
  const targetHandle = await expectedHandle(cookieASession);
  const target = listed.sessions.find((s) => s.session_handle === targetHandle);
  assert.ok(target, "handle of session A is listed");
  const revoked = await revokeSession(app, { session_handle: target.session_handle }, target.session_handle, "session");
  assert.equal(revoked.status, 200);
  assert.equal((await revoked.json()).revoked, 1);

  // the kicked session is dead on its very next request; the other one still works
  assert.equal((await getApp(app, "/x", cookieA)).status, 401);
  assert.equal((await getApp(app, "/x", cookieB)).status, 200);
  // the revoked session disappears from the list
  const afterOne = await (await listSessions(app)).json();
  assert.equal(afterOne.sessions.filter((s) => s.actor_id === member.deviceId).length, 1);

  // revoking the same handle again -> 404 session_not_found
  const again = await revokeSession(app, { session_handle: target.session_handle }, target.session_handle, "session");
  assert.equal(again.status, 404);
  assert.equal((await again.json()).error, "session_not_found");

  // revoke ALL sessions of the member (target_actor_id)
  const all = await revokeSession(app, { target_actor_id: member.deviceId }, member.deviceId, "actor");
  assert.equal(all.status, 200);
  assert.equal((await all.json()).revoked, 1);
  assert.equal((await getApp(app, "/x", cookieB)).status, 401);

  // Exactly one selector is required: an empty body must not silently kick the
  // signing administrator's own sessions.
  const adminCookie = sessionCookie(await loginAdmin(app));
  assert.equal((await getApp(app, "/x", adminCookie)).status, 200);
  const emptyKick = await revokeSession(app, {}, "", "");
  assert.equal(emptyKick.status, 400);
  assert.equal((await emptyKick.json()).error, "invalid_request");
  assert.equal((await getApp(app, "/x", adminCookie)).status, 200, "admin's own session survives an empty revoke");

  const selfKick = await revokeSession(app, { target_actor_id: admin.kid }, admin.kid, "actor");
  assert.equal(selfKick.status, 200);
  assert.equal((await selfKick.json()).mode, "actor");
  assert.equal((await getApp(app, "/x", adminCookie)).status, 401);

  // argument validation
  assert.equal((await revokeSession(app, { session_handle: "nothex" }, "nothex", "session")).status, 400);
  assert.equal((await revokeSession(app, { session_handle: "0123456789abcdef", target_actor_id: "x" }, "x", "session")).status, 400);

  // session_revoked audits were written without leaking the handle or the cookie
  const audits = app.db.sqlite.prepare("SELECT event_type, target_id, detail_json FROM __scanlatch_audit WHERE origin = ? AND event_type = 'session_revoked'").all(ORIGIN);
  assert.ok(audits.length >= 2);
  assert.ok(audits.every((a) => !String(a.detail_json).includes(cookieASession)));
});

/* -------------------------- last_seen_at throttle ------------------------- */

test("last_seen_at: throttled to >= 5 min, async via ctx.waitUntil, never blocks the request", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member));

  const sessionId = decodeURIComponent(cookie.Cookie.split("=")[1]).split(".")[0];
  const readSeen = () => app.db.sqlite.prepare("SELECT last_seen_at FROM __scanlatch_sessions WHERE origin = ? AND session_id = ?").get(ORIGIN, sessionId).last_seen_at;

  // Seed: NULL (old record) -> first authenticated request sets it.
  app.db.sqlite.prepare("UPDATE __scanlatch_sessions SET last_seen_at = NULL WHERE origin = ?").run(ORIGIN);
  const fixed = Date.now() + 1000;
  __setNowProviderForTests(() => fixed);
  // renew session validity under the injected clock
  app.db.sqlite.prepare("UPDATE __scanlatch_sessions SET expires_at = ? WHERE origin = ?").run(fixed + 3600_000, ORIGIN);

  assert.equal((await getApp(app, "/x", cookie)).status, 200);
  await flushTasks(app.ctx);
  assert.equal(readSeen(), fixed, "NULL last_seen_at is filled on the first request");

  // Within 5 minutes: no write.
  __setNowProviderForTests(() => fixed + 60_000);
  app.db.sqlite.prepare("UPDATE __scanlatch_sessions SET expires_at = ? WHERE origin = ?").run(fixed + 3600_000, ORIGIN);
  assert.equal((await getApp(app, "/x", cookie)).status, 200);
  await flushTasks(app.ctx);
  assert.equal(readSeen(), fixed, "not rewritten inside the 5-minute window");

  // After >= 5 minutes: bumped.
  const later = fixed + 5 * 60_000;
  __setNowProviderForTests(() => later);
  assert.equal((await getApp(app, "/x", cookie)).status, 200);
  await flushTasks(app.ctx);
  assert.equal(readSeen(), later);

  // A failing last_seen write must never affect the response.
  __setNowProviderForTests(null);
  const original = app.db.prepare.bind(app.db);
  let failWrites = false;
  app.db.prepare = (sql) => {
    if (failWrites && /UPDATE __scanlatch_sessions SET last_seen_at/.test(sql)) {
      throw new Error("D1_ERROR: last_seen outage");
    }
    return original(sql);
  };
  app.db.sqlite.prepare("UPDATE __scanlatch_sessions SET expires_at = ?, last_seen_at = NULL WHERE origin = ?").run(Date.now() + 3600_000, ORIGIN);
  failWrites = true;
  const res = await getApp(app, "/x", cookie);
  assert.equal(res.status, 200, "telemetry failure never blocks the request");
  await flushTasks(app.ctx);
  failWrites = false;
  app.db.prepare = original;
});

/* ------------------------ v1 -> v2 ensureSchema migration ---------------- */

test("ensureSchema: v1 -> v2 concurrent idempotent migration, failure clears cache (Fail-Closed)", async () => {
  const v1 = new MockD1();
  v1.exec(loadSchemaV1());
  // Pre-existing v1 data must survive the migration untouched.
  v1.exec(`INSERT INTO __scanlatch_grants
    (origin, device_id, device_pubkey, fingerprint, remark, status, grant_version, expires_at, granted_by_kid, created_at, updated_at)
    VALUES ('${ORIGIN}', 'dev-1', 'pub', 'AA-BB', 'legacy', 'active', 1, NULL, 'admin', 1, 1)`);
  v1.exec(`INSERT INTO __scanlatch_sessions
    (origin, session_id, role, actor_id, grant_version, admin_keys_hash, expires_at, revoked_at, created_at, client_ip, client_ua)
    VALUES ('${ORIGIN}', 'legacy-session', 'admin', 'admin', 0, 'h', 9999999999999, NULL, 1, '1.1.1.1', 'UA')`);

  // Three concurrent callers share one migration promise.
  const results = await Promise.all([ensureSchema(v1), ensureSchema(v1), ensureSchema(v1)]);
  assert.equal(results.length, 3);
  assert.equal(v1.batchCalls, 2, "one DDL batch + one post-alter batch, not once per caller");

  const grantCols = v1.sqlite.prepare("PRAGMA table_info(__scanlatch_grants)").all().map((r) => r.name);
  const sessionCols = v1.sqlite.prepare("PRAGMA table_info(__scanlatch_sessions)").all().map((r) => r.name);
  assert.ok(grantCols.includes("policy_id"));
  assert.ok(sessionCols.includes("last_seen_at"));
  assert.ok(sessionCols.includes("client_ua"), "client_ua is reused, not recreated");
  const tables = v1.sqlite.prepare("SELECT name FROM sqlite_master WHERE type IN ('table','index')").all().map((r) => r.name);
  assert.ok(tables.includes("__scanlatch_policies"));
  assert.ok(tables.includes("idx_sl_grants_policy"));

  // Legacy rows survive with NULL in the new columns.
  const legacyGrant = v1.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE device_id = 'dev-1'").get();
  assert.equal(legacyGrant.policy_id, null);
  assert.equal(legacyGrant.remark, "legacy");
  const legacySession = v1.sqlite.prepare("SELECT * FROM __scanlatch_sessions WHERE session_id = 'legacy-session'").get();
  assert.equal(legacySession.last_seen_at, null);
  assert.equal(v1.sqlite.prepare("SELECT value FROM __scanlatch_meta WHERE key = 'schema_version'").get().value, "2");

  // Cached: a later call issues no new batches.
  await ensureSchema(v1);
  assert.equal(v1.batchCalls, 2);

  // Failure path: a broken DB rejects with ConfigError("schema_migration_failed")
  // and clears the cache so the next call retries.
  const broken = new MockD1();
  broken.failAll = true;
  await assert.rejects(() => ensureSchema(broken), (error) => error instanceof ConfigError && error.code === "schema_migration_failed");
  broken.failAll = false;
  broken.exec(loadSchemaV1());
  await ensureSchema(broken);
  const cols = broken.sqlite.prepare("PRAGMA table_info(__scanlatch_grants)").all().map((r) => r.name);
  assert.ok(cols.includes("policy_id"), "retry after a failed attempt succeeds");
});

/* --------------------------- single mode boundary ------------------------- */

test("single mode: member endpoints and policy writes answer 403 single_mode_only; admin stays full-site", async () => {
  const app = setup({ SCANLATCH_MODE: "single" });

  const upsert = await upsertPolicy(app, { policy_id: "p1", name: "x", allow_paths: ["/a"], deny_paths: [], methods: ["*"] });
  assert.equal(upsert.status, 403);
  assert.equal((await upsert.json()).error, "single_mode_only");

  const del = await deletePolicy(app, "p1");
  assert.equal(del.status, 403);
  assert.equal((await del.json()).error, "single_mode_only");

  const grantPolicy = await adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/policy",
    action: "admin_grant_policy",
    extraBody: { target_device_id: "abcd", policy_id: null },
    payloadFields: { targetDeviceId: "abcd", decision: "policy" },
  });
  assert.equal(grantPolicy.status, 403);
  assert.equal((await grantPolicy.json()).error, "single_mode_only");

  // admin_decide with an explicit policy_id is a policy write -> rejected in single mode
  const decideWithPolicy = await decide(app, "abcd", "approve", "p1");
  assert.equal(decideWithPolicy.status, 403);
  assert.equal((await decideWithPolicy.json()).error, "single_mode_only");

  // reads + session management + admin login still work in single mode
  assert.equal((await listPolicies(app)).status, 200);
  assert.equal((await listSessions(app)).status, 200);
  const adminCookie = sessionCookie(await loginAdmin(app));
  assert.equal((await getApp(app, "/anything", adminCookie)).status, 200);
});

/* ---------------------- targeted v2 regression coverage ------------------ */

const MIGRATION_0002 = readFileSync(new URL("../migrations/0002_v2_policies.sql", import.meta.url), "utf8");

test("migration 0002 runs on a v1 database; ensureSchema then adds columns, index and schema_version=2", async () => {
  const db = new MockD1();
  db.exec(loadSchemaV1());
  db.exec(`INSERT INTO __scanlatch_grants
    (origin, device_id, device_pubkey, fingerprint, remark, status, grant_version, expires_at, granted_by_kid, created_at, updated_at)
    VALUES ('${ORIGIN}', 'legacy-device', 'pub', 'AA-BB', 'legacy', 'active', 1, NULL, 'admin', 1, 1)`);

  // Running 0002 against a v1 database (without policy_id) must not throw.
  db.exec(MIGRATION_0002);
  db.exec(MIGRATION_0002);
  const before = db.sqlite.prepare("PRAGMA table_info(__scanlatch_grants)").all().map((r) => r.name);
  assert.equal(before.includes("policy_id"), false, "0002 itself never touches legacy columns");
  const tablesBefore = db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name);
  assert.ok(tablesBefore.includes("__scanlatch_policies"));

  await ensureSchema(db);
  const grantCols = db.sqlite.prepare("PRAGMA table_info(__scanlatch_grants)").all().map((r) => r.name);
  const sessionCols = db.sqlite.prepare("PRAGMA table_info(__scanlatch_sessions)").all().map((r) => r.name);
  assert.ok(grantCols.includes("policy_id"));
  assert.ok(sessionCols.includes("last_seen_at"));
  const objects = db.sqlite.prepare("SELECT name FROM sqlite_master WHERE type IN ('table','index')").all().map((r) => r.name);
  assert.ok(objects.includes("idx_sl_grants_policy"));
  assert.equal(db.sqlite.prepare("SELECT value FROM __scanlatch_meta WHERE key = 'schema_version'").get().value, "2");
  const legacy = db.sqlite.prepare("SELECT * FROM __scanlatch_grants WHERE device_id = 'legacy-device'").get();
  assert.equal(legacy.policy_id, null);
  assert.equal(legacy.remark, "legacy");
});

test("dispatch (direct edge/src/index.js wiring) auto-migrates a v1 database, Fail-Closed on failure", async () => {
  const db = new MockD1();
  db.exec(loadSchemaV1());
  db.exec(`INSERT INTO __scanlatch_grants
    (origin, device_id, device_pubkey, fingerprint, remark, status, grant_version, expires_at, granted_by_kid, created_at, updated_at)
    VALUES ('${ORIGIN}', 'legacy-device', 'pub', 'AA-BB', 'legacy', 'active', 1, NULL, 'admin', 1, 1)`);
  const captured = [];
  const app = {
    env: makeEnv(db, { SCANLATCH_ADMIN_KEYS: admin.spki, SCANLATCH_PUBLIC_PATHS: "GET:/health" }),
    ctx: makeCtx().ctx,
    fetch: withScanLatch(async (request) => {
      captured.push(request.url);
      return new Response("UPSTREAM_OK", { status: 200, headers: { "content-type": "text/plain" } });
    }),
  };
  const res = await getApp(app, "/health");
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "UPSTREAM_OK");
  assert.equal(captured.length, 1);
  const grantCols = db.sqlite.prepare("PRAGMA table_info(__scanlatch_grants)").all().map((r) => r.name);
  const sessionCols = db.sqlite.prepare("PRAGMA table_info(__scanlatch_sessions)").all().map((r) => r.name);
  assert.ok(grantCols.includes("policy_id"));
  assert.ok(sessionCols.includes("last_seen_at"));
  assert.ok(db.sqlite.prepare("SELECT 1 AS x FROM sqlite_master WHERE type='index' AND name='idx_sl_grants_policy'").get());
  assert.equal(db.sqlite.prepare("SELECT value FROM __scanlatch_meta WHERE key = 'schema_version'").get().value, "2");
  assert.equal(db.sqlite.prepare("SELECT policy_id FROM __scanlatch_grants WHERE device_id = 'legacy-device'").get().policy_id, null);

  // A migration failure is Fail-Closed with the dedicated config error code.
  const broken = new MockD1();
  broken.exec(loadSchemaV1());
  broken.failAfterQueries = 1; // SELECT 1 succeeds; the first DDL statement throws
  const brokenApp = {
    env: makeEnv(broken, { SCANLATCH_ADMIN_KEYS: admin.spki, SCANLATCH_PUBLIC_PATHS: "GET:/health" }),
    ctx: makeCtx().ctx,
    fetch: withScanLatch(async () => new Response("SHOULD_NOT_REACH")),
  };
  const failure = await getApp(brokenApp, "/health");
  assert.equal(failure.status, 503);
  assert.equal(failure.headers.get("X-ScanLatch-Config-Error"), "schema_migration_failed");
  assert.equal((await failure.json()).error, "schema_migration_failed");
});

test("admin API rejects non-JSON content type with non-empty body (admin_* POST only)", async () => {
  const app = setup();
  const badType = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/policy/list",
    action: "admin_policy_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    headers: { "Content-Type": "text/plain" },
  });
  const rejected = await app.fetch(badType.request, app.env, app.ctx);
  assert.equal(rejected.status, 415);
  assert.equal((await rejected.json()).error, "invalid_content_type");

  const okType = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/policy/list",
    action: "admin_policy_list",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    headers: { "Content-Type": "Application/JSON; charset=utf-8" },
  });
  assert.equal((await app.fetch(okType.request, app.env, app.ctx)).status, 200);
});

test("admin_session_revoke empty selectors return 400 and never self-revoke; >500 sessions are paginated", async () => {
  const app = setup();
  const adminCookie = sessionCookie(await loginAdmin(app));
  const empty = await revokeSession(app, {}, "", "");
  assert.equal(empty.status, 400);
  assert.equal((await empty.json()).error, "invalid_request");
  assert.equal((await getApp(app, "/x", adminCookie)).status, 200);

  const now = Date.now();
  const insert = app.db.sqlite.prepare(
    `INSERT INTO __scanlatch_sessions
      (origin, session_id, role, actor_id, grant_version, admin_keys_hash, expires_at, revoked_at, created_at, client_ip, client_ua, last_seen_at)
     VALUES (?, ?, 'admin', ?, 0, 'h', ?, NULL, ?, '1.1.1.1', 'UA', NULL)`,
  );
  for (let i = 0; i < 505; i++) {
    insert.run(ORIGIN, `page-${String(i).padStart(4, "0")}`, admin.kid, now + 60_000, now);
  }
  const targetId = "page-target-zzzz";
  insert.run(ORIGIN, targetId, admin.kid, now + 60_000, now);
  const handle = await expectedHandle(targetId);
  const revoked = await revokeSession(app, { session_handle: handle }, handle, "session");
  assert.equal(revoked.status, 200, "session beyond the first 500 rows is still found");
  assert.equal((await revoked.json()).revoked, 1);
  assert.notEqual(app.db.sqlite.prepare("SELECT revoked_at FROM __scanlatch_sessions WHERE origin = ? AND session_id = ?").get(ORIGIN, targetId).revoked_at, null);
});

test("concurrent policy delete records policy_deleted exactly once", async () => {
  const app = setup();
  assert.equal((await upsertPolicy(app, { policy_id: "race", name: "race", allow_paths: ["/a"], deny_paths: [], methods: ["*"] })).status, 200);
  const build = () => buildSignedRequest({
    apiPath: "/__scanlatch/admin/policy/delete",
    action: "admin_policy_delete",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { policy_id: "race" },
    payloadFields: { targetDeviceId: "race" },
  });
  const [a, b] = await Promise.all([build(), build()]);
  const [ra, rb] = await Promise.all([
    app.fetch(a.request, app.env, app.ctx),
    app.fetch(b.request, app.env, app.ctx),
  ]);
  const statuses = [ra.status, rb.status].sort((x, y) => x - y);
  assert.deepEqual(statuses, [200, 404]);
  const audits = app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ? AND event_type = 'policy_deleted' AND target_id = 'race'",
  ).get(ORIGIN).c;
  assert.equal(Number(audits), 1);
});

test("single mode: unauthenticated admin/member writes do not leak mode (401 before single_mode_only)", async () => {
  const app = setup({ SCANLATCH_MODE: "single" });
  const now = Date.now();
  const envelope = {
    actor_id: admin.kid,
    nonce: "A".repeat(22),
    exp_ms: now + 30_000,
  };
  const cases = [
    ["/__scanlatch/admin/policy/upsert", { ...envelope, policy_id: "p1", name: "x", allow_paths: ["/a"], deny_paths: [], methods: ["*"] }],
    ["/__scanlatch/admin/policy/delete", { ...envelope, policy_id: "p1" }],
    ["/__scanlatch/admin/grant/policy", { ...envelope, target_device_id: "abcd", policy_id: null }],
    ["/__scanlatch/admin/decide", { ...envelope, target_device_id: "abcd", decision: "approve", policy_id: "p1" }],
    ["/__scanlatch/apply", { ...envelope, actor_id: "member-unsigned", device_pubkey: "x", remark: "x" }],
  ];
  for (const [path, body] of cases) {
    const res = await app.fetch(new Request(`${ORIGIN}${path}`, {
      method: "POST",
      headers: requestHeaders({ "Content-Type": "application/json", Accept: "application/json" }),
      body: JSON.stringify(body),
    }), app.env, app.ctx);
    assert.equal(res.status, 401, path);
    assert.equal((await res.json()).error, "invalid_signature", path);
  }

  // A properly signed member apply still gets the documented 403.
  const member = await createKeyIdentity(null);
  const built = await buildSignedRequest({
    apiPath: "/__scanlatch/apply",
    action: "access_apply",
    actorId: member.deviceId,
    privateKey: member.privateKey,
    extraBody: { device_pubkey: member.spkiB64, remark: "single mode" },
  });
  const signedApply = await app.fetch(built.request, app.env, app.ctx);
  assert.equal(signedApply.status, 403);
  assert.equal((await signedApply.json()).error, "single_mode_only");
});

/* ------------------------- round-2 targeted regressions ------------------ */

test("403 page logout form uses same-origin Referrer-Policy; HTML POST logout is 303 to login with cleared cookies", async () => {
  const app = setup();
  await upsertPolicy(app, { policy_id: "strict", name: "严格模板", allow_paths: ["/allowed"], deny_paths: [], methods: ["*"] });
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member, "strict"));

  const forbidden = await app.fetch(new Request(`${ORIGIN}/intranet/reports`, {
    headers: requestHeaders({ Accept: "text/html,application/xhtml+xml", ...cookie }),
  }), app.env, app.ctx);
  assert.equal(forbidden.status, 403);
  assert.equal(forbidden.headers.get("referrer-policy"), "same-origin");

  const logout = await app.fetch(new Request(`${ORIGIN}/__scanlatch/logout`, {
    method: "POST",
    headers: requestHeaders({
      Origin: ORIGIN,
      Accept: "text/html,application/xhtml+xml",
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: cookie.Cookie,
    }),
    body: "",
  }), app.env, app.ctx);
  assert.equal(logout.status, 303);
  assert.equal(logout.headers.get("location"), "/__scanlatch/login");
  assert.equal(logout.headers.get("cache-control"), "no-store");
  const cleared = logout.headers.getSetCookie?.() ?? [];
  assert.ok(cleared.some((c) => c.startsWith("__Host-scanlatch_session=;") && /Max-Age=0/.test(c)));
  assert.ok(cleared.some((c) => c.startsWith("__Host-scanlatch_bind=;") && /Max-Age=0/.test(c)));
  assert.equal((await getApp(app, "/x", cookie)).status, 401, "the logged-out session is revoked");
});

test("login/logout audit rows target the 16-hex session_handle, never the raw session_id", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member));
  const sessionId = decodeURIComponent(cookie.Cookie.split("=")[1]).split(".")[0];
  const handle = await expectedHandle(sessionId);
  assert.match(handle, /^[0-9a-f]{16}$/);

  const issued = app.db.sqlite.prepare(
    "SELECT target_id FROM __scanlatch_audit WHERE origin = ? AND event_type = 'session_issued'",
  ).all(ORIGIN);
  assert.equal(issued.length, 1);
  assert.equal(issued[0].target_id, handle);
  assert.notEqual(issued[0].target_id, sessionId);

  const logout = await app.fetch(new Request(`${ORIGIN}/__scanlatch/logout`, {
    method: "POST",
    headers: requestHeaders({
      Origin: ORIGIN,
      Accept: "application/json",
      "Content-Type": "application/json",
      Cookie: cookie.Cookie,
    }),
    body: "{}",
  }), app.env, app.ctx);
  assert.equal(logout.status, 200);
  const revoked = app.db.sqlite.prepare(
    "SELECT target_id FROM __scanlatch_audit WHERE origin = ? AND event_type = 'session_revoked'",
  ).all(ORIGIN);
  assert.equal(revoked.length, 1);
  assert.equal(revoked[0].target_id, handle);
  assert.notEqual(revoked[0].target_id, sessionId);
});

test("ensureSchema cold-start fast path avoids DDL on schema_version=2 and tolerates duplicate-column races", async () => {
  const v2 = new MockD1();
  v2.exec(loadSchema());
  await ensureSchema(v2);
  assert.equal(v2.batchCalls, 0, "completed v2 schema needs zero write batches");
  assert.equal(v2.queryCount, 1, "only the schema_version read is issued");

  const race = new MockD1();
  race.exec(loadSchema());
  race.exec("UPDATE __scanlatch_meta SET value = '1' WHERE key = 'schema_version'");
  const originalPrepare = race.prepare.bind(race);
  let hidePolicyColumnOnce = true;
  race.prepare = (sql) => {
    if (hidePolicyColumnOnce && /PRAGMA table_info\(__scanlatch_grants\)/.test(sql)) {
      hidePolicyColumnOnce = false;
      return { all: async () => ({ results: [{ name: "origin" }, { name: "device_id" }] }) };
    }
    if (/ALTER TABLE __scanlatch_grants ADD COLUMN policy_id/.test(sql)) {
      throw new Error("SQLITE_ERROR: duplicate column name: policy_id");
    }
    return originalPrepare(sql);
  };
  await ensureSchema(race);
  assert.equal(race.sqlite.prepare("SELECT value FROM __scanlatch_meta WHERE key = 'schema_version'").get().value, "2");
  assert.equal(race.batchCalls, 2);
});

function armPolicyDeleteBeforeBatch(app, policyId) {
  const originalBatch = app.db.batch.bind(app.db);
  let armed = true;
  app.db.batch = async (statements) => {
    if (armed) {
      armed = false;
      app.db.sqlite.prepare("DELETE FROM __scanlatch_policies WHERE origin = ? AND policy_id = ?").run(ORIGIN, policyId);
    }
    return originalBatch(statements);
  };
  return () => { app.db.batch = originalBatch; };
}

test("adminDecide TOCTOU: template deleted after signature, before the guarded write -> 404 policy_not_found, request stays pending", async () => {
  const app = setup();
  await upsertPolicy(app, { policy_id: "p-race", name: "race", allow_paths: ["/a"], deny_paths: [], methods: ["*"] });
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member)).status, 200);
  armPolicyDeleteBeforeBatch(app, "p-race");
  const res = await decide(app, member.deviceId, "approve", "p-race");
  assert.equal(res.status, 404);
  assert.equal((await res.json()).error, "policy_not_found");
  const request = app.db.sqlite.prepare("SELECT status FROM __scanlatch_requests WHERE origin = ? AND device_id = ?").get(ORIGIN, member.deviceId);
  assert.equal(request.status, "pending");
  assert.equal(app.db.sqlite.prepare("SELECT 1 AS x FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, member.deviceId), undefined);
});

test("adminGrantPolicy TOCTOU: template deleted after signature, before the guarded write -> 404 policy_not_found, old template kept", async () => {
  const app = setup();
  await upsertPolicy(app, { policy_id: "p1", name: "P1", allow_paths: ["/a"], deny_paths: [], methods: ["*"] });
  await upsertPolicy(app, { policy_id: "p-race", name: "race", allow_paths: ["/b"], deny_paths: [], methods: ["*"] });
  const member = await createKeyIdentity(null);
  const cookie = sessionCookie(await enrollMember(app, member, "p1"));
  void cookie;
  armPolicyDeleteBeforeBatch(app, "p-race");
  const res = await adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/policy",
    action: "admin_grant_policy",
    extraBody: { target_device_id: member.deviceId, policy_id: "p-race" },
    payloadFields: { targetDeviceId: member.deviceId, decision: "policy" },
  });
  assert.equal(res.status, 404);
  assert.equal((await res.json()).error, "policy_not_found");
  const grant = app.db.sqlite.prepare("SELECT policy_id FROM __scanlatch_grants WHERE origin = ? AND device_id = ?").get(ORIGIN, member.deviceId);
  assert.equal(grant.policy_id, "p1");
});

test("adminSessionRevoke ignores expired sessions and does not duplicate audit on repeated revoke", async () => {
  const app = setup();
  const adminCookie = sessionCookie(await loginAdmin(app));
  const now = Date.now();
  app.db.sqlite.prepare(
    `INSERT INTO __scanlatch_sessions
      (origin, session_id, role, actor_id, grant_version, admin_keys_hash, expires_at, revoked_at, created_at, client_ip, client_ua, last_seen_at)
     VALUES (?, 'expired-admin-session', 'admin', ?, 0, 'h', ?, NULL, ?, '1.1.1.1', 'UA', NULL)`,
  ).run(ORIGIN, admin.kid, now - 1_000, now - 5_000);

  const first = await revokeSession(app, { target_actor_id: admin.kid }, admin.kid, "actor");
  assert.equal(first.status, 200);
  assert.equal((await first.json()).revoked, 1);
  assert.equal(
    app.db.sqlite.prepare("SELECT revoked_at FROM __scanlatch_sessions WHERE origin = ? AND session_id = 'expired-admin-session'").get(ORIGIN).revoked_at,
    null,
    "an already-expired session is not counted as revoked",
  );
  const auditCount = () => app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ? AND event_type = 'session_revoked'",
  ).get(ORIGIN).c;
  assert.equal(Number(auditCount()), 1);
  const again = await revokeSession(app, { target_actor_id: admin.kid }, admin.kid, "actor");
  assert.equal(again.status, 404);
  assert.equal(Number(auditCount()), 1, "second zero-change revoke adds no audit row");
  assert.equal((await getApp(app, "/x", adminCookie)).status, 401);
});

test("same-millisecond writes: changes()=1 records one session_revoked and no false grant_decided audit", async (t) => {
  const app = setup();
  void sessionCookie(await loginAdmin(app));
  const fixed = Date.now() + 1_000;
  const realNow = Date.now;
  Date.now = () => fixed;
  t.after(() => { Date.now = realNow; });
  __setNowProviderForTests(() => fixed);

  const [a, b] = await Promise.all([
    revokeSession(app, { target_actor_id: admin.kid }, admin.kid, "actor"),
    revokeSession(app, { target_actor_id: admin.kid }, admin.kid, "actor"),
  ]);
  assert.deepEqual([a.status, b.status].sort((x, y) => x - y), [200, 404]);
  const countAudit = (type, targetId) => Number(app.db.sqlite.prepare(
    "SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ? AND event_type = ? AND target_id = ?",
  ).get(ORIGIN, type, targetId).c);
  assert.equal(countAudit("session_revoked", admin.kid), 1, "same-ms concurrent revoke records one audit");

  await upsertPolicy(app, { policy_id: "p1", name: "P1", allow_paths: ["/a"], deny_paths: [], methods: ["*"] });
  await upsertPolicy(app, { policy_id: "p2", name: "P2", allow_paths: ["/b"], deny_paths: [], methods: ["*"] });
  const member = await createKeyIdentity(null);
  await enrollMember(app, member, "p1");

  const grantPolicy = (policyId) => adminAction(app, {
    apiPath: "/__scanlatch/admin/grant/policy",
    action: "admin_grant_policy",
    extraBody: { target_device_id: member.deviceId, policy_id: policyId },
    payloadFields: { targetDeviceId: member.deviceId, decision: "policy" },
  });

  assert.equal((await grantPolicy("p2")).status, 200);
  const afterSuccess = countAudit("grant_decided", member.deviceId);
  assert.equal(afterSuccess, 2, "approve + template switch each audit once");

  // p1 is deleted just before the guarded batch executes: the UPDATE writes
  // 0 rows although the grant's updated_at still equals `fixed`.
  armPolicyDeleteBeforeBatch(app, "p1");
  const zero = await grantPolicy("p1");
  assert.equal(zero.status, 404);
  assert.equal(
    countAudit("grant_decided", member.deviceId),
    afterSuccess,
    "a zero-row same-ms write adds no grant_decided audit",
  );

  __setNowProviderForTests(null);
});

test("same-millisecond concurrent admin_decide/adminRevoke: the losing 409 has no grant, audit or session side effects", async (t) => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member)).status, 200);

  const fixed = Date.now() + 5_000;
  const realNow = Date.now;
  Date.now = () => fixed;
  t.after(() => { Date.now = realNow; });

  const [da, db] = await Promise.all([
    decide(app, member.deviceId, "approve"),
    decide(app, member.deviceId, "approve"),
  ]);
  assert.deepEqual([da.status, db.status].sort((x, y) => x - y), [200, 409], "exactly one same-ms approve wins");
  const grant = app.db.sqlite.prepare(
    "SELECT status, grant_version FROM __scanlatch_grants WHERE origin = ? AND device_id = ?",
  ).get(ORIGIN, member.deviceId);
  assert.equal(grant.status, "active");
  assert.equal(Number(grant.grant_version), 1, "the losing approve does not bump grant_version again");
  assert.equal(
    Number(app.db.sqlite.prepare(
      "SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ? AND event_type = 'grant_decided' AND target_id = ?",
    ).get(ORIGIN, member.deviceId).c),
    1,
    "the losing approve adds no grant_decided audit",
  );

  const revoke = () => adminAction(app, {
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    extraBody: { target_device_id: member.deviceId, decision: "revoke" },
    payloadFields: { targetDeviceId: member.deviceId, decision: "revoke", grantExpMs: "" },
  });
  const [ra, rb] = await Promise.all([revoke(), revoke()]);
  assert.deepEqual([ra.status, rb.status].sort((x, y) => x - y), [200, 409], "exactly one same-ms revoke wins");
  const revoked = app.db.sqlite.prepare(
    "SELECT status, grant_version FROM __scanlatch_grants WHERE origin = ? AND device_id = ?",
  ).get(ORIGIN, member.deviceId);
  assert.equal(revoked.status, "revoked");
  assert.equal(Number(revoked.grant_version), 2, "the losing revoke does not bump grant_version again");
  assert.equal(
    Number(app.db.sqlite.prepare(
      "SELECT COUNT(*) AS c FROM __scanlatch_audit WHERE origin = ? AND event_type = 'session_revoked' AND target_id = ?",
    ).get(ORIGIN, member.deviceId).c),
    1,
    "the losing revoke adds no session_revoked audit",
  );
});

test("verified admin 404 paths consume the nonce: retry of the same signed request is replay_detected", async () => {
  const app = setup();
  const renewExp = Date.now() + 3_600_000;
  const cases = [
    {
      name: "policy delete missing",
      apiPath: "/__scanlatch/admin/policy/delete",
      action: "admin_policy_delete",
      extraBody: { policy_id: "ghost-policy" },
      payloadFields: { targetDeviceId: "ghost-policy" },
      expected: "policy_not_found",
    },
    {
      name: "grant policy missing grant",
      apiPath: "/__scanlatch/admin/grant/policy",
      action: "admin_grant_policy",
      extraBody: { target_device_id: "ghost-device-1" },
      payloadFields: { targetDeviceId: "ghost-device-1", decision: "policy" },
      expected: "grant_not_found",
    },
    {
      name: "admin decide missing template",
      apiPath: "/__scanlatch/admin/decide",
      action: "admin_decide",
      extraBody: { target_device_id: "ghost-device-1", decision: "approve", policy_id: "ghost-policy" },
      payloadFields: { targetDeviceId: "ghost-device-1", decision: "approve", grantExpMs: "" },
      expected: "policy_not_found",
    },
    {
      name: "session revoke unknown handle",
      apiPath: "/__scanlatch/admin/session/revoke",
      action: "admin_session_revoke",
      extraBody: { session_handle: "0123456789abcdef" },
      payloadFields: { targetDeviceId: "0123456789abcdef", decision: "session" },
      expected: "session_not_found",
    },
    {
      name: "admin revoke missing grant",
      apiPath: "/__scanlatch/admin/revoke",
      action: "admin_revoke",
      extraBody: { target_device_id: "ghost-device-1", decision: "revoke" },
      payloadFields: { targetDeviceId: "ghost-device-1", decision: "revoke", grantExpMs: "" },
      expected: "grant_not_found",
    },
    {
      name: "admin renew missing grant",
      apiPath: "/__scanlatch/admin/revoke",
      action: "admin_revoke",
      extraBody: { target_device_id: "ghost-device-1", decision: "renew", grant_exp_ms: renewExp },
      payloadFields: { targetDeviceId: "ghost-device-1", decision: "renew", grantExpMs: String(renewExp) },
      expected: "grant_not_found",
    },
  ];
  for (const c of cases) {
    const built = await buildSignedRequest({
      apiPath: c.apiPath,
      action: c.action,
      actorId: admin.kid,
      privateKey: admin.privateKey,
      extraBody: c.extraBody,
      payloadFields: c.payloadFields,
    });
    const first = await app.fetch(built.request.clone(), app.env, app.ctx);
    assert.equal(first.status, 404, c.name);
    assert.equal((await first.json()).error, c.expected, c.name);
    const replay = await app.fetch(built.request, app.env, app.ctx);
    assert.equal(replay.status, 401, `${c.name}: nonce must be consumed by the 404`);
    assert.equal((await replay.json()).error, "replay_detected", c.name);
  }
});

test("admin revoke: a verified 409 grant_not_active also burns the nonce (revoke and renew replay_detected)", async () => {
  const app = setup();
  const member = await createKeyIdentity(null);
  assert.equal((await applyMember(app, member)).status, 200);
  assert.equal((await decide(app, member.deviceId, "approve")).status, 200);
  const firstRevoke = await adminAction(app, {
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    extraBody: { target_device_id: member.deviceId, decision: "revoke" },
    payloadFields: { targetDeviceId: member.deviceId, decision: "revoke", grantExpMs: "" },
  });
  assert.equal(firstRevoke.status, 200);

  // The grant is revoked now: another revoke is 409 grant_not_active ...
  const conflict = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { target_device_id: member.deviceId, decision: "revoke" },
    payloadFields: { targetDeviceId: member.deviceId, decision: "revoke", grantExpMs: "" },
  });
  const conflictRes = await app.fetch(conflict.request.clone(), app.env, app.ctx);
  assert.equal(conflictRes.status, 409);
  assert.equal((await conflictRes.json()).error, "grant_not_active");
  // ... and its nonce was consumed by the batch before the 409 was classified.
  const conflictReplay = await app.fetch(conflict.request, app.env, app.ctx);
  assert.equal(conflictReplay.status, 401);
  assert.equal((await conflictReplay.json()).error, "replay_detected");

  // Same for a renew attempt on the still non-active grant.
  const renewExp = Date.now() + 3_600_000;
  const renew = await buildSignedRequest({
    apiPath: "/__scanlatch/admin/revoke",
    action: "admin_revoke",
    actorId: admin.kid,
    privateKey: admin.privateKey,
    extraBody: { target_device_id: member.deviceId, decision: "renew", grant_exp_ms: renewExp },
    payloadFields: { targetDeviceId: member.deviceId, decision: "renew", grantExpMs: String(renewExp) },
  });
  const renewRes = await app.fetch(renew.request.clone(), app.env, app.ctx);
  assert.equal(renewRes.status, 409);
  assert.equal((await renewRes.json()).error, "grant_not_active");
  const renewReplay = await app.fetch(renew.request, app.env, app.ctx);
  assert.equal(renewReplay.status, 401);
  assert.equal((await renewReplay.json()).error, "replay_detected");
});

test("acceptsHtml honours q weights: text/html must be acceptable and not rank below application/json", () => {
  assert.equal(acceptsHtml("text/html"), true);
  assert.equal(acceptsHtml("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"), true);
  assert.equal(acceptsHtml("text/html;q=0.9, application/json;q=0.8"), true);
  assert.equal(acceptsHtml("text/html;q=0.8, application/json;q=0.8"), true);
  assert.equal(acceptsHtml("text/html;q=0.5, application/json;q=0.9"), false);
  assert.equal(acceptsHtml("application/json, text/html;q=0.1"), false);
  assert.equal(acceptsHtml("application/json"), false);
  assert.equal(acceptsHtml("text/html;q=0"), false);
  assert.equal(acceptsHtml("text/html;q=0.000"), false);
  assert.equal(acceptsHtml("text/html;q=not-a-number"), false);
  assert.equal(acceptsHtml("text/html;q=1.5"), false);
  assert.equal(acceptsHtml(undefined), false);
});
