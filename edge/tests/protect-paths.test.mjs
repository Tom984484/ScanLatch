import test from "node:test";
import assert from "node:assert/strict";
import { MockD1 } from "./helpers/mock-d1.mjs";
import {
  ORIGIN,
  createKeyIdentity,
  loadSchema,
  makeCtx,
  makeEnv,
  requestHeaders,
  resetTestState,
} from "./helpers/test-helpers.mjs";
import { withScanLatch } from "../src/index.js";
import { matchesProtectPath, parseProtectPaths, ProtectPathsError, validatePath } from "../src/origin.js";

const admin = await createKeyIdentity("admin-protect");
const schema = loadSchema();

function setup(overrides = {}) {
  resetTestState();
  const db = new MockD1();
  db.exec(schema);
  const captured = [];
  const handler = async (request) => {
    captured.push({ url: request.url, method: request.method, headers: Object.fromEntries(request.headers.entries()) });
    return new Response("UPSTREAM_OK", {
      status: 200,
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=60" },
    });
  };
  const env = makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "single",
    ...overrides,
  });
  const { ctx } = makeCtx();
  const app = { env, ctx, db, captured, fetch: withScanLatch(handler) };
  return app;
}

function request(app, path, { method = "GET", headers = {}, body } = {}) {
  return app.fetch(
    new Request(`${ORIGIN}${path}`, {
      method,
      headers: requestHeaders({ Accept: "text/html", ...headers }),
      ...(body === undefined ? {} : { body }),
    }),
    app.env,
    app.ctx,
  );
}

/* --------------------------- matching primitives -------------------------- */

test("matchesProtectPath: segment-exact prefixes, root matches all, null = whole site", () => {
  assert.equal(matchesProtectPath("/anything", null), true, "unset = protect the whole site");
  assert.equal(matchesProtectPath("/", ["/"]), true);
  assert.equal(matchesProtectPath("/admin/users", ["/"]), true);

  assert.equal(matchesProtectPath("/admin", ["/admin"]), true);
  assert.equal(matchesProtectPath("/admin/", ["/admin"]), true);
  assert.equal(matchesProtectPath("/admin/users", ["/admin"]), true);
  assert.equal(matchesProtectPath("/admin/users/42/edit", ["/admin"]), true);

  assert.equal(matchesProtectPath("/administrator", ["/admin"]), false, "must never match /administrator");
  assert.equal(matchesProtectPath("/administrator/settings", ["/admin"]), false);
  assert.equal(matchesProtectPath("/admin-panel", ["/admin"]), false);
  assert.equal(matchesProtectPath("/", ["/admin"]), false);
  assert.equal(matchesProtectPath("/public", ["/admin", "/api/admin"]), false);

  assert.equal(matchesProtectPath("/api/admin/keys", ["/admin", "/api/admin"]), true);
  assert.equal(matchesProtectPath("/api", ["/admin", "/api/admin"]), false);
  assert.equal(matchesProtectPath("/api/administrator", ["/admin", "/api/admin"]), false);

  assert.equal(matchesProtectPath("/admin", []), false, "an empty list protects nothing");
  assert.equal(matchesProtectPath("admin", ["/admin"]), false, "non-canonical paths never match");
});

test("matchesProtectPath: percent-encoded and upper-cased paths are still protected", () => {
  // Raw OR single-decoded form hitting a prefix marks the request protected.
  assert.equal(matchesProtectPath("/%61dmin", ["/admin"]), true);
  assert.equal(matchesProtectPath("/%61dmin/users", ["/admin"]), true);
  assert.equal(matchesProtectPath("/%61%64%6d%69%6e", ["/admin"]), true);
  assert.equal(matchesProtectPath("/ADMIN", ["/admin"]), true);
  assert.equal(matchesProtectPath("/Admin/panel", ["/admin"]), true);
  assert.equal(matchesProtectPath("/ADMIN/users", ["/Admin"]), true, "prefix casing is normalised too");

  // Still segment-exact after decoding: these must NOT become protected.
  assert.equal(matchesProtectPath("/%61dministrator", ["/admin"]), false);
  assert.equal(matchesProtectPath("/ADMINISTRATOR", ["/admin"]), false);
  assert.equal(matchesProtectPath("/%61dmin-panel", ["/admin"]), false);

  // Double encoding never reaches the matcher: validatePath rejects "%25".
  assert.equal(validatePath("/admin%252fusers"), null);
  assert.equal(validatePath("/%2561dmin"), null);
  assert.equal(validatePath("/a%25b"), null);
  assert.equal(validatePath("/%61dmin"), "/%61dmin", "single-encoded paths stay valid (and are matched above)");
});

test("parseProtectPaths: null when unset, trims trailing slashes, strict Fail-Closed on bad entries", () => {
  assert.equal(parseProtectPaths(undefined), null);
  assert.equal(parseProtectPaths(null), null);
  assert.equal(parseProtectPaths(""), null);
  assert.equal(parseProtectPaths("   "), null);

  assert.deepEqual([...parseProtectPaths("/admin")], ["/admin"]);
  assert.deepEqual([...parseProtectPaths("/admin/")], ["/admin"]);
  assert.deepEqual([...parseProtectPaths(" /admin/ , /api/admin/ ") ], ["/admin", "/api/admin"]);
  assert.deepEqual([...parseProtectPaths("/")], ["/"]);
  assert.deepEqual([...parseProtectPaths("/admin,/admin,/admin/")], ["/admin"], "duplicates collapse");
  assert.deepEqual([...parseProtectPaths("/admin/panel")], ["/admin/panel"]);

  const bad = [
    "admin",
    "/admin?x=1",
    "/admin#frag",
    "/admin\\panel",
    "/a/../b",
    "/..",
    "/a..b",
    "/%2e%2e/x",
    "/%2fadmin",
    "/a\u0000b",
    "/a\u001fb",
    "/a//b",
    "/admin,",
    ",/admin",
    "/admin,,/api",
    " , ",
  ];
  for (const value of bad) {
    assert.throws(() => parseProtectPaths(value), (error) => error instanceof ProtectPathsError && error.code === "invalid_protect_paths", JSON.stringify(value));
  }
  assert.throws(() => parseProtectPaths(42), ProtectPathsError);
});

/* ------------------------------ default mode ------------------------------ */

test("unset SCANLATCH_PROTECT_PATHS keeps full-site gating (backwards compatible)", async () => {
  const app = setup();
  for (const path of ["/", "/admin", "/admin/users", "/public/logo.png"]) {
    const res = await request(app, path);
    assert.equal(res.status, 200, path);
    const html = await res.text();
    assert.ok(html.includes("/__scanlatch/challenge"), `${path} is gated by the scanner page`);
    assert.equal(res.headers.get("cache-control"), "no-store");
  }
  assert.equal(app.captured.length, 0, "the upstream handler is never reached while gated");
});

test("SCANLATCH_PROTECT_PATHS=/admin: only /admin and /admin/... are gated, /administrator is not", async () => {
  const app = setup({ SCANLATCH_PROTECT_PATHS: "/admin" });

  // Unprotected: forwarded directly to the business handler.
  const home = await request(app, "/");
  assert.equal(home.status, 200);
  assert.equal(await home.text(), "UPSTREAM_OK");
  assert.equal(home.headers.get("cache-control"), "public, max-age=60", "no Cache-Control rewrite on bypassed paths");
  assert.equal(app.captured.length, 1);

  // /administrator must NOT be gated by the /admin prefix.
  const administrator = await request(app, "/administrator", {
    headers: {
      "X-ScanLatch-Role": "admin",
      "X-ScanLatch-Actor-Id": "forged",
      "X-ScanLatch-Grant-Exp": "999",
      "x-scanlatch-extra": "forged",
    },
  });
  assert.equal(administrator.status, 200);
  assert.equal(await administrator.text(), "UPSTREAM_OK");
  assert.equal(app.captured.length, 2);
  const seenHeaders = app.captured[1].headers;
  for (const key of Object.keys(seenHeaders)) {
    assert.ok(!key.startsWith("x-scanlatch-"), `forged ${key} header must be stripped`);
  }
  assert.equal(administrator.headers.get("cache-control"), "public, max-age=60");

  // Protected prefixes: /admin and /admin/users both get the scanner page.
  for (const path of ["/admin", "/admin/users"]) {
    const res = await request(app, path);
    assert.equal(res.status, 200, path);
    const html = await res.text();
    assert.ok(html.includes("/__scanlatch/challenge"), `${path} must be gated`);
    assert.equal(res.headers.get("cache-control"), "no-store");
  }
  assert.equal(app.captured.length, 2, "gated requests never reach the upstream handler");

  // Protected path, non-HTML => auth_required instead of the scanner page.
  const api = await request(app, "/admin/api/users", { headers: { Accept: "application/json" } });
  assert.equal(api.status, 401);
  assert.equal((await api.json()).error, "auth_required");
});

test("POST to an unprotected path is forwarded with forged identity headers stripped", async () => {
  const app = setup({ SCANLATCH_PROTECT_PATHS: "/admin,/api/admin" });
  const res = await request(app, "/webhook/stripe", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-ScanLatch-Role": "admin",
      "X-ScanLatch-Actor-Id": "admin-kid",
      "X-ScanLatch-Grant-Exp": "123",
    },
    body: "{\"ok\":true}",
  });
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "UPSTREAM_OK");
  assert.equal(app.captured.length, 1);
  const headers = app.captured[0].headers;
  for (const key of Object.keys(headers)) {
    assert.ok(!key.startsWith("x-scanlatch-"), `forged ${key} header must be stripped`);
  }
  assert.equal(headers["content-type"], "application/json");

  const apiAdmin = await request(app, "/api/admin/keys", { headers: { Accept: "application/json" } });
  assert.equal(apiAdmin.status, 401, "/api/admin/... stays gated");
  assert.equal((await apiAdmin.json()).error, "auth_required");
});

test("/__scanlatch/* is always handled by the gate, even when only /admin is protected", async () => {
  const app = setup({ SCANLATCH_PROTECT_PATHS: "/admin" });
  const login = await request(app, "/__scanlatch/login");
  assert.equal(login.status, 200);
  assert.match(login.headers.get("content-type"), /^text\/html/);
  assert.ok((await login.text()).includes("ScanLatch"));

  const probe = await request(app, "/__scanlatch/probe", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json", Origin: ORIGIN },
    body: "{}",
  });
  assert.equal(probe.status, 400, "the gate answers (not the upstream handler)");
  assert.equal(app.captured.length, 0);
});

test("protected paths keep the SCANLATCH_PUBLIC_PATHS whitelist and session gating", async () => {
  const app = setup({ SCANLATCH_PROTECT_PATHS: "/admin", SCANLATCH_PUBLIC_PATHS: "GET:/admin/open" });
  const open = await request(app, "/admin/open", {
    headers: { Accept: "application/json", "X-ScanLatch-Role": "admin", "X-ScanLatch-Actor-Id": "forged" },
  });
  assert.equal(open.status, 200);
  assert.equal(await open.text(), "UPSTREAM_OK");
  assert.equal(app.captured.length, 1);
  for (const key of Object.keys(app.captured[0].headers)) {
    assert.ok(!key.startsWith("x-scanlatch-"), "public whitelist still strips identity headers");
  }
  assert.equal(open.headers.get("cache-control"), "private, no-store");

  // Public whitelist is exact: /admin/other is still gated.
  const gated = await request(app, "/admin/other");
  assert.equal(gated.status, 200);
  assert.ok((await gated.text()).includes("/__scanlatch/challenge"));
});

test("SCANLATCH_PROTECT_PATHS=/admin is not bypassable via percent-encoding or letter case", async () => {
  const app = setup({ SCANLATCH_PROTECT_PATHS: "/admin" });

  for (const path of ["/%61dmin", "/%61dmin/users", "/ADMIN", "/Admin/panel"]) {
    // HTML navigation still gets the scanner page (gated).
    const page = await request(app, path);
    assert.equal(page.status, 200, `${path} must be gated by the scanner page`);
    assert.ok((await page.text()).includes("/__scanlatch/challenge"), `${path} must reach the scanner page`);

    // Non-HTML callers get auth_required instead of the upstream handler.
    const api = await request(app, path, { headers: { Accept: "application/json" } });
    assert.equal(api.status, 401, `${path} must be gated`);
    assert.equal((await api.json()).error, "auth_required");
  }
  assert.equal(app.captured.length, 0, "no encoded/cased variant may reach the upstream handler");

  // Double-encoded separators are rejected outright before any gating decision.
  for (const path of ["/admin%252fusers", "/%2561dmin", "/admin%252f%252e%252e%252fsecret"]) {
    const res = await request(app, path);
    assert.equal(res.status, 400, path);
    assert.equal((await res.json()).error, "invalid_path");
  }
  assert.equal(app.captured.length, 0);

  // The segment-exact rule still holds for the lookalike path.
  const lookalike = await request(app, "/administrator");
  assert.equal(lookalike.status, 200);
  assert.equal(await lookalike.text(), "UPSTREAM_OK");
  assert.equal(app.captured.length, 1);
});

test("a percent-encoded configured prefix still protects its decoded path", () => {
  // Both the literal prefix and its decoded form are compared.
  assert.equal(matchesProtectPath("/admin", ["/%61dmin"]), true);
  assert.equal(matchesProtectPath("/admin/users", ["/%61dmin"]), true);
  assert.equal(matchesProtectPath("/ADMIN/users", ["/%61dmin"]), true);
  assert.equal(matchesProtectPath("/%61dmin/users", ["/%61dmin"]), true);
  assert.equal(matchesProtectPath("/administrator", ["/%61dmin"]), false);
  assert.equal(matchesProtectPath("/adminpanel", ["/%61dmin"]), false);
});

test("SCANLATCH_PROTECT_PATHS=/%61dmin gates /admin and still lets /administrator through", async () => {
  const app = setup({ SCANLATCH_PROTECT_PATHS: "/%61dmin" });
  const gated = await request(app, "/admin/users");
  assert.equal(gated.status, 200);
  assert.ok((await gated.text()).includes("/__scanlatch/challenge"));
  const api = await request(app, "/admin", { headers: { Accept: "application/json" } });
  assert.equal(api.status, 401);
  assert.equal((await api.json()).error, "auth_required");
  assert.equal(app.captured.length, 0);

  const lookalike = await request(app, "/administrator");
  assert.equal(lookalike.status, 200);
  assert.equal(await lookalike.text(), "UPSTREAM_OK");
  assert.equal(app.captured.length, 1);
});

test("invalid SCANLATCH_PROTECT_PATHS fails closed with 503 invalid_protect_paths", async () => {
  const badValues = ["admin", "/admin?x=1", "/admin#f", "/a\\b", "/a/../b", "/%2e%2e/x", "/a\u0000b", "/a//b", "/admin,", ",/admin"];
  for (const value of badValues) {
    const app = setup({ SCANLATCH_PROTECT_PATHS: value });
    const res = await request(app, "/");
    assert.equal(res.status, 503, JSON.stringify(value));
    assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "invalid_protect_paths");
    assert.equal((await res.json()).error, "invalid_protect_paths");
    assert.equal(app.captured.length, 0);
  }
  // Unset / blank keeps the default whole-site behaviour instead of failing.
  for (const value of [undefined, "", "   "]) {
    const app = setup({ SCANLATCH_PROTECT_PATHS: value });
    const res = await request(app, "/");
    assert.equal(res.status, 200);
    assert.ok((await res.text()).includes("/__scanlatch/challenge"));
  }
});
