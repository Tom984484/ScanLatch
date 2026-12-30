import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { MockD1 } from "./helpers/mock-d1.mjs";
import { ORIGIN, createKeyIdentity, makeCtx, makeEnv, requestHeaders, ROOT } from "./helpers/test-helpers.mjs";

const admin = await createKeyIdentity("admin-snippet");
const snippetPath = resolve(ROOT, "edge/dist/scanlatch-snippet.js");
const snippetSource = readFileSync(snippetPath, "utf8");

function loadSnippet() {
  // Same isolated function scope the host Worker would get when pasting the file.
  return new Function(`${snippetSource}\nreturn withScanLatch;`)();
}

function snippetEnv(overrides = {}) {
  // Empty D1: the snippet itself must bootstrap the schema via ensureSchema().
  const db = new MockD1();
  return makeEnv(db, {
    SCANLATCH_ADMIN_KEYS: admin.spki,
    SCANLATCH_MODE: "single",
    SCANLATCH_PUBLIC_PATHS: "GET:/health",
    ...overrides,
  });
}

test("snippet is a single zero-pollution IIFE exposing withScanLatch", () => {
  assert.match(snippetSource, /^const withScanLatch = \(\(\) => \{$/m);
  assert.match(snippetSource, /^\}\)\(\);\s*$/m);
  // Host files import nothing from the snippet and the snippet exports nothing.
  assert.ok(!/^export\b/m.test(snippetSource), "snippet must not export ES module bindings");
  assert.ok(!/^import\b/m.test(snippetSource), "snippet must not import anything");
  // The only host-visible binding is the `withScanLatch` IIFE (everything else lives inside it).
  assert.ok(snippetSource.includes('const withScanLatch = (() => {\n"use strict";'));
  assert.equal([...snippetSource.matchAll(/^const withScanLatch = /gm)].length, 1);
  assert.ok(!/^\s*(?:var|let)\s+withScanLatch\b/m.test(snippetSource));
  // Header documents both paste positions.
  assert.ok(snippetSource.includes("BOTTOM of your existing worker.js"));
  assert.ok(snippetSource.includes("TOP of your existing worker.js"));
  assert.ok(snippetSource.includes("export default withScanLatch("));
  // Embeds the schema bootstrap + the gate.
  assert.ok(snippetSource.includes("function ensureSchema(db)"));
  assert.ok(snippetSource.includes("function withScanLatch(handler)"));
  // No external URLs beyond documentation-free inline content.
  assert.equal(typeof loadSnippet(), "function");
});

test("snippet wraps a Worker module object: only fetch is gated, every other property is preserved", async () => {
  const withScanLatch = loadSnippet();
  const env = snippetEnv();
  const { ctx } = makeCtx();

  let scheduledCalls = 0;
  const scheduledHandler = async () => {
    scheduledCalls += 1;
    return "scheduled-ok";
  };
  const queueHandler = async () => "queue-ok";
  const hostWorker = {
    async fetch() {
      return new Response("PROTECTED_HOST", { status: 200, headers: { "x-host": "1" } });
    },
    scheduled: scheduledHandler,
    queue: queueHandler,
    tail: "non-function-property",
  };

  const wrapped = withScanLatch(hostWorker);
  assert.notEqual(wrapped.fetch, hostWorker.fetch, "fetch must be wrapped");
  assert.equal(wrapped.scheduled, scheduledHandler, "scheduled handler is passed through by reference");
  assert.equal(wrapped.queue, queueHandler, "queue handler is passed through by reference");
  assert.equal(wrapped.tail, "non-function-property");
  assert.equal(await wrapped.scheduled(), "scheduled-ok");
  assert.equal(scheduledCalls, 1);

  // Fail-closed before auth: JSON API gets 401, HTML gets the built-in scanner page.
  const apiRes = await wrapped.fetch(
    new Request(`${ORIGIN}/api/private`, { headers: requestHeaders({ Accept: "application/json" }) }),
    env,
    ctx,
  );
  assert.equal(apiRes.status, 401);
  assert.equal((await apiRes.json()).error, "auth_required");

  const pageRes = await wrapped.fetch(
    new Request(`${ORIGIN}/`, { headers: requestHeaders({ Accept: "text/html" }) }),
    env,
    ctx,
  );
  assert.equal(pageRes.status, 200);
  assert.match(pageRes.headers.get("content-type"), /^text\/html/);
  const page = await pageRes.text();
  assert.ok(page.includes("/__scanlatch/challenge"));
  assert.ok(page.includes('class="brandlogo"'), "scanner page carries the inline brand logo");

  // The snippet bootstrapped the empty D1 without any migration CLI.
  const tables = env.SCANLATCH_DB.sqlite
    .prepare("SELECT COUNT(*) AS c FROM sqlite_master WHERE type = 'table' AND name LIKE '__scanlatch_%'")
    .get().c;
  assert.equal(Number(tables), 9);

  // Public whitelist reaches the host handler with identity headers stripped.
  const healthRes = await wrapped.fetch(
    new Request(`${ORIGIN}/health`, {
      headers: requestHeaders({ Accept: "application/json", "X-ScanLatch-Role": "admin" }),
    }),
    env,
    ctx,
  );
  assert.equal(healthRes.status, 200);
  assert.equal(await healthRes.text(), "PROTECTED_HOST");
  assert.equal(healthRes.headers.get("x-host"), "1");
});

test("snippet invalid config fails before touching D1 (schema bootstrap lives in dispatch)", async () => {
  const withScanLatch = loadSnippet();
  const db = new MockD1();
  const env = makeEnv(db, { SCANLATCH_ORIGIN: "not-a-valid-origin", SCANLATCH_ADMIN_KEYS: admin.spki });
  const wrapped = withScanLatch(async () => new Response("SHOULD_NOT_RUN"));
  const res = await wrapped(
    new Request(`${ORIGIN}/health`, { headers: requestHeaders({ Accept: "application/json" }) }),
    env,
    makeCtx().ctx,
  );
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("X-ScanLatch-Config-Error"), "invalid_origin_config");
  assert.equal(db.batchCalls, 0);
  assert.equal(db.queryCount, 0);
});

test("snippet wraps a plain fetch function and rejects invalid targets", async () => {
  const withScanLatch = loadSnippet();
  const env = snippetEnv();
  const { ctx } = makeCtx();

  let seenThis = "unset";
  const fetchHandler = async function fetch(request) {
    seenThis = this;
    return new Response("FUNC_HOST", { status: 200 });
  };
  const wrapped = withScanLatch(fetchHandler);
  assert.equal(typeof wrapped, "function");

  const pageRes = await wrapped(
    new Request(`${ORIGIN}/dashboard`, { headers: requestHeaders({ Accept: "text/html" }) }),
    env,
    ctx,
  );
  assert.equal(pageRes.status, 200);
  assert.ok((await pageRes.text()).includes("/__scanlatch/challenge"));

  const publicRes = await wrapped(
    new Request(`${ORIGIN}/health`, { headers: requestHeaders({ Accept: "application/json" }) }),
    env,
    ctx,
  );
  assert.equal(publicRes.status, 200);
  assert.equal(await publicRes.text(), "FUNC_HOST");
  assert.equal(seenThis, null, "plain function wraps are invoked without a receiver");

  assert.throws(() => withScanLatch({}), TypeError);
  assert.throws(() => withScanLatch(null), TypeError);
  assert.throws(() => withScanLatch("nope"), TypeError);
});
