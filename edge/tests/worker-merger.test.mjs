import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";

import { createWorkerMerger, SNIPPET_BEGIN, SNIPPET_END, WRAP_BEGIN, WRAP_END } from "../../scripts/worker-merger-core.mjs";

const require = createRequire(import.meta.url);
const acorn = require("../../tools/vendor/acorn.cjs");
const merger = createWorkerMerger(acorn);
const REAL_SNIPPET = readFileSync(new URL("../dist/scanlatch-snippet.js", import.meta.url), "utf8");

const STUB_V1 = "const withScanLatch = (() => {\n  /* scanlatch-stub v1 */\n  return (target) => target;\n})();\n";
const STUB_V2 = STUB_V1.replace("v1", "v2");

const PARSE_OPTIONS = { ecmaVersion: "latest", sourceType: "module", locations: true, allowHashBang: true };

function parse(code) {
  return acorn.parse(code, PARSE_OPTIONS);
}

function defaultsOf(code) {
  return parse(code).body.filter((node) => node.type === "ExportDefaultDeclaration");
}

function countOf(code, needle) {
  let count = 0;
  let from = 0;
  while (true) {
    const index = code.indexOf(needle, from);
    if (index === -1) return count;
    count += 1;
    from = index + needle.length;
  }
}

function mergeOk(source, options = {}) {
  const result = merger.merge(source, { snippet: STUB_V1, ...options });
  assert.equal(result.ok, true, result.ok ? "" : `merge failed: ${result.error?.code} ${result.error?.message}`);
  return result;
}

test("analyze + merge: plain export default { async fetch() {} } round-trips and validates", () => {
  const source = [
    "export default {",
    "  async fetch(request, env, ctx) {",
    "    return new Response(\"ok\");",
    "  },",
    "  async scheduled(event, env, ctx) {},",
    "};",
  ].join("\n");

  const analysis = merger.analyze(source);
  assert.equal(analysis.status, "ready");
  assert.equal(analysis.form, "expression");

  const result = merger.merge(source, { snippet: REAL_SNIPPET });
  assert.equal(result.ok, true, result.error?.message);
  assert.equal(result.form, "expression");
  assert.equal(result.names.wrapper, "withScanLatch");
  assert.equal(result.names.upstream, "__scanlatch_upstream__");
  assert.equal(result.validation.ok, true);
  assert.equal(result.validation.exportDefaultCount, 1);

  // exactly one default export, wrapped around the temporary binding
  const defaults = defaultsOf(result.code);
  assert.equal(defaults.length, 1);
  assert.equal(defaults[0].declaration.type, "CallExpression");
  assert.equal(defaults[0].declaration.callee.name, "withScanLatch");
  assert.equal(defaults[0].declaration.arguments[0].name, "__scanlatch_upstream__");
  assert.ok(result.code.includes("const __scanlatch_upstream__ = {"));
  assert.ok(result.code.includes("async scheduled(event, env, ctx) {}"));
  assert.equal(countOf(result.code, SNIPPET_BEGIN), 1);
  assert.equal(countOf(result.code, SNIPPET_END), 1);
  assert.equal(countOf(result.code, WRAP_BEGIN), 1);
  assert.equal(countOf(result.code, WRAP_END), 1);

  // injected layout guards every fragment with "\n;"
  assert.ok(result.code.includes(`\n;${SNIPPET_BEGIN}\n`));
  assert.ok(result.code.includes(`\n;${WRAP_BEGIN}\n`));

  // byte-exact restore and full idempotency
  assert.equal(merger.strip(result.code).code, source);
  assert.equal(merger.merge(result.code, { snippet: REAL_SNIPPET }).code, result.code);
  assert.equal(merger.analyze(result.code).status, "merged");
});

test("real snippet: merged module imports and exposes a wrapped fetch without nesting", async () => {
  const source = [
    "export default {",
    "  async fetch(request, env, ctx) {",
    "    return new Response(\"host-ok\");",
    "  },",
    "  async scheduled(event, env, ctx) {",
    "    return \"scheduled-ok\";",
    "  },",
    "};",
  ].join("\n");

  const result = merger.merge(source, { snippet: REAL_SNIPPET });
  assert.equal(result.ok, true, result.error?.message);
  assert.equal(countOf(result.code, "\nconst withScanLatch = (() => {\n"), 1);
  assert.equal(countOf(result.code, "\nexport default withScanLatch("), 1);

  const url = `data:text/javascript;base64,${Buffer.from(result.code, "utf8").toString("base64")}`;
  const mod = await import(url);
  assert.equal(typeof mod.default.fetch, "function");
  assert.equal(mod.default.fetch.name, "scanlatchFetch");
  assert.equal(typeof mod.default.scheduled, "function");
  await mod.default.scheduled();
  assert.equal(mod.default.scheduled.name, "scheduled");
});

test("top insertion lands after the last import and keeps the module valid", () => {
  const source = [
    "import { Hono } from \"hono\";",
    "import { cache } from \"hono/cache\";",
    "",
    "const app = new Hono();",
    "app.get(\"/\", (c) => c.text(\"hello\"));",
    "",
    "export default { fetch: app.fetch };",
    "",
  ].join("\n");

  const result = merger.merge(source, { snippet: STUB_V1, position: "top" });
  assert.equal(result.ok, true, result.error?.message);
  assert.equal(result.position, "top");

  const importEnd = source.indexOf("import { cache }");
  const snippetAt = result.code.indexOf(SNIPPET_BEGIN);
  const bodyAt = result.code.indexOf("const app = new Hono();");
  assert.ok(snippetAt > importEnd, "snippet must come after imports");
  assert.ok(snippetAt < bodyAt, "snippet must come before the body");
  assert.ok(result.code.startsWith("import { Hono } from \"hono\";\nimport { cache } from \"hono/cache\";"));
  assert.equal(defaultsOf(result.code).length, 1);
  assert.equal(merger.strip(result.code).code, source);
  assert.equal(merger.analyze(result.code).status, "merged");
  assert.equal(merger.analyze(result.code).merged.position, "top");

  // position is switchable on an already merged file
  const moved = merger.merge(result.code, { snippet: STUB_V1, position: "bottom" });
  assert.equal(moved.ok, true);
  assert.equal(moved.code, merger.merge(source, { snippet: STUB_V1, position: "bottom" }).code);
  assert.equal(merger.strip(moved.code).code, source);
});

test("bottom insertion keeps every original line number unchanged and guards ASI", () => {
  const source = "const a = 1;\nconst b = 2;\nexport default { fetch() { return new Response(String(a + b)); } }";
  const result = mergeOk(source);
  const linesBeforeSnippet = result.code.slice(0, result.code.indexOf(SNIPPET_BEGIN)).split("\n");
  assert.ok(linesBeforeSnippet.length >= source.split("\n").length);
  assert.equal(result.code.split("\n").slice(0, source.split("\n").length).length, source.split("\n").length);
  assert.ok(result.code.includes("\n;"), "guards present");
  assert.equal(merger.strip(result.code).code, source);
});

test("minified one-line worker without trailing semicolon merges cleanly", () => {
  const source = "const a=1;export default{fetch:async r=>new Response(\"ok\"+a)}";
  const result = mergeOk(source);
  assert.equal(result.ok, true);
  assert.equal(defaultsOf(result.code).length, 1);
  assert.ok(result.code.includes("const __scanlatch_upstream__ ={fetch:async r=>new Response(\"ok\"+a)}"));
  assert.ok(result.code.includes("\n;"));
  assert.equal(merger.strip(result.code).code, source);

  // also parses without the trailing guard when the export is at EOF with no newline
  const noSemi = "export default {fetch(){return new Response(\"x\")}}";
  const second = mergeOk(noSemi);
  assert.equal(defaultsOf(second.code).length, 1);
  assert.equal(merger.strip(second.code).code, noSemi);
});

test("javascript-obfuscator style output: fake export default strings and _0x identifiers survive untouched", () => {
  const source = [
    "var _0x1a2b = [\"export default {fetch(){}}\", \"export default 1\"];",
    "function _0x3c4d(_0x5, _0x6) { return _0x5 + _0x6; }",
    "var _0x7e8f = _0x1a2b[0];",
    "var _0x9a0b = { fetch: async function (request, env, ctx) { return new Response(_0x3c4d(_0x7e8f, \"!\")); } };",
    "export default _0x9a0b;",
  ].join("\n");

  const analysis = merger.analyze(source);
  assert.equal(analysis.status, "ready");
  assert.equal(analysis.obfuscated, true);
  assert.equal(analysis.form, "expression");

  const result = mergeOk(source);
  assert.equal(defaultsOf(result.code).length, 1);
  // the decoy strings and the identifier are byte-identical after merging
  assert.ok(result.code.includes("\"export default {fetch(){}}\""));
  assert.ok(result.code.includes("var _0x9a0b = { fetch: async function (request, env, ctx)"));
  assert.ok(result.code.includes("const __scanlatch_upstream__ = _0x9a0b;"));
  assert.ok(result.code.includes("export default withScanLatch(__scanlatch_upstream__);"));
  assert.equal(merger.strip(result.code).code, source);
  assert.equal(merger.merge(result.code, { snippet: STUB_V1 }).code, result.code);
});

test("export { a, _0x1 as default, b }: named exports stay, only the default specifier is removed", () => {
  const source = [
    "function a() { return 1; }",
    "const _0x1 = { fetch() { return new Response(\"ok\"); } };",
    "function b() { return 2; }",
    "export { a, _0x1 as default, b };",
  ].join("\n");

  const result = mergeOk(source);
  const ast = parse(result.code);
  const named = ast.body
    .filter((node) => node.type === "ExportNamedDeclaration")
    .flatMap((node) => node.specifiers.map((spec) => spec.exported.name));
  assert.deepEqual(named.sort(), ["a", "b"]);
  assert.equal(defaultsOf(result.code).length, 1);
  assert.ok(result.code.includes("export { a, b };"));
  assert.ok(result.code.includes("export default withScanLatch(_0x1);"));
  assert.equal(merger.strip(result.code).code, source);
  assert.equal(merger.merge(result.code, { snippet: STUB_V1 }).code, result.code);

  // default specifier as the only specifier
  const solo = "const app = { fetch() { return new Response(\"x\"); } };\nexport { app as default };";
  const soloResult = mergeOk(solo);
  assert.ok(soloResult.code.startsWith("const app = { fetch() { return new Response(\"x\"); } };\nexport {};"));
  assert.equal(defaultsOf(soloResult.code).length, 1);
  assert.equal(merger.strip(soloResult.code).code, solo);
});

test("export default function foo() keeps the declaration (hoisting) and wraps by name", () => {
  const source = [
    "export default async function foo(request, env, ctx) {",
    "  if (request.headers.get(\"x-loop\")) return foo(request, env, ctx);",
    "  return new Response(\"ok\");",
    "}",
  ].join("\n");

  const result = mergeOk(source);
  assert.equal(result.form, "function");
  assert.equal(defaultsOf(result.code).length, 1);
  assert.ok(result.code.startsWith("async function foo(request, env, ctx) {"));
  assert.ok(result.code.includes("export default withScanLatch(foo);"));
  assert.equal(countOf(result.code, "export default "), 1, "only the wrapper export remains");
  assert.equal(merger.strip(result.code).code, source);

  // anonymous default function expression is still treated as an expression
  const anon = "export default async function (request, env, ctx) { return new Response(\"anon\"); }";
  const anonResult = mergeOk(anon);
  assert.equal(anonResult.form, "expression");
  assert.ok(anonResult.code.includes("const __scanlatch_upstream__ = async function (request, env, ctx)"));
  assert.equal(merger.strip(anonResult.code).code, anon);
});

test("anonymous export default function gets a trailing semicolon so ASI never eats the next statement", () => {
  // Without the ";" this becomes const x = function(){}<newline>(function(){})()
  // i.e. an immediate call of the worker entry instead of a separate statement.
  const iifeNext = "export default async function (request) { return new Response(\"a\"); }\n(function(){})();";
  const merged = mergeOk(iifeNext);
  assert.equal(merged.form, "expression");
  assert.ok(
    merged.code.includes("const __scanlatch_upstream__ = async function (request) { return new Response(\"a\"); };"),
    "the const binding is terminated by an explicit semicolon",
  );
  const body = parse(merged.code).body;
  const binding = body.find(
    (node) => node.type === "VariableDeclaration" &&
      node.declarations.some((item) => item.id.type === "Identifier" && item.id.name === "__scanlatch_upstream__"),
  );
  assert.ok(binding, "temporary binding exists");
  assert.equal(binding.declarations[0].init.type, "FunctionExpression");
  const afterBinding = body[body.indexOf(binding) + 1];
  assert.equal(afterBinding.type, "ExpressionStatement", "the following IIFE stays a separate statement");
  assert.equal(
    afterBinding.expression.type,
    "CallExpression",
    "the IIFE is not glued into the function initializer",
  );
  assert.equal(defaultsOf(merged.code).length, 1);
  assert.equal(merger.strip(merged.code).code, iifeNext);
  assert.equal(merger.merge(merged.code, { snippet: STUB_V1 }).code, merged.code);

  // An array literal after the default export is just as dangerous for ASI.
  const arrayNext = "export default function () {}\n[1, 2].forEach(function () {});";
  const arrayMerged = mergeOk(arrayNext);
  assert.ok(arrayMerged.code.includes("const __scanlatch_upstream__ = function () {};\n[1, 2].forEach(function () {});"));
  assert.equal(merger.strip(arrayMerged.code).code, arrayNext);

  // Followed by `export const` the statement must stay valid / separate too.
  const exportConst = "export default function (request) { return new Response(\"b\"); }\nexport const CONFIG = 1;";
  const exportMerged = mergeOk(exportConst);
  assert.ok(
    exportMerged.code.includes(
      "const __scanlatch_upstream__ = function (request) { return new Response(\"b\"); };\nexport const CONFIG = 1;",
    ),
  );
  assert.equal(defaultsOf(exportMerged.code).length, 1);
  assert.equal(merger.strip(exportMerged.code).code, exportConst);

  // Same for top insertion (snippet placed before the rewritten binding).
  const topMerged = merger.merge(iifeNext, { snippet: STUB_V1, position: "top" });
  assert.equal(topMerged.ok, true);
  assert.ok(topMerged.code.includes("const __scanlatch_upstream__ = async function (request) { return new Response(\"a\"); };\n(function(){})();"));
  assert.equal(merger.strip(topMerged.code).code, iifeNext);
});

test("export { MyWorkerClass as default } is rejected exactly like export default class", () => {
  const source = [
    "class MyWorkerClass {",
    "  async fetch() { return new Response(\"x\"); }",
    "}",
    "export { MyWorkerClass as default };",
  ].join("\n");
  const analysis = merger.analyze(source);
  assert.equal(analysis.status, "blocked");
  assert.equal(analysis.code, "class_default_export");
  assert.match(analysis.message, /MyWorkerClass/);
  const merged = merger.merge(source, { snippet: STUB_V1 });
  assert.equal(merged.ok, false);
  assert.equal(merged.error.code, "class_default_export");

  // The class check only rejects classes: a plain object exported the same way still merges.
  const ok = "const app = { fetch() { return new Response(\"ok\"); } };\nexport { app as default };";
  assert.equal(mergeOk(ok).ok, true);
});

test("Windows CRLF files: merge, re-merge, strip and analyze stay byte-exact and idempotent", () => {
  const source = [
    "export default {",
    "  async fetch() {",
    "    return new Response(\"ok\");",
    "  },",
    "};",
    "",
  ].join("\r\n");
  assert.ok(source.includes("\r\n"));
  const merged = mergeOk(source);
  assert.ok(!/[^\r]\n/.test(merged.code), "merged CRLF output must not contain bare LF line endings");
  assert.ok(merged.code.includes(`\r\n;${SNIPPET_BEGIN}\r\n`), "snippet block uses CRLF guards");
  assert.ok(merged.code.includes(`\r\n;${WRAP_BEGIN}\r\n`), "wrap block uses CRLF guards");
  assert.equal(defaultsOf(merged.code).length, 1);
  assert.equal(merger.strip(merged.code).code, source, "strip restores the CRLF source byte-exactly");
  const again = merger.merge(merged.code, { snippet: STUB_V1 });
  assert.equal(again.ok, true);
  assert.equal(again.code, merged.code, "re-merging a CRLF merged file is byte-idempotent");
  assert.equal(merger.analyze(merged.code).status, "merged");
  assert.equal(merger.strip(source).changed, false);
  const upgraded = merger.merge(merged.code, { snippet: STUB_V2 });
  assert.equal(upgraded.ok, true);
  assert.ok(upgraded.code.includes("scanlatch-stub v2"));
  assert.ok(!upgraded.code.includes("scanlatch-stub v1"));
  assert.equal(merger.strip(upgraded.code).code, source);
});

test("a fresh merger instance re-analyzes and re-merges every merged form (no stale restored AST)", () => {
  const cases = {
    expression: "export default { async fetch() { return new Response(\"e\"); } };",
    "named function": "export default async function foo(request) { return new Response(\"f\"); }",
    "anonymous function": "export default async function (request) { return new Response(\"a\"); }",
    "export { x as default }": "const x = { fetch() { return new Response(\"x\"); } };\nexport { x as default };",
    crlf: "export default {\r\n  async fetch() { return new Response(\"c\"); },\r\n};\r\n",
  };
  for (const [name, source] of Object.entries(cases)) {
    const first = merger.merge(source, { snippet: STUB_V1 });
    assert.equal(first.ok, true, `${name}: initial merge failed: ${first.error?.message}`);
    // A brand-new instance has an empty AST cache, so stripInternal() must hand
    // back the AST of the RESTORED source (not the pre-restore rewrite).
    const fresh = createWorkerMerger(acorn);
    const analysis = fresh.analyze(first.code);
    assert.equal(analysis.status, "merged", `${name}: fresh analyze returned ${analysis.code}`);
    assert.equal(analysis.code, "merged");
    assert.equal(analysis.form, first.form);
    const again = fresh.merge(first.code, { snippet: STUB_V1 });
    assert.equal(again.ok, true, `${name}: fresh merge failed: ${again.error?.code} ${again.error?.message}`);
    assert.equal(again.code, first.code, `${name}: fresh re-merge must be byte-identical`);
    assert.equal(fresh.strip(first.code).code, source, `${name}: strip restores the source`);

    // merge() first on a fresh instance (no preceding analyze) too.
    const freshMergeOnly = createWorkerMerger(acorn).merge(first.code, { snippet: STUB_V1 });
    assert.equal(freshMergeOnly.ok, true, `${name}: merge-only fresh instance failed: ${freshMergeOnly.error?.code}`);
    assert.equal(freshMergeOnly.code, first.code);
  }
});

test("re-pasting a merged file is idempotent, upgrades in place and never nests withScanLatch", () => {
  const source = "const worker = { fetch() { return new Response(\"ok\"); } };\nexport default worker;";
  const once = merger.merge(source, { snippet: STUB_V1 });
  assert.equal(once.ok, true);

  const twice = merger.merge(once.code, { snippet: STUB_V1 });
  assert.equal(twice.code, once.code);
  assert.equal(twice.removedOld.snippet, 1);
  assert.equal(twice.removedOld.wrap, 1);
  assert.equal(twice.removedOld.position, "bottom");

  const upgraded = merger.merge(once.code, { snippet: STUB_V2 });
  const fresh = merger.merge(source, { snippet: STUB_V2 });
  assert.equal(upgraded.ok, true);
  assert.equal(upgraded.code, fresh.code);
  assert.ok(upgraded.code.includes("scanlatch-stub v2"));
  assert.ok(!upgraded.code.includes("scanlatch-stub v1"));
  assert.equal(countOf(upgraded.code, SNIPPET_BEGIN), 1);
  assert.equal(countOf(upgraded.code, "export default withScanLatch("), 1);
  assert.ok(!upgraded.code.includes("withScanLatch(withScanLatch"));

  const stripped = merger.strip(upgraded.code);
  assert.equal(stripped.ok, true);
  assert.equal(stripped.changed, true);
  assert.equal(stripped.removedSnippet, 1);
  assert.equal(stripped.removedWrap, 1);
  assert.equal(stripped.position, "bottom");
  assert.equal(stripped.code, source);
  assert.equal(merger.strip(source).changed, false);
});

test("conflicting top-level identifiers force suffixed internal names", () => {
  const source = [
    "const withScanLatch = 1;",
    "const __scanlatch_upstream__ = 2;",
    "export default { fetch() { return new Response(String(withScanLatch + __scanlatch_upstream__)); } };",
  ].join("\n");

  const result = mergeOk(source);
  assert.equal(result.names.wrapper, "withScanLatch_1");
  assert.equal(result.names.upstream, "__scanlatch_upstream_1__");
  assert.ok(result.code.includes("const withScanLatch_1 = (() => {"));
  assert.ok(result.code.includes("const __scanlatch_upstream_1__ = {"));
  assert.ok(result.code.includes("export default withScanLatch_1(__scanlatch_upstream_1__);"));
  assert.equal(defaultsOf(result.code).length, 1);
  assert.equal(merger.strip(result.code).code, source);
});

test("legacy Service Worker syntax and unsupported module shapes are blocked with clear messages", () => {
  const legacy = "addEventListener(\"fetch\", (event) => { event.respondWith(new Response(\"legacy\")); });";
  const legacyAnalysis = merger.analyze(legacy);
  assert.equal(legacyAnalysis.status, "blocked");
  assert.equal(legacyAnalysis.code, "legacy_service_worker");
  assert.match(legacyAnalysis.message, /addEventListener|Service Worker/);
  const legacyMerge = merger.merge(legacy, { snippet: STUB_V1 });
  assert.equal(legacyMerge.ok, false);
  assert.equal(legacyMerge.error.code, "legacy_service_worker");

  const workerEntrypoint = "import { WorkerEntrypoint } from \"cloudflare:workers\";\nexport default class extends WorkerEntrypoint {\n  async fetch() { return new Response(\"x\"); }\n}";
  const classAnalysis = merger.analyze(workerEntrypoint);
  assert.equal(classAnalysis.status, "blocked");
  assert.equal(classAnalysis.code, "class_default_export");
  assert.match(classAnalysis.message, /WorkerEntrypoint/);

  const reexport = "export { default } from \"./other-worker.js\";";
  const reexportAnalysis = merger.analyze(reexport);
  assert.equal(reexportAnalysis.status, "blocked");
  assert.equal(reexportAnalysis.code, "external_reexport");

  const relative = "import { helper } from \"./lib/helper.js\";\nexport default { fetch() { return helper(); } };";
  const relativeAnalysis = merger.analyze(relative);
  assert.equal(relativeAnalysis.status, "blocked");
  assert.equal(relativeAnalysis.code, "relative_import");
  assert.match(relativeAnalysis.message, /\.\/lib\/helper\.js/);

  const noDefault = "const x = 1; function helper() { return x; }";
  const noDefaultAnalysis = merger.analyze(noDefault);
  assert.equal(noDefaultAnalysis.status, "blocked");
  assert.equal(noDefaultAnalysis.code, "no_default_export");

  const commonjs = "module.exports = { fetch() { return new Response(\"cjs\"); } };";
  assert.equal(merger.analyze(commonjs).code, "commonjs_export");
});

test("syntax errors report an accurate line and column and never produce output", () => {
  const broken = "export default {\n  fetch() {\n    return new Response(\"oops\"\n  }\n};";
  const analysis = merger.analyze(broken);
  assert.equal(analysis.status, "blocked");
  assert.equal(analysis.code, "syntax_error");
  assert.ok(Number.isInteger(analysis.line) && analysis.line >= 1);
  assert.ok(Number.isInteger(analysis.column) && analysis.column >= 1);
  assert.match(analysis.message, /第 \d+ 行/);

  const result = merger.merge(broken, { snippet: STUB_V1 });
  assert.equal(result.ok, false);
  assert.equal(result.error.code, "syntax_error");
  assert.equal(result.code, undefined);

  // an empty submission is "empty", not an error
  assert.equal(merger.analyze("   \n").status, "empty");
});

test("merge reports concise change previews without embedding the whole snippet", () => {
  const source = "export default { async fetch() { return new Response(\"ok\"); } };";
  const result = merger.merge(source, { snippet: REAL_SNIPPET });
  assert.equal(result.ok, true);
  const keys = result.changes.map((change) => change.key);
  assert.deepEqual(keys, ["entry", "snippet", "wrap"]);
  for (const change of result.changes) {
    assert.ok(change.added.length < 800, "preview must stay short");
    assert.ok(change.removed.length < 800, "preview must stay short");
  }
  assert.ok(!result.changes.some((change) => change.added.includes("__m0 =")));
  assert.ok(result.output.bytes > result.input.bytes);
});
