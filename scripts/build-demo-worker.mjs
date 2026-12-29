#!/usr/bin/env node
/**
 * ScanLatch edge bundler — zero external dependencies (Node built-ins only).
 *
 * Emits two single-file, paste-ready artifacts from the same bundling logic:
 *
 *   1. edge/dist/demo-worker.js
 *      Full demo Worker for the Cloudflare dashboard: ScanLatch gate + a small
 *      protected site (/health, /, /api/me, logout). Paste as the whole Worker.
 *
 *   2. edge/dist/scanlatch-snippet.js
 *      A zero-pollution IIFE `const withScanLatch = (() => { ... })();` that
 *      embeds the complete edge/src gate + ensureSchema(). Drop it at the top
 *      or bottom of any existing Worker and wrap the default export:
 *        - object export { fetch, scheduled, queue, ... } -> only fetch is wrapped,
 *          every other property/handler is preserved;
 *        - plain fetch function -> wrapped directly.
 *
 * All edge/src modules are ESM with relative imports and static `export`
 * declarations, so each module is wrapped in an IIFE and its imports are
 * rewired to the wrapped module objects. Deterministic: same sources -> same bytes.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const DEMO_ENTRY = resolve(ROOT, "edge/examples/demo/worker.js");
const GATE_ENTRY = resolve(ROOT, "edge/src/index.js");
const DEMO_OUT = resolve(ROOT, "edge/dist/demo-worker.js");
const SNIPPET_OUT = resolve(ROOT, "edge/dist/scanlatch-snippet.js");

const IMPORT_RE = /^import\s+([\s\S]*?)\s+from\s+["']([^"']+)["'];?[ \t]*$/gm;
const SIDE_EFFECT_IMPORT_RE = /^import\s+["']([^"']+)["'];?[ \t]*$/gm;
const EXPORT_DEFAULT_RE = /^export\s+default\s+/gm;
const EXPORT_DECL_RE = /^export\s+(async\s+function|function|class|const|let|var)\s+([A-Za-z_$][\w$]*)/gm;
const EXPORT_LIST_RE = /^export\s*\{([^}]*)\}\s*;?[ \t]*$/gm;
const LEFTOVER_RE = /^(?:import|export)\b/m;

function toPosix(path) {
  return path.split("\\").join("/");
}

function rel(file) {
  return toPosix(relative(ROOT, file));
}

function parseNamedList(clause) {
  return clause
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean)
    .map((item) => {
      const match = /^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/.exec(item);
      if (!match) throw new Error(`unsupported import/export specifier: ${item}`);
      return { imported: match[1], local: match[2] ?? match[1] };
    });
}

/** Returns [{ clause, specifier }] for every static import in the source. */
function findImports(source) {
  const imports = [];
  for (const match of source.matchAll(IMPORT_RE)) {
    imports.push({ clause: match[1].trim(), specifier: match[2] });
  }
  for (const match of source.matchAll(SIDE_EFFECT_IMPORT_RE)) {
    imports.push({ clause: "", specifier: match[1] });
  }
  return imports;
}

function resolveImport(fromFile, specifier) {
  if (!specifier.startsWith(".")) {
    throw new Error(`only relative imports can be bundled (${rel(fromFile)} -> ${specifier})`);
  }
  return resolve(dirname(fromFile), specifier);
}

/* ------------------------------ module graph ------------------------------ */

function collectModules(entryFile) {
  const modules = [];
  const moduleIds = new Map();

  function visit(file, stack) {
    const existing = moduleIds.get(file);
    if (existing !== undefined) return existing;
    if (stack.includes(file)) {
      throw new Error(`circular import detected: ${[...stack, file].map(rel).join(" -> ")}`);
    }
    stack.push(file);
    const source = readFileSync(file, "utf8");
    const imports = findImports(source);
    const deps = [];
    for (const entry of imports) {
      const depFile = resolveImport(file, entry.specifier);
      const depId = visit(depFile, stack);
      deps.push({ entry, depFile, depId });
    }
    stack.pop();
    const id = modules.length;
    moduleIds.set(file, id);
    modules.push({ id, file, source, deps });
    return id;
  }

  const entryId = visit(entryFile, []);
  return { modules, moduleIds, entryId };
}

/* -------------------------------- transform ------------------------------- */

function transformImports(source, deps) {
  const bindings = [];
  const depsBySpecifier = new Map(deps.map((dep) => [dep.entry.specifier, dep]));

  let body = source.replace(IMPORT_RE, (match, rawClause, specifier) => {
    const dep = depsBySpecifier.get(specifier);
    if (!dep) throw new Error(`unresolved import ${specifier}`);
    const clause = rawClause.trim();
    if (clause.startsWith("{")) {
      const names = parseNamedList(clause.slice(1, clause.lastIndexOf("}")));
      const pairs = names.map((n) => (n.imported === n.local ? n.imported : `${n.imported}: ${n.local}`));
      bindings.push(`const { ${pairs.join(", ")} } = __m${dep.depId};`);
    } else if (/^[A-Za-z_$][\w$]*$/.test(clause)) {
      bindings.push(`const ${clause} = __m${dep.depId}.default;`);
    } else {
      const mixed = /^([A-Za-z_$][\w$]*)\s*,\s*\{([\s\S]*)\}$/.exec(clause);
      if (!mixed) throw new Error(`unsupported import clause: ${clause}`);
      const names = parseNamedList(mixed[2]);
      bindings.push(`const ${mixed[1]} = __m${dep.depId}.default;`);
      const pairs = names.map((n) => (n.imported === n.local ? n.imported : `${n.imported}: ${n.local}`));
      bindings.push(`const { ${pairs.join(", ")} } = __m${dep.depId};`);
    }
    return "";
  });

  body = body.replace(SIDE_EFFECT_IMPORT_RE, (match, specifier) => {
    const dep = depsBySpecifier.get(specifier);
    if (!dep) throw new Error(`unresolved import ${specifier}`);
    return "";
  });

  return { body, bindings };
}

function transformExports(body) {
  const exported = [];
  let out = body;

  out = out.replace(EXPORT_DEFAULT_RE, () => {
    exported.push({ exported: "default", local: "__default" });
    return "const __default = ";
  });

  out = out.replace(EXPORT_DECL_RE, (match, kind, name) => {
    exported.push({ exported: name, local: name });
    return `${kind.replace(/\s+/g, " ")} ${name}`;
  });

  out = out.replace(EXPORT_LIST_RE, (match, list) => {
    for (const item of parseNamedList(list)) {
      exported.push({ exported: item.local, local: item.imported });
    }
    return "";
  });

  return { body: out, exported };
}

function renderModule(mod) {
  const { body: withoutImports, bindings } = transformImports(mod.source, mod.deps);
  const { body, exported } = transformExports(withoutImports);
  if (LEFTOVER_RE.test(body)) {
    throw new Error(`unhandled import/export left in ${rel(mod.file)}`);
  }
  const fields = exported.map((e) => (e.exported === e.local ? e.local : `${e.exported}: ${e.local}`));
  const lines = [
    `/* ======================= ${rel(mod.file)} ======================= */`,
    `const __m${mod.id} = (() => {`,
    ...bindings.map((line) => `  ${line}`),
    body.trimEnd(),
    `return { ${fields.join(", ")} };`,
    `})();`,
    "",
  ];
  return lines.join("\n");
}

function renderModules(graph) {
  return graph.modules.map(renderModule).join("\n");
}

function moduleIdFor(graph, file) {
  const id = graph.moduleIds.get(resolve(ROOT, file));
  if (id === undefined) throw new Error(`module not bundled: ${file}`);
  return id;
}

/* ------------------------------ demo worker ------------------------------- */

const DEMO_HEADER = `/**
 * ScanLatch demo worker — SINGLE FILE, paste-ready for the Cloudflare dashboard.
 *
 * Generated by scripts/build-demo-worker.mjs. Do not edit by hand; edit
 * edge/src/*.js or edge/examples/demo/worker.js and rebuild:
 *     node scripts/build-demo-worker.mjs
 *
 * How to use (Cloudflare dashboard, no CLI):
 *   1. Workers & Pages -> Create -> Worker -> Deploy, then "Edit code" and
 *      replace the whole file with this file's contents, then Deploy.
 *   2. Settings -> Bindings: add a D1 database binding named SCANLATCH_DB.
 *   3. Settings -> Variables and Secrets:
 *        SCANLATCH_ORIGIN          https://your-custom-domain       (must match exactly)
 *        SCANLATCH_ADMIN_KEYS      kid:spki_b64url[,kid2:spki...]   (Secret)
 *        SCANLATCH_SESSION_SECRET  >= 32 random chars                (Secret)
 *        SCANLATCH_MODE            single (default) or multi
 *        SCANLATCH_PUBLIC_PATHS    GET:/health                       (optional demo whitelist)
 *   4. Add a custom domain whose host matches SCANLATCH_ORIGIN, open it in a
 *      browser and scan the QR code with the ScanLatch Android app.
 *
 * The D1 schema is created on first request by ensureSchema() (CREATE TABLE
 * IF NOT EXISTS, cached per Worker isolate), so no migration CLI step is needed.
 *
 * Routes of the demo site:
 *   GET  /health    public JSON (when SCANLATCH_PUBLIC_PATHS=GET:/health)
 *   GET  /          protected status page (role / actor / grant exp / D1 status)
 *   GET  /api/me    protected JSON API (401 before login, 200 after)
 *   POST /__scanlatch/logout  revokes the browser session, then re-gates
 */
`;

function buildDemoBundle() {
  const graph = collectModules(DEMO_ENTRY);
  const code = [
    DEMO_HEADER,
    renderModules(graph),
    `export default __m${graph.entryId}.default;`,
    "",
  ].join("\n");
  return { code, graph };
}

/* -------------------------------- snippet --------------------------------- */

const SNIPPET_HEADER = `/**
 * ScanLatch snippet — ONE file, ONE IIFE, ZERO global pollution:
 *   const withScanLatch = (() => { ... })();   // embeds the whole edge/src gate
 *
 * Paste at the BOTTOM of your existing worker.js (3 lines):
 *   // 1) change \`export default { fetch, scheduled, queue }\` to:  const originalWorker = { fetch, scheduled, queue };
 *   // 2) paste this whole file below that line (it defines withScanLatch)
 *   export default withScanLatch(originalWorker);
 *
 * Paste at the TOP of your existing worker.js (3 lines):
 *   // 1) paste this whole file above your code (it defines withScanLatch)
 *   // 2) name your handler:  async function handleRequest(request, env, ctx) { ... }
 *   export default withScanLatch(handleRequest);
 *
 * withScanLatch(target) accepts either:
 *   - a Worker module object { fetch, scheduled, queue, ... } -> ONLY fetch is wrapped;
 *     every other property/handler is copied onto the returned object unchanged;
 *   - a plain fetch function (request, env, ctx) => Response -> wrapped directly.
 *
 * Requirements (Cloudflare Settings -> Bindings / Variables and Secrets):
 *   SCANLATCH_DB (D1), SCANLATCH_ORIGIN, SCANLATCH_ADMIN_KEYS, SCANLATCH_SESSION_SECRET,
 *   optional SCANLATCH_MODE / SCANLATCH_PUBLIC_PATHS / SCANLATCH_SESSION_TTL / SCANLATCH_NOTIFY_WEBHOOK.
 * ensureSchema() runs automatically (idempotent, once per isolate) so no CLI migration is needed.
 *
 * Generated by scripts/build-demo-worker.mjs — do not edit by hand.
 */
`;

function buildSnippetBundle() {
  const graph = collectModules(GATE_ENTRY);
  const gateId = moduleIdFor(graph, "edge/src/index.js");
  const dbId = moduleIdFor(graph, "edge/src/db.js");
  const wrapper = `/* ======================= public wrapper: withScanLatch(target) ======================= */
const __scanlatchGate = __m${gateId}.withScanLatch;
const __scanlatchEnsureSchema = __m${dbId}.ensureSchema;

function __scanlatchBoot(env) {
  var db = env && env.SCANLATCH_DB;
  if (!db || typeof db.prepare !== "function" || typeof db.batch !== "function") return null;
  try {
    return Promise.resolve(__scanlatchEnsureSchema(db));
  } catch (_) {
    return Promise.reject(_);
  }
}

function __scanlatchSchemaFailure() {
  return new Response(JSON.stringify({ error: "schema_migration_failed" }), {
    status: 503,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-scanlatch-config-error": "schema_migration_failed",
    },
  });
}

function __scanlatchGuard(guarded, request, env, ctx) {
  var ready = __scanlatchBoot(env);
  if (!ready) return guarded(request, env, ctx);
  return ready.then(
    function () { return guarded(request, env, ctx); },
    function () { return __scanlatchSchemaFailure(); },
  );
}

function __scanlatchWrapFetch(owner, fetchImpl) {
  var guarded = __scanlatchGate(function (request, env, ctx) {
    return fetchImpl.call(owner, request, env, ctx);
  });
  return function scanlatchFetch(request, env, ctx) {
    return __scanlatchGuard(guarded, request, env, ctx);
  };
}

function withScanLatch(target) {
  if (typeof target === "function") {
    return __scanlatchWrapFetch(null, target);
  }
  if (!target || typeof target !== "object" || typeof target.fetch !== "function") {
    throw new TypeError("withScanLatch(target): expected a Worker module object with fetch(), or a fetch function");
  }
  var wrapped = Object.create(Object.getPrototypeOf(target));
  for (var key of Reflect.ownKeys(target)) {
    if (key === "fetch") continue;
    var descriptor = Object.getOwnPropertyDescriptor(target, key);
    if (descriptor) Object.defineProperty(wrapped, key, descriptor);
  }
  Object.defineProperty(wrapped, "fetch", {
    value: __scanlatchWrapFetch(target, target.fetch),
    enumerable: true,
    writable: true,
    configurable: true,
  });
  return wrapped;
}

return withScanLatch;
})();
`;
  const code = [
    SNIPPET_HEADER,
    `const withScanLatch = (() => {\n"use strict";`,
    renderModules(graph),
    wrapper,
    "",
  ].join("\n");
  return { code, graph };
}

/* --------------------------------- emit ----------------------------------- */

mkdirSync(dirname(DEMO_OUT), { recursive: true });

const demo = buildDemoBundle();
writeFileSync(DEMO_OUT, demo.code, "utf8");

const snippet = buildSnippetBundle();
writeFileSync(SNIPPET_OUT, snippet.code, "utf8");

/* -------------------------------- validate -------------------------------- */

// 1) Demo bundle: default export must expose a fetch handler.
const demoMod = await import(`${pathToFileURL(DEMO_OUT).href}?built=${Date.now()}`);
if (!demoMod || typeof demoMod.default?.fetch !== "function") {
  throw new Error("demo bundle validation failed: default.fetch is missing");
}

// 2) Snippet: evaluate the IIFE in an isolated function scope and probe the wrapper
//    with both host styles (object export and plain function export).
const snippetSource = readFileSync(SNIPPET_OUT, "utf8");
const withScanLatch = new Function(`${snippetSource}\nreturn withScanLatch;`)();
if (typeof withScanLatch !== "function") throw new Error("snippet validation failed: withScanLatch missing");

const hostObject = {
  async fetch() {
    return new Response("HOST_OK", { status: 200 });
  },
  async scheduled() {
    return "scheduled-ok";
  },
  queue: () => "queue-ok",
};
const wrappedObject = withScanLatch(hostObject);
if (typeof wrappedObject.fetch !== "function" || wrappedObject.fetch === hostObject.fetch) {
  throw new Error("snippet validation failed: object fetch was not wrapped");
}
if (wrappedObject.scheduled !== hostObject.scheduled || wrappedObject.queue !== hostObject.queue) {
  throw new Error("snippet validation failed: non-fetch handlers were not preserved");
}
await wrappedObject.scheduled();
const wrappedFunction = withScanLatch(hostObject.fetch);
if (typeof wrappedFunction !== "function") throw new Error("snippet validation failed: function export not wrapped");
let threw = false;
try {
  withScanLatch({});
} catch (error) {
  threw = error instanceof TypeError;
}
if (!threw) throw new Error("snippet validation failed: invalid target must throw TypeError");

/* --------------------------------- report --------------------------------- */

function report(label, outFile, graph, code) {
  const bytes = Buffer.byteLength(code, "utf8");
  const lines = code.split("\n").length;
  console.log(`built ${toPosix(relative(ROOT, outFile))}`);
  console.log(`  modules: ${graph.modules.length} (${graph.modules.map((m) => rel(m.file)).join(", ")})`);
  console.log(`  size:    ${bytes} bytes, ${lines} lines`);
  console.log(`  check:   ${label}`);
}

report("default.fetch exported OK", DEMO_OUT, demo.graph, demo.code);
report("withScanLatch object+function targets OK", SNIPPET_OUT, snippet.graph, snippet.code);

/* --------------------------- worker merger page --------------------------- */

// One command refreshes all three paste-ready artifacts: demo-worker.js,
// scanlatch-snippet.js and the offline / GitHub Pages merger page
// (tools/scanlatch-worker-merger.html), which inlines the snippet just built.
const { buildWorkerMerger } = await import("./build-worker-merger.mjs");
await buildWorkerMerger();
