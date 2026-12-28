#!/usr/bin/env node
/**
 * Bundle the ScanLatch edge modules + the paste-ready demo site worker into a
 * single dependency-free file: `edge/dist/demo-worker.js`.
 *
 * The output can be pasted, as one file, into the Cloudflare dashboard
 * (Workers & Pages -> Create -> Worker -> Edit code) with no CLI, no npm
 * install and no manual SQL migration (the worker calls ensureSchema()).
 *
 * Zero external dependencies; only Node built-ins. All edge/src modules are
 * ESM with plain relative imports and static `export` declarations, so the
 * bundler wraps each module in an IIFE and rewires imports to the wrapped
 * module objects. Deterministic output: same sources -> same bytes.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const ENTRY = resolve(ROOT, "edge/examples/demo/worker.js");
const OUT = resolve(ROOT, "edge/dist/demo-worker.js");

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

const entryId = visit(ENTRY, []);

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

const HEADER = `/**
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

const chunks = [HEADER];
for (const mod of modules) chunks.push(renderModule(mod));
chunks.push(`export default __m${entryId}.default;`);
chunks.push("");

const bundle = chunks.join("\n");

mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, bundle, "utf8");

// Validate the generated bundle: it must load and expose a fetch handler.
const mod = await import(`${pathToFileURL(OUT).href}?built=${Date.now()}`);
if (!mod || typeof mod.default?.fetch !== "function") {
  throw new Error("bundle validation failed: default.fetch is missing");
}

const bytes = Buffer.byteLength(bundle, "utf8");
const lines = bundle.split("\n").length;
console.log(`built ${toPosix(relative(ROOT, OUT))}`);
console.log(`  modules: ${modules.length} (${modules.map((m) => rel(m.file)).join(", ")})`);
console.log(`  size:    ${bytes} bytes, ${lines} lines`);
console.log("  check:   default.fetch exported OK");
