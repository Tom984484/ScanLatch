#!/usr/bin/env node
/**
 * ScanLatch Worker.js merger page builder — zero external dependencies.
 *
 * Emits tools/scanlatch-worker-merger.html: ONE self-contained, offline HTML
 * file that merges edge/dist/scanlatch-snippet.js into a pasted worker.js using
 * an inlined acorn (MIT, tools/vendor/acorn.cjs) AST pass.
 *
 *   - No CDN, no <script src>, no external fonts or images: the HTML works by
 *     double-clicking the file (file://) and never sends code anywhere.
 *   - The same HTML is published by .github/workflows/pages.yml as index.html.
 *   - scripts/build-demo-worker.mjs calls buildWorkerMerger() so every run of
 *     `node scripts/build-demo-worker.mjs` refreshes demo-worker.js,
 *     scanlatch-snippet.js AND this page from the same snippet.
 */

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { MERGER_VERSION } from "./worker-merger-core.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const SNIPPET_FILE = resolve(ROOT, "edge/dist/scanlatch-snippet.js");
const BRAND_FILE = resolve(ROOT, "edge/src/brand.js");
const CORE_FILE = resolve(ROOT, "scripts/worker-merger-core.mjs");
const TEMPLATE_FILE = resolve(ROOT, "scripts/worker-merger.template.html");
const ACORN_FILE = resolve(ROOT, "tools/vendor/acorn.cjs");
const OUT_FILE = resolve(ROOT, "tools/scanlatch-worker-merger.html");

const require = createRequire(import.meta.url);
const acorn = require(ACORN_FILE);

function toPosix(path) {
  return path.split("\\").join("/");
}

function rel(file) {
  return toPosix(relative(ROOT, file));
}

/** Keeps inline JS from terminating its <script> container early. */
function escapeScriptClose(js) {
  return js.replace(/<\/script/gi, "<\\/script");
}

/** JSON that is safe inside an inline <script> (escapes <, >, & and line separators). */
function jsonForInlineScript(value) {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

/**
 * worker-merger-core.mjs is an ES module (imported by Node tests); the page
 * needs the same code as a classic script. Only `export ` keywords are removed
 * and the result is proven valid by acorn with sourceType "script".
 */
function coreAsClassicScript() {
  const source = readFileSync(CORE_FILE, "utf8");
  const stripped = source.replace(/^export\s+(?=(?:async\s+)?function\b|const\b|let\b|class\b)/gm, "");
  try {
    acorn.parse(stripped, { ecmaVersion: "latest", sourceType: "script", allowHashBang: true });
  } catch (error) {
    throw new Error(`worker-merger-core.mjs cannot be inlined as a classic script: ${error.message}`);
  }
  return escapeScriptClose(stripped);
}

export async function buildWorkerMerger() {
  const snippet = readFileSync(SNIPPET_FILE, "utf8");
  const template = readFileSync(TEMPLATE_FILE, "utf8");
  const brand = await import(`${pathToFileURL(BRAND_FILE).href}?merger=${Date.now()}`);
  const acornSource = escapeScriptClose(readFileSync(ACORN_FILE, "utf8"));
  const coreSource = coreAsClassicScript();

  const snippetLines = snippet.replace(/\n$/, "").split("\n").length;
  const info = {
    version: MERGER_VERSION,
    snippetBytes: Buffer.byteLength(snippet, "utf8"),
    snippetLines,
    snippetSha256: createHash("sha256").update(snippet, "utf8").digest("hex").slice(0, 12),
    acornVersion: typeof acorn.version === "string" ? acorn.version : "unknown",
    generator: "scripts/build-demo-worker.mjs",
  };

  const replacements = [
    ["%%BRAND_SVG%%", brand.MARK_SVG],
    ["%%FAVICON_SVG%%", encodeURIComponent(brand.MARK_SVG)],
    ["%%ACORN%%", acornSource],
    ["%%CORE%%", coreSource],
    ["%%SNIPPET_JSON%%", jsonForInlineScript(snippet)],
    ["%%BUILD_INFO%%", jsonForInlineScript(info)],
  ];
  let html = template;
  for (const [token, value] of replacements) {
    if (!html.includes(token)) throw new Error(`worker-merger template is missing placeholder ${token}`);
    html = html.split(token).join(value);
  }
  if (/%%[A-Z_]+%%/.test(html)) throw new Error("worker-merger template has unfilled placeholders");

  // Zero external references: no script src, no link href, no remote CSS/url().
  if (/<script\b[^>]*\bsrc\s*=/i.test(html)) throw new Error("generated page must not load external scripts");
  for (const tag of html.match(/<link\b[^>]*>/gi) ?? []) {
    const href = /\bhref\s*=\s*"([^"]*)"/i.exec(tag)?.[1] ?? "";
    if (!/^data:image\/svg\+xml,/i.test(href)) {
      throw new Error("generated page must not load external stylesheets");
    }
  }
  if (/@import\s+(?:url\()?["']?https?:/i.test(html)) throw new Error("generated page must not @import remote CSS");
  if (/url\(\s*["']?https?:/i.test(html)) throw new Error("generated page must not reference remote url() assets");

  // Every inline <script> must parse (acorn itself + inlined core + UI boot).
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((match) => match[1]);
  if (scripts.length !== 3) throw new Error(`expected 3 inline scripts, found ${scripts.length}`);
  scripts.forEach((script, index) => {
    try {
      acorn.parse(script, { ecmaVersion: "latest", sourceType: "script", allowHashBang: true });
    } catch (error) {
      throw new Error(`inline script #${index + 1} failed to parse: ${error.message}`);
    }
  });

  mkdirSync(dirname(OUT_FILE), { recursive: true });
  writeFileSync(OUT_FILE, html, "utf8");

  const bytes = Buffer.byteLength(html, "utf8");
  console.log(`built ${rel(OUT_FILE)}`);
  console.log(`  inline:  acorn ${info.acornVersion} (MIT), worker-merger-core ${MERGER_VERSION}, snippet ${info.snippetBytes} bytes / ${info.snippetLines} lines (sha256:${info.snippetSha256})`);
  console.log(`  size:    ${bytes} bytes, ${html.split("\n").length} lines`);
  console.log("  check:   zero external refs, 3 inline scripts parse OK, snippet embedded as JSON");
  return { file: OUT_FILE, bytes, info };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await buildWorkerMerger();
}
