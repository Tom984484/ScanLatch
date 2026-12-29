/**
 * ScanLatch Worker.js merger core — pure, parser-injected, zero I/O.
 *
 * Shared by:
 *   - scripts/build-worker-merger.mjs  (inlined into tools/scanlatch-worker-merger.html)
 *   - edge/tests/worker-merger.test.mjs (imported directly by `node --test`)
 *
 * Every `export default` detection and rewrite is AST-node-offset based (acorn):
 * no regular expression is ever used to find or replace a user's default export.
 * The only regexes in this file inspect our own generated marker blocks.
 *
 * Injected layout (all guarded with `\n;` so minified / ASI code stays valid):
 *
 *   \n;/* === SCANLATCH_SNIPPET_BEGIN === *\/
 *   const withScanLatch = (() => { ... })();        // edge/dist/scanlatch-snippet.js
 *   /* === SCANLATCH_SNIPPET_END === *\/
 *   ;
 *   \n;/* === SCANLATCH_WRAP_BEGIN === *\/
 *   /* scanlatch-wrap: {"v":1,"form":"expression","upstream":"__scanlatch_upstream__","wrapper":"withScanLatch"} *\/
 *   export default withScanLatch(__scanlatch_upstream__);
 *   /* === SCANLATCH_WRAP_END === *\/
 *
 * The wrap meta comment records how the entry was rewritten so that a second
 * pass (or the "strip" button) can restore the original code byte-exactly and
 * re-inject the latest snippet without nesting withScanLatch(withScanLatch(...)).
 */

export const MERGER_VERSION = "1.0.0";

export const SNIPPET_BEGIN = "/* === SCANLATCH_SNIPPET_BEGIN === */";
export const SNIPPET_END = "/* === SCANLATCH_SNIPPET_END === */";
export const WRAP_BEGIN = "/* === SCANLATCH_WRAP_BEGIN === */";
export const WRAP_END = "/* === SCANLATCH_WRAP_END === */";
export const WRAP_META_PREFIX = "/* scanlatch-wrap: ";
export const WRAP_META_SUFFIX = " */";

export const DEFAULT_UPSTREAM = "__scanlatch_upstream__";
export const DEFAULT_WRAPPER = "withScanLatch";

const PARSE_OPTIONS = Object.freeze({
  ecmaVersion: "latest",
  sourceType: "module",
  locations: true,
  allowHashBang: true,
});

export class MergerError extends Error {
  constructor(code, message, info = {}) {
    super(message);
    this.name = "MergerError";
    this.code = code;
    if (info.line !== undefined) this.line = info.line;
    if (info.column !== undefined) this.column = info.column;
  }
}

/* ------------------------------ text helpers ------------------------------ */

function byteLength(text) {
  return new TextEncoder().encode(text).length;
}

function lineCount(text) {
  if (!text) return 0;
  return text.split("\n").length;
}

function lineAt(text, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function countOccurrences(text, needle) {
  let count = 0;
  let from = 0;
  while (true) {
    const index = text.indexOf(needle, from);
    if (index === -1) return count;
    count++;
    from = index + needle.length;
  }
}

function truncate(text, max = 200) {
  if (typeof text !== "string") return "";
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max)}…` : flat;
}

function applyEdits(source, edits) {
  const ordered = [...edits].sort((a, b) => a.start - b.start || a.end - b.end);
  let out = "";
  let cursor = 0;
  for (const edit of ordered) {
    if (edit.start < cursor) throw new Error("overlapping text edits");
    out += source.slice(cursor, edit.start) + edit.text;
    cursor = edit.end;
  }
  return out + source.slice(cursor);
}

function removeSpans(source, spans) {
  const ordered = [...spans].sort((a, b) => a.start - b.start);
  let out = "";
  let cursor = 0;
  for (const span of ordered) {
    out += source.slice(cursor, span.start);
    cursor = span.end;
  }
  return out + source.slice(cursor);
}

function safeJsonForComment(value) {
  return JSON.stringify(value).replace(/\*\//g, "*\\/");
}

/* --------------------------------- factory -------------------------------- */

export function createWorkerMerger(acorn) {
  if (!acorn || typeof acorn.parse !== "function") {
    throw new TypeError("createWorkerMerger(acorn): an acorn-compatible parser is required");
  }

  const snippetNameCache = new Map();
  // Last successful parse of a worker source, reused by merge() right after
  // analyze() (and by repeated merges of the same input) so large 500 KB+
  // bundles are only parsed for analysis + final validation, not again.
  let lastParseCache = null;

  /* ----------------------------- parse primitives ---------------------------- */

  function parseProgram(source) {
    try {
      return acorn.parse(source, PARSE_OPTIONS);
    } catch (error) {
      const loc = error && error.loc ? error.loc : null;
      const raw = error && typeof error.message === "string" ? error.message : "parse error";
      const message = raw.replace(/\s*\(\d+:\d+\)\s*$/, "");
      throw new MergerError(
        "syntax_error",
        `语法错误：${message}${loc ? `（第 ${loc.line} 行，第 ${loc.column + 1} 列）` : ""}`,
        { line: loc ? loc.line : null, column: loc ? loc.column + 1 : null },
      );
    }
  }

  function walk(node, visit) {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item, visit);
      return;
    }
    if (typeof node.type !== "string") return;
    visit(node);
    for (const key of Object.keys(node)) {
      if (key === "type" || key === "start" || key === "end" || key === "loc" || key === "range") continue;
      const value = node[key];
      if (value && typeof value === "object") walk(value, visit);
    }
  }

  function collectIdentifiers(ast) {
    const names = new Set();
    walk(ast, (node) => {
      if (node.type === "Identifier" && typeof node.name === "string") names.add(node.name);
    });
    return names;
  }

  function pickName(base, used) {
    if (!used.has(base)) return base;
    const tail = base.endsWith("__") ? "__" : "";
    const head = tail ? base.slice(0, -2) : base;
    for (let i = 1; i < 100000; i++) {
      const candidate = `${head}_${i}${tail}`;
      if (!used.has(candidate)) return candidate;
    }
    throw new MergerError("name_exhausted", `无法为 ${base} 生成不冲突的变量名`);
  }

  function patternNames(node, into) {
    if (!node) return;
    if (node.type === "Identifier") {
      into.push(node.name);
    } else if (node.type === "ObjectPattern") {
      for (const prop of node.properties) {
        if (prop.type === "RestElement") patternNames(prop.argument, into);
        else patternNames(prop.value, into);
      }
    } else if (node.type === "ArrayPattern") {
      for (const el of node.elements) patternNames(el, into);
    } else if (node.type === "RestElement") {
      patternNames(node.argument, into);
    } else if (node.type === "AssignmentPattern") {
      patternNames(node.left, into);
    }
  }

  function collectNamedExports(ast) {
    const names = [];
    for (const node of ast.body) {
      if (node.type !== "ExportNamedDeclaration") continue;
      if (node.declaration) {
        const decl = node.declaration;
        if ((decl.type === "FunctionDeclaration" || decl.type === "ClassDeclaration") && decl.id) {
          names.push(decl.id.name);
        } else if (decl.type === "VariableDeclaration") {
          for (const item of decl.declarations) patternNames(item.id, names);
        }
      }
      for (const spec of node.specifiers || []) {
        const exported = spec.exported;
        const name = exported && exported.type === "Identifier" ? exported.name : exported && exported.value;
        if (typeof name === "string" && name !== "default") names.push(name);
      }
    }
    return names;
  }

  function skipTrivia(source, index, limit) {
    let i = index;
    while (i < limit) {
      const ch = source[i];
      if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v") {
        i++;
        continue;
      }
      if (ch === "/" && source[i + 1] === "*") {
        const end = source.indexOf("*/", i + 2);
        i = end === -1 || end + 2 > limit ? limit : end + 2;
        continue;
      }
      if (ch === "/" && source[i + 1] === "/") {
        const end = source.indexOf("\n", i + 2);
        i = end === -1 ? limit : end + 1;
        continue;
      }
      break;
    }
    return i;
  }

  /** End offset of the `default` keyword in an ExportDefaultDeclaration node. */
  function exportDefaultKeywordEnd(source, node) {
    let i = node.start + "export".length;
    i = skipTrivia(source, i, node.declaration.start);
    if (source.startsWith("default", i)) return i + "default".length;
    return -1;
  }

  /* ------------------------------- inspection ------------------------------- */

  function isLegacyServiceWorker(ast) {
    let line = null;
    let respondWithLine = null;
    walk(ast, (node) => {
      if (node.type === "CallExpression") {
        const callee = node.callee;
        const isAdd = (callee.type === "Identifier" && callee.name === "addEventListener")
          || (callee.type === "MemberExpression" && callee.property && callee.property.name === "addEventListener");
        if (isAdd && node.arguments.length >= 1) {
          const first = node.arguments[0];
          if (first.type === "Literal" && first.value === "fetch" && line === null) line = node.loc.start.line;
        }
        if (callee.type === "Identifier" && callee.name === "respondWith" && respondWithLine === null) {
          respondWithLine = node.loc.start.line;
        }
      }
    });
    if (line !== null) return { line };
    if (respondWithLine !== null) return { line: respondWithLine };
    return null;
  }

  function isCommonJsExport(ast) {
    let found = false;
    walk(ast, (node) => {
      if (found) return;
      if (node.type === "AssignmentExpression" && node.left.type === "MemberExpression") {
        const obj = node.left.object;
        const prop = node.left.property;
        if (obj && obj.type === "Identifier" && obj.name === "module" && prop && prop.name === "exports") found = true;
      }
    });
    return found;
  }

  function inspectProgram(source, ast) {
    const body = ast.body;
    /** Throw the shared class_default_export error when `name` is a class declaration. */
    const rejectClassDefault = (name, node) => {
      const classDecl = body.find(
        (item) => item.type === "ClassDeclaration" && item.id && item.id.name === name,
      );
      if (!classDecl) return;
      const superText = classDecl.superClass
        ? source.slice(classDecl.superClass.start, classDecl.superClass.end)
        : "";
      throw new MergerError(
        "class_default_export",
        `默认导出标识符 ${name} 指向 class${superText ? ` extends ${superText}` : ""}，不是普通 { fetch } 对象；请改为 export default { fetch } 或导出 fetch 函数。`,
        { line: node.loc.start.line, column: node.loc.start.column + 1 },
      );
    };
    const importNodes = body.filter((node) => node.type === "ImportDeclaration");
    const relative = [];
    const bare = [];
    for (const node of importNodes) {
      const spec = node.source && node.source.value;
      if (typeof spec !== "string") continue;
      if (spec.startsWith(".") || spec.startsWith("/")) relative.push({ spec, line: node.loc.start.line });
      else bare.push({ spec, line: node.loc.start.line });
    }
    if (relative.length) {
      const first = relative[0];
      throw new MergerError(
        "relative_import",
        `第 ${first.line} 行 import 引用相对路径 "${first.spec}"：单文件粘贴模式无法解析外部模块，请先用 wrangler / esbuild 打包为单文件后再拼接`,
        { line: first.line },
      );
    }

    const reexports = body.filter(
      (node) => (node.type === "ExportNamedDeclaration" && node.source) || node.type === "ExportAllDeclaration",
    );
    if (reexports.length) {
      const node = reexports[0];
      const spec = node.source && typeof node.source.value === "string" ? node.source.value : "";
      const label = node.type === "ExportAllDeclaration" ? "export * from" : "export … from";
      throw new MergerError(
        "external_reexport",
        `第 ${node.loc.start.line} 行 ${label} "${spec}"：单文件粘贴模式无法解析外部模块（重导出需先打包成单文件），未生成代码`,
        { line: node.loc.start.line, column: node.loc.start.column + 1 },
      );
    }

    const common = {
      importNodes,
      imports: { total: importNodes.length, bare, relative: [] },
      namedExports: collectNamedExports(ast),
    };

    const defaults = body.filter((node) => node.type === "ExportDefaultDeclaration");
    if (defaults.length > 1) {
      throw new MergerError("multiple_default_exports", "存在多个 export default，无法安全拼接");
    }
    if (defaults.length === 1) {
      const node = defaults[0];
      const decl = node.declaration;
      if (decl.type === "ClassDeclaration") {
        const superText = decl.superClass ? source.slice(decl.superClass.start, decl.superClass.end) : "";
        const hint = /WorkerEntrypoint|DurableObject|DurableObjectState|WorkflowEntrypoint/.test(superText)
          ? `检测到 extends ${superText}：类入口 / Durable Object 不能直接被 withScanLatch 包裹`
          : "默认导出是 class，不是普通 { fetch } 对象";
        throw new MergerError(
          "class_default_export",
          `${hint}。请改为 export default { fetch(request, env, ctx) { … } } 或导出 fetch 函数后再拼接。`,
          { line: node.loc.start.line, column: node.loc.start.column + 1 },
        );
      }
      if (decl.type === "Identifier") {
        rejectClassDefault(decl.name, node);
      }
      if (decl.type === "FunctionDeclaration" && decl.id) {
        return { ...common, form: "function", local: decl.id.name, defaultNode: node, exportDeclNode: null, specNode: null };
      }
      // `export default [async] function (...) {}`: anonymous function declaration.
      // It is rewritten as a const binding (expression form), but the written
      // code needs an explicit trailing ";" (see merge) so the next statement
      // can never be glued onto the initializer by ASI.
      return {
        ...common,
        form: "expression",
        anonymousFunction: decl.type === "FunctionDeclaration",
        local: null,
        defaultNode: node,
        exportDeclNode: null,
        specNode: null,
      };
    }

    for (const node of body) {
      if (node.type !== "ExportNamedDeclaration" || node.source) continue;
      for (const spec of node.specifiers || []) {
        const exported = spec.exported;
        const exportedName = exported && exported.type === "Identifier" ? exported.name : exported && exported.value;
        if (exportedName !== "default") continue;
        const localName = spec.local && spec.local.type === "Identifier" ? spec.local.name : null;
        if (!localName || localName === "default") {
          throw new MergerError("unsupported_export", `第 ${node.loc.start.line} 行 export { … as default } 的本地绑定无法识别，请改用 export default <表达式>`);
        }
        // export { MyWorkerClass as default } is just as unsupported as
        // `export default class` — both hand withScanLatch a class, not fetch.
        rejectClassDefault(localName, node);
        return {
          ...common,
          form: "specifier",
          local: localName,
          defaultNode: null,
          exportDeclNode: node,
          specNode: spec,
        };
      }
    }

    const legacy = isLegacyServiceWorker(ast);
    if (legacy) {
      throw new MergerError(
        "legacy_service_worker",
        `第 ${legacy.line} 行检测到旧版 Service Worker 语法（addEventListener("fetch", …) / event.respondWith）：请先改写为 ES Module 的 export default { fetch(request, env, ctx) { … } } 后再拼接`,
        { line: legacy.line },
      );
    }
    if (isCommonJsExport(ast)) {
      throw new MergerError("commonjs_export", "检测到 module.exports（CommonJS）：请改写为 export default { fetch } 或 export default fetch 函数后再拼接");
    }
    throw new MergerError("no_default_export", "未找到 export default：请导出 { fetch } 对象或 fetch 函数（ES Module Worker）");
  }

  /* ---------------------------- marker block scan --------------------------- */

  function findBlockSpans(source, beginMarker, endMarker, trailingPatterns) {
    const spans = [];
    let from = 0;
    while (true) {
      const begin = source.indexOf(beginMarker, from);
      if (begin === -1) break;
      const endMarkerPos = source.indexOf(endMarker, begin + beginMarker.length);
      if (endMarkerPos === -1) return { error: "unterminated markers" };
      let start = begin;
      let end = endMarkerPos + endMarker.length;
      // Accept both LF and CRLF line endings: a merged file saved by a Windows
      // editor (or git autocrlf) has "\r\n;" before the marker.
      if (source.slice(begin - 3, begin) === "\r\n;") start = begin - 3;
      else if (source.slice(begin - 2, begin) === "\n;") start = begin - 2;
      for (const pattern of trailingPatterns) {
        if (source.slice(end, end + pattern.length) === pattern) {
          end += pattern.length;
          break;
        }
      }
      spans.push({ start, end, begin, endMarkerPos });
      from = end;
    }
    return { spans };
  }

  function readWrapMeta(source, span) {
    const block = source.slice(span.begin, span.endMarkerPos);
    const open = block.indexOf(WRAP_META_PREFIX);
    if (open === -1) return null;
    const from = open + WRAP_META_PREFIX.length;
    const close = block.indexOf(WRAP_META_SUFFIX, from);
    if (close === -1) return null;
    try {
      const parsed = JSON.parse(block.slice(from, close));
      return parsed && typeof parsed === "object" ? parsed : null;
    } catch {
      return null;
    }
  }

  function inferMetaFromAst(source) {
    let ast;
    try {
      ast = acorn.parse(source, PARSE_OPTIONS);
    } catch {
      return null;
    }
    const def = ast.body.find((node) => node.type === "ExportDefaultDeclaration");
    if (!def) return null;
    const decl = def.declaration;
    if (!(decl.type === "CallExpression" && decl.callee.type === "Identifier" && decl.arguments.length === 1 && decl.arguments[0].type === "Identifier")) {
      return null;
    }
    const local = decl.arguments[0].name;
    const varDecl = ast.body.find(
      (node) => node.type === "VariableDeclaration" && node.declarations.some((item) => item.id.type === "Identifier" && item.id.name === local),
    );
    if (varDecl) return { v: 1, form: "expression", upstream: local };
    const fnDecl = ast.body.find((node) => node.type === "FunctionDeclaration" && node.id && node.id.name === local);
    if (fnDecl) return { v: 1, form: "function", local };
    return { v: 1, form: "specifier-fallback", local };
  }

  function restoreLocalEdit(code, meta, warnings, ast) {
    if (!meta || typeof meta !== "object") return code;
    if (!ast) {
      try {
        ast = acorn.parse(code, PARSE_OPTIONS);
      } catch {
        warnings.push("还原后的代码无法解析，已仅移除 ScanLatch 注入块");
        return code;
      }
    }
    const body = ast.body;

    if (meta.form === "expression" && typeof meta.upstream === "string") {
      const decl = body.find(
        (node) => node.type === "VariableDeclaration" && node.declarations.some((item) => item.id.type === "Identifier" && item.id.name === meta.upstream),
      );
      if (decl) {
        const declarator = decl.declarations.find((item) => item.id.type === "Identifier" && item.id.name === meta.upstream);
        if (declarator && declarator.init) {
          const eq = code.indexOf("=", decl.start);
          if (eq !== -1 && eq < declarator.init.start) {
            let restored = code;
            if (meta.semi === true) {
              // Undo the ";" added after an anonymous default function expression.
              const tail = declarator.init.end;
              if (restored[tail] === ";") restored = restored.slice(0, tail) + restored.slice(tail + 1);
            }
            return restored.slice(0, decl.start) + "export default" + restored.slice(eq + 1);
          }
        }
      }
      warnings.push("未找到临时入口变量，已移除包装但未还原 export default");
      return code;
    }

    if (meta.form === "function" && typeof meta.local === "string") {
      const decl = body.find(
        (node) => (node.type === "FunctionDeclaration" || node.type === "ClassDeclaration") && node.id && node.id.name === meta.local,
      );
      if (decl) return code.slice(0, decl.start) + "export default " + code.slice(decl.start);
      warnings.push("未找到原函数声明，已移除包装但未还原 export default function");
      return code;
    }

    if (meta.form === "specifier" && typeof meta.decl === "string" && typeof meta.restore === "string") {
      for (const node of body) {
        if (node.type === "ExportNamedDeclaration" && code.slice(node.start, node.end) === meta.decl) {
          return code.slice(0, node.start) + meta.restore + code.slice(node.end);
        }
      }
    }

    if ((meta.form === "specifier" || meta.form === "specifier-fallback") && typeof meta.local === "string") {
      warnings.push("未定位原始导出声明，已追加 export { … as default } 还原");
      return `${code}\nexport { ${meta.local} as default };\n`;
    }

    return code;
  }

  function stripInternal(source, cacheHint) {
    const warnings = [];
    const snippetScan = findBlockSpans(source, SNIPPET_BEGIN, SNIPPET_END, ["\r\n;", "\n;"]);
    if (snippetScan.error) {
      return { ok: false, error: { code: "unterminated_marker", message: "检测到 SCANLATCH_SNIPPET_BEGIN 但缺少结束标记，无法安全还原" } };
    }
    const wrapScan = findBlockSpans(source, WRAP_BEGIN, WRAP_END, ["\r\n;", "\n;", "\r\n", "\n"]);
    if (wrapScan.error) {
      return { ok: false, error: { code: "unterminated_marker", message: "检测到 SCANLATCH_WRAP_BEGIN 但缺少结束标记，无法安全还原" } };
    }
    const snippetSpans = snippetScan.spans;
    const wrapSpans = wrapScan.spans;
    if (snippetSpans.length === 0 && wrapSpans.length === 0) {
      return { ok: true, changed: false, code: source, removedSnippet: 0, removedWrap: 0, snippetPosition: null, warnings };
    }

    const allSpans = [...snippetSpans, ...wrapSpans].sort((a, b) => a.start - b.start);
    for (let i = 1; i < allSpans.length; i++) {
      if (allSpans[i].start < allSpans[i - 1].end) {
        return { ok: false, error: { code: "overlapping_markers", message: "ScanLatch 标记块相互重叠，无法安全还原" } };
      }
    }

    let meta = null;
    if (wrapSpans.length) {
      meta = readWrapMeta(source, wrapSpans[wrapSpans.length - 1]);
      if (!meta) meta = inferMetaFromAst(source);
    }

    let snippetBaseOffset = null;
    if (snippetSpans.length) {
      const span = snippetSpans[0];
      let removedBefore = 0;
      for (const other of allSpans) if (other.end <= span.start) removedBefore += other.end - other.start;
      snippetBaseOffset = span.start - removedBefore;
    }

    let code = removeSpans(source, allSpans);

    let baseAst = null;
    if (cacheHint && cacheHint.source === code && cacheHint.ast) baseAst = cacheHint.ast;
    if (!baseAst) {
      try {
        baseAst = acorn.parse(code, PARSE_OPTIONS);
      } catch {
        baseAst = null;
      }
    }

    let snippetPosition = null;
    if (snippetBaseOffset !== null) {
      const topIndex = baseAst ? topInsertIndex(code, baseAst) : -1;
      if (topIndex >= 0 && snippetBaseOffset === topIndex) snippetPosition = "top";
      else if (snippetBaseOffset >= code.length) snippetPosition = "bottom";
      else snippetPosition = topIndex >= 0 && snippetBaseOffset <= topIndex ? "top" : "bottom";
    }

    const beforeRestore = code;
    code = restoreLocalEdit(code, meta, warnings, baseAst);
    if (code !== beforeRestore) {
      // restoreLocalEdit rewrote the source (e.g. `const x = …` back to
      // `export default …`), so the AST parsed from before the edit is stale and
      // must never be handed back to inspectProgram(). Reuse a fresh cache hit
      // only when it is for the restored text; otherwise force a re-parse.
      if (cacheHint && cacheHint.source === code && cacheHint.ast) baseAst = cacheHint.ast;
      else baseAst = null;
    }

    return {
      ok: true,
      changed: true,
      code,
      ast: baseAst,
      removedSnippet: snippetSpans.length,
      removedWrap: wrapSpans.length,
      snippetPosition,
      warnings,
    };
  }

  function topInsertIndex(source, ast) {
    let index = 0;
    for (const node of ast.body) {
      if (node.type === "ImportDeclaration") index = Math.max(index, node.end);
      else if (node.type === "ExpressionStatement" && typeof node.directive === "string") index = Math.max(index, node.end);
    }
    if (index === 0 && source.startsWith("#!")) {
      const nl = source.indexOf("\n");
      index = nl === -1 ? source.length : nl + 1;
    }
    return index;
  }

  /**
   * Top insertion offset after local (default-export) edits: the same rule as
   * topInsertIndex(), computed from the original AST plus edit deltas so the
   * rewritten source never needs a second parse.
   */
  function topInsertIndexForEdits(source, ast, edits) {
    let index = 0;
    for (const node of ast.body) {
      if (node.type === "ImportDeclaration") index = Math.max(index, node.end);
      else if (node.type === "ExpressionStatement" && typeof node.directive === "string") index = Math.max(index, node.end);
    }
    if (index === 0 && source.startsWith("#!")) {
      const nl = source.indexOf("\n");
      index = nl === -1 ? source.length : nl + 1;
    }
    for (const edit of edits) {
      if (edit.end <= index) index += edit.text.length - (edit.end - edit.start);
    }
    return index;
  }

  function hasInjection(source) {
    return source.includes(SNIPPET_BEGIN) || source.includes(WRAP_BEGIN) || source.includes(SNIPPET_END) || source.includes(WRAP_END);
  }

  function snippetWrapperName(snippet) {
    if (snippetNameCache.has(snippet)) return snippetNameCache.get(snippet);
    let name = DEFAULT_WRAPPER;
    try {
      const ast = acorn.parse(snippet, PARSE_OPTIONS);
      for (const node of ast.body) {
        if (node.type === "VariableDeclaration") {
          for (const item of node.declarations) {
            if (item.id && item.id.type === "Identifier") {
              name = item.id.name;
              break;
            }
          }
        }
        if (node.type === "FunctionDeclaration" && node.id) name = node.id.name;
        if (node.type === "VariableDeclaration") break;
      }
    } catch {
      name = DEFAULT_WRAPPER;
    }
    snippetNameCache.set(snippet, name);
    return name;
  }

  /* -------------------------------- validation ------------------------------- */

  function validateMerged(code, expect) {
    const errors = [];
    let ast;
    try {
      ast = acorn.parse(code, PARSE_OPTIONS);
    } catch (error) {
      const raw = error && typeof error.message === "string" ? error.message : "parse error";
      return { ok: false, errors: [`产出无法通过 AST 解析：${raw}`], exportDefaultCount: 0 };
    }
    const defaults = ast.body.filter((node) => node.type === "ExportDefaultDeclaration");
    if (defaults.length !== 1) {
      errors.push(`产出必须恰好 1 个 export default（实际 ${defaults.length}）`);
    } else {
      const decl = defaults[0].declaration;
      const wrapped =
        decl.type === "CallExpression" &&
        decl.callee.type === "Identifier" &&
        decl.callee.name === expect.wrapper &&
        decl.arguments.length === 1 &&
        decl.arguments[0].type === "Identifier" &&
        decl.arguments[0].name === expect.wrapArg;
      if (!wrapped) errors.push("默认导出没有被 withScanLatch 包裹原入口");
    }
    const named = collectNamedExports(ast).slice().sort();
    const want = expect.expectedNamed.slice().sort();
    if (named.length !== want.length || named.some((item, index) => item !== want[index])) {
      errors.push("具名导出在拼接后发生变化");
    }
    const blocks = countOccurrences(code, SNIPPET_BEGIN);
    if (blocks !== 1 || countOccurrences(code, SNIPPET_END) !== 1) {
      errors.push(`snippet 标记块数量异常（begin=${blocks}）`);
    }
    if (countOccurrences(code, WRAP_BEGIN) !== 1) {
      errors.push("包装语句标记块数量异常");
    }
    const hasWrapperBinding = ast.body.some(
      (node) =>
        (node.type === "VariableDeclaration" && node.declarations.some((item) => item.id.type === "Identifier" && item.id.name === expect.wrapper)) ||
        (node.type === "FunctionDeclaration" && node.id && node.id.name === expect.wrapper),
    );
    if (!hasWrapperBinding) errors.push("未找到 withScanLatch 包装函数的顶层声明");
    return { ok: errors.length === 0, errors, exportDefaultCount: defaults.length, namedExports: named };
  }

  /* ---------------------------------- merge --------------------------------- */

  function merge(source, options = {}) {
    if (typeof source !== "string") throw new TypeError("merge(source, options): source must be a string");
    const snippet = typeof options.snippet === "string" ? options.snippet.replace(/\r\n/g, "\n").trim() : "";
    const position = options.position === "top" ? "top" : "bottom";
    const warnings = [];
    const input = { bytes: byteLength(source), lines: lineCount(source) };
    const fail = (error) => ({
      ok: false,
      error: {
        code: error.code || "error",
        message: error.message || String(error),
        line: error.line ?? null,
        column: error.column ?? null,
      },
      input,
      warnings,
    });

    if (!snippet) return fail({ code: "missing_snippet", message: "未提供 ScanLatch snippet" });

    let working = source;
    let removedOld = null;
    let strippedAst = null;
    if (hasInjection(source)) {
      const stripped = stripInternal(source, lastParseCache);
      if (!stripped.ok) return fail(stripped.error);
      working = stripped.code;
      strippedAst = stripped.ast || null;
      removedOld = {
        snippet: stripped.removedSnippet,
        wrap: stripped.removedWrap,
        position: stripped.snippetPosition,
      };
      for (const warning of stripped.warnings) if (warning) warnings.push(warning);
    }

    try {
      let ast;
      let info;
      if (lastParseCache && lastParseCache.source === working) {
        ast = lastParseCache.ast;
        info = lastParseCache.info;
      } else {
        ast = strippedAst || parseProgram(working);
        info = inspectProgram(working, ast);
        lastParseCache = { source: working, ast, info };
      }
      const used = collectIdentifiers(ast);
      const wrapper = pickName(DEFAULT_WRAPPER, used);
      used.add(wrapper);
      const upstream = pickName(DEFAULT_UPSTREAM, used);
      used.add(upstream);

      const edits = [];
      const changes = [];
      let meta;
      let wrapArg;

      const kwRewriteLabel = (node, removed, added, title) => {
        changes.push({
          key: "entry",
          title,
          line: node.loc.start.line,
          removed: truncate(removed),
          added: truncate(added),
        });
      };

      if (info.form === "expression") {
        const node = info.defaultNode;
        const kwEnd = exportDefaultKeywordEnd(working, node);
        if (kwEnd < 0) return fail({ code: "unsupported_export", message: "无法定位 export default 关键字" });
        const before = working.slice(node.start, kwEnd);
        // Keep whatever spacing/comments followed `default` so strip() can restore byte-exactly.
        const added = `const ${upstream} =`;
        edits.push({ start: node.start, end: kwEnd, text: added });
        if (info.anonymousFunction) {
          // `const x = function () {}` on a line before `(function(){})()` or
          // `[1].forEach(...)` would be glued into a call / member access by ASI.
          // The original `export default function () {}` statement needed no
          // semicolon; the rewritten const declaration does.
          edits.push({ start: node.declaration.end, end: node.declaration.end, text: ";" });
        }
        kwRewriteLabel(node, before, added, "改写默认导出：绑定临时入口变量");
        wrapArg = upstream;
        meta = info.anonymousFunction
          ? { v: 1, form: "expression", upstream, wrapper, semi: true }
          : { v: 1, form: "expression", upstream, wrapper };
      } else if (info.form === "function") {
        const node = info.defaultNode;
        const declStart = node.declaration.start;
        const before = working.slice(node.start, declStart);
        edits.push({ start: node.start, end: declStart, text: "" });
        kwRewriteLabel(node, before, "", `剥离 export default 前缀（保留 function ${info.local} 声明与提升）`);
        wrapArg = info.local;
        meta = { v: 1, form: "function", local: info.local, wrapper };
      } else {
        const declNode = info.exportDeclNode;
        const specNode = info.specNode;
        const specs = declNode.specifiers || [];
        const index = specs.indexOf(specNode);
        const before = working.slice(specNode.start, specNode.end);
        let newDeclText;
        if (specs.length === 1) {
          edits.push({ start: declNode.start, end: declNode.end, text: "export {};" });
          newDeclText = "export {};";
        } else if (index < specs.length - 1) {
          const next = specs[index + 1];
          edits.push({ start: specNode.start, end: next.start, text: "" });
          newDeclText = working.slice(declNode.start, specNode.start) + working.slice(next.start, declNode.end);
        } else {
          const prev = specs[index - 1];
          edits.push({ start: prev.end, end: specNode.end, text: "" });
          newDeclText = working.slice(declNode.start, prev.end) + working.slice(specNode.end, declNode.end);
        }
        changes.push({
          key: "entry",
          title: `从具名导出中移除默认项（${info.local}），保留其余具名导出`,
          line: declNode.loc.start.line,
          removed: truncate(before),
          added: truncate(newDeclText),
        });
        wrapArg = info.local;
        meta = {
          v: 1,
          form: "specifier",
          local: info.local,
          wrapper,
          decl: newDeclText,
          restore: working.slice(declNode.start, declNode.end),
        };
      }

      let text1;
      try {
        text1 = applyEdits(working, edits);
      } catch (error) {
        return fail({ code: "internal_error", message: `文本改写失败：${error.message}` });
      }

      const snippetDeclared = snippetWrapperName(snippet);
      const payload =
        wrapper === snippetDeclared
          ? snippet
          : `const ${wrapper} = (() => {\n${snippet}\nreturn ${snippetDeclared};\n})();`;

      const snippetIndex = position === "top" ? topInsertIndexForEdits(working, ast, edits) : text1.length;
      // Keep a CRLF file CRLF: injected blocks use the file's own line ending,
      // so re-merging / stripping a Windows-saved file stays byte-exact.
      const eol = source.includes("\r\n") ? "\r\n" : "\n";
      const withEol = (text) => (eol === "\n" ? text : text.replace(/\r\n/g, "\n").replace(/\n/g, eol));
      const snippetBlock = withEol(`\n;${SNIPPET_BEGIN}\n${payload}\n${SNIPPET_END}\n;`);
      const metaLine = `${WRAP_META_PREFIX}${safeJsonForComment(meta)}${WRAP_META_SUFFIX}`;
      const wrapBlock = withEol(`\n;${WRAP_BEGIN}\n${metaLine}\nexport default ${wrapper}(${wrapArg});\n${WRAP_END}\n`);
      const finalCode = text1.slice(0, snippetIndex) + snippetBlock + text1.slice(snippetIndex) + wrapBlock;

      changes.push({
        key: "snippet",
        title: "内联 ScanLatch snippet",
        line: position === "top" ? lineAt(text1, snippetIndex) : null,
        detail:
          position === "top"
            ? `插入位置：顶部（最后一条 import 之后，第 ${lineAt(text1, snippetIndex)} 行）`
            : "插入位置：底部（文件末尾，原代码行号不变）",
        removed: "",
        added: `${SNIPPET_BEGIN}\n… ScanLatch snippet ${byteLength(snippet)} 字节 / ${lineCount(snippet)} 行 …\n${SNIPPET_END}`,
      });
      changes.push({
        key: "wrap",
        title: "包裹原入口并导出",
        line: null,
        detail: null,
        removed: "",
        added: `export default ${wrapper}(${wrapArg});`,
      });

      const validation = validateMerged(finalCode, {
        wrapper,
        wrapArg,
        expectedNamed: info.namedExports,
      });
      if (!validation.ok) {
        return {
          ok: false,
          error: { code: "output_invalid", message: `产出校验失败：${validation.errors.join("；")}`, line: null, column: null },
          code: finalCode,
          validation,
          input,
          warnings,
        };
      }

      if (info.imports.bare.length) {
        warnings.push(`保留了 ${info.imports.bare.length} 条外部 import（${info.imports.bare.map((item) => item.spec).join(", ")}），请确保部署环境可解析这些模块`);
      }

      return {
        ok: true,
        code: finalCode,
        form: info.form,
        local: info.local ?? null,
        wrapArg,
        position,
        names: { wrapper, upstream },
        removedOld,
        changes,
        validation,
        input,
        output: { bytes: byteLength(finalCode), lines: lineCount(finalCode) },
        warnings,
      };
    } catch (error) {
      if (error instanceof MergerError) {
        return fail({ code: error.code, message: error.message, line: error.line ?? null, column: error.column ?? null });
      }
      throw error;
    }
  }

  /* --------------------------------- analyze -------------------------------- */

  function analyze(source) {
    const text = typeof source === "string" ? source : "";
    const bytes = byteLength(text);
    const lines = lineCount(text);
    const base = { bytes, lines };
    if (text.trim() === "") {
      return { ...base, status: "empty", code: "empty", message: "等待输入 worker.js" };
    }

    let working = text;
    let merged = null;
    let strippedAst = null;
    if (hasInjection(text)) {
      const stripped = stripInternal(text, lastParseCache);
      if (!stripped.ok) {
        return { ...base, status: "blocked", code: stripped.error.code, message: stripped.error.message };
      }
      working = stripped.code;
      strippedAst = stripped.ast || null;
      merged = {
        snippet: stripped.removedSnippet,
        wrap: stripped.removedWrap,
        position: stripped.snippetPosition,
      };
    }

    let ast;
    let info;
    try {
      if (lastParseCache && lastParseCache.source === working) {
        ast = lastParseCache.ast;
        info = lastParseCache.info;
      } else {
        ast = strippedAst || parseProgram(working);
        info = inspectProgram(working, ast);
        lastParseCache = { source: working, ast, info };
      }
    } catch (error) {
      if (error instanceof MergerError) {
        return {
          ...base,
          status: "blocked",
          code: error.code,
          message: error.message,
          line: error.line ?? null,
          column: error.column ?? null,
          merged,
        };
      }
      throw error;
    }

    const nonEmptyLines = text.split("\n").filter((line) => line.trim() !== "").length;
    const minified = bytes > 400 && (nonEmptyLines <= 3 || bytes / Math.max(1, nonEmptyLines) > 160);
    const obfuscated = (working.match(/\b_0x[0-9a-fA-F]{2,}\b/g) || []).length >= 3;
    const warnings = [];
    if (info.imports.bare.length) {
      warnings.push(`检测到 ${info.imports.bare.length} 条外部 import：${info.imports.bare.map((item) => item.spec).join(", ")}（原样保留）`);
    }

    return {
      ...base,
      status: merged ? "merged" : "ready",
      code: merged ? "merged" : "ok",
      message: merged ? "已接入 ScanLatch：可再次拼接升级，或一键还原" : "检测通过：ES Module Worker",
      form: info.form,
      local: info.local ?? null,
      imports: info.imports,
      namedExports: info.namedExports,
      minified,
      obfuscated,
      merged,
      warnings,
    };
  }

  /* ---------------------------------- strip --------------------------------- */

  function strip(source) {
    if (typeof source !== "string") throw new TypeError("strip(source): source must be a string");
    if (!hasInjection(source)) {
      return { ok: true, changed: false, code: source, removedSnippet: 0, removedWrap: 0, position: null, warnings: [] };
    }
    const result = stripInternal(source, lastParseCache);
    if (!result.ok) {
      return {
        ok: false,
        changed: false,
        code: source,
        removedSnippet: 0,
        removedWrap: 0,
        position: null,
        error: result.error,
        warnings: [],
      };
    }
    return {
      ok: true,
      changed: result.changed,
      code: result.code,
      removedSnippet: result.removedSnippet,
      removedWrap: result.removedWrap,
      position: result.snippetPosition,
      warnings: result.warnings,
    };
  }

  return { analyze, merge, strip, validateMerged, version: MERGER_VERSION };
}

/* =========================================================================
 * Path-rule validator (offline helper for the merger page).
 *
 * The rules mirror edge/src/path-policy.js so an administrator can paste the
 * three path variables BEFORE deploying and catch the same mistakes the Worker
 * would reject at boot: missing "/", ?query/#fragment, METHOD: in a pure-path
 * variable, lower-case methods, %-encoded traps and PUBLIC x ADMIN_ONLY
 * conflicts. Kept dependency-free so build-worker-merger.mjs can inline this
 * file verbatim as a classic <script>.
 * ========================================================================= */

const PATH_RULE_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const PATH_RULE_CONTROL = /[\u0000-\u001f\u007f]/;

/** Mirrors edge/src/path-policy.js validatePath(): returns the raw path or null. */
export function validateRulePath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.charAt(0) !== "/") return null;
  if (rawPath.length > 2048) return null;
  if (rawPath.indexOf("//") !== -1 || rawPath.indexOf("\\") !== -1) return null;
  const lower = rawPath.toLowerCase();
  const banned = ["%2e", "%2f", "%5c", "%00", "%3f", "%23", "%25"];
  for (let i = 0; i < banned.length; i += 1) {
    if (lower.indexOf(banned[i]) !== -1) return null;
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch (_) {
    return null;
  }
  if (decoded.indexOf("\\") !== -1 || decoded.indexOf("\0") !== -1) return null;
  if (/[\u0000-\u001f\u007f]/.test(decoded)) return null;
  const segments = decoded.split("/");
  for (let i = 0; i < segments.length; i += 1) {
    if (segments[i] === "." || segments[i] === "..") return null;
  }
  return rawPath;
}

/**
 * Validate one comma-separated list of pure path prefixes
 * (SCANLATCH_PROTECT_PATHS / SCANLATCH_ADMIN_ONLY_PATHS).
 * Returns { ok, paths, errors: [{ index, value, reason }], empty }.
 */
export function validateRulePathList(raw) {
  const errors = [];
  const paths = [];
  if (raw === undefined || raw === null) return { ok: true, paths, errors, empty: true };
  if (typeof raw !== "string") {
    return { ok: false, paths, errors: [{ index: 0, value: String(raw), reason: "not_text" }], empty: false };
  }
  const text = raw.trim();
  if (text === "") return { ok: true, paths, errors, empty: true };
  const pieces = text.split(",");
  for (let i = 0; i < pieces.length; i += 1) {
    const value = pieces[i].trim();
    if (value === "") {
      errors.push({ index: i, value: pieces[i], reason: "empty_entry" });
      continue;
    }
    if (value.indexOf("?") !== -1 || value.indexOf("#") !== -1) {
      errors.push({ index: i, value, reason: "query_or_fragment" });
      continue;
    }
    if (value.charAt(0) !== "/") {
      errors.push({ index: i, value, reason: /^[A-Za-z]+:/.test(value) ? "method_prefix_not_allowed" : "missing_slash" });
      continue;
    }
    if (value.indexOf(":") !== -1) {
      errors.push({ index: i, value, reason: "colon_not_allowed" });
      continue;
    }
    if (value.indexOf("..") !== -1) {
      errors.push({ index: i, value, reason: "dotdot" });
      continue;
    }
    if (PATH_RULE_CONTROL.test(value)) {
      errors.push({ index: i, value, reason: "control_char" });
      continue;
    }
    if (validateRulePath(value) !== value) {
      errors.push({ index: i, value, reason: "invalid_path" });
      continue;
    }
    const prefix = value.length > 1 ? value.replace(/\/+$/, "") || "/" : "/";
    if (prefix !== "/" && validateRulePath(prefix) !== prefix) {
      errors.push({ index: i, value, reason: "invalid_path" });
      continue;
    }
    if (paths.indexOf(prefix) === -1) paths.push(prefix);
  }
  return { ok: errors.length === 0, paths, errors, empty: false };
}

/**
 * Validate SCANLATCH_PUBLIC_PATHS (`METHOD:/exact/path` entries).
 * Returns { ok, entries: [{ method, path }], errors, empty }.
 */
export function validateRulePublicList(raw) {
  const errors = [];
  const entries = [];
  if (raw === undefined || raw === null) return { ok: true, entries, errors, empty: true };
  if (typeof raw !== "string") {
    return { ok: false, entries, errors: [{ index: 0, value: String(raw), reason: "not_text" }], empty: false };
  }
  const text = raw.trim();
  if (text === "") return { ok: true, entries, errors, empty: true };
  const pieces = text.split(",");
  for (let i = 0; i < pieces.length; i += 1) {
    const value = pieces[i].trim();
    if (value === "") {
      errors.push({ index: i, value: pieces[i], reason: "empty_entry" });
      continue;
    }
    const colon = value.indexOf(":");
    if (colon <= 0) {
      errors.push({ index: i, value, reason: "missing_method" });
      continue;
    }
    const rawMethod = value.slice(0, colon).trim();
    // Match the Worker parser: method names are case-insensitive and stored
    // upper-case (POST:/webhook and post:/webhook are the same rule).
    const method = rawMethod.toUpperCase();
    const path = value.slice(colon + 1).trim();
    if (PATH_RULE_METHODS.indexOf(method) === -1) {
      errors.push({ index: i, value, reason: "invalid_method" });
      continue;
    }
    if (path.charAt(0) !== "/") {
      errors.push({ index: i, value, reason: "missing_slash" });
      continue;
    }
    if (path.indexOf("?") !== -1 || path.indexOf("#") !== -1) {
      errors.push({ index: i, value, reason: "query_or_fragment" });
      continue;
    }
    if (validateRulePath(path) !== path) {
      errors.push({ index: i, value, reason: "invalid_path" });
      continue;
    }
    entries.push({ method, path });
  }
  return { ok: errors.length === 0, entries, errors, empty: false };
}

/** Segment-exact, case-insensitive prefix match on raw + single-decoded forms. */
function rulePathForms(value) {
  const forms = [String(value).toLowerCase()];
  try {
    const decoded = decodeURIComponent(value);
    if (decoded.toLowerCase() !== forms[0]) forms.push(decoded.toLowerCase());
  } catch (_) {
    /* malformed encoding: raw form only */
  }
  return forms;
}

export function rulePathHitsPrefix(rawPath, prefixes) {
  if (typeof rawPath !== "string" || rawPath.charAt(0) !== "/") return false;
  if (!Array.isArray(prefixes) || prefixes.length === 0) return false;
  const candidates = rulePathForms(rawPath);
  for (let i = 0; i < prefixes.length; i += 1) {
    const prefixForms = rulePathForms(prefixes[i]);
    for (let j = 0; j < prefixForms.length; j += 1) {
      const lowered = prefixForms[j];
      if (lowered === "/") return true;
      for (let k = 0; k < candidates.length; k += 1) {
        const candidate = candidates[k];
        if (candidate === lowered) return true;
        if (candidate.indexOf(lowered) === 0 && candidate.charAt(lowered.length) === "/") return true;
      }
    }
  }
  return false;
}

/**
 * Validate all three variables together and report PUBLIC x ADMIN_ONLY conflicts.
 * Returns { ok, protect, publicPaths, adminOnly, conflicts, errors: [message] }.
 */
export function validatePathRules(input) {
  const source = input && typeof input === "object" ? input : {};
  const protect = validateRulePathList(source.protectPaths === undefined ? "" : source.protectPaths);
  const publicPaths = validateRulePublicList(source.publicPaths === undefined ? "" : source.publicPaths);
  const adminOnly = validateRulePathList(source.adminOnlyPaths === undefined ? "" : source.adminOnlyPaths);
  const conflicts = [];
  if (adminOnly.paths.length > 0) {
    for (let i = 0; i < publicPaths.entries.length; i += 1) {
      const entry = publicPaths.entries[i];
      if (rulePathHitsPrefix(entry.path, adminOnly.paths)) {
        conflicts.push({ publicEntry: entry.method + ":" + entry.path, adminOnly: adminOnly.paths.filter(function (p) { return rulePathHitsPrefix(entry.path, [p]); }) });
      }
    }
  }
  const messages = [];
  const collect = function (label, result) {
    for (let i = 0; i < result.errors.length; i += 1) {
      const e = result.errors[i];
      messages.push(label + " 第 " + (e.index + 1) + " 项「" + String(e.value).trim().slice(0, 60) + "」：" + ruleReasonText(e.reason));
    }
  };
  collect("SCANLATCH_PROTECT_PATHS", protect);
  collect("SCANLATCH_PUBLIC_PATHS", publicPaths);
  collect("SCANLATCH_ADMIN_ONLY_PATHS", adminOnly);
  for (let i = 0; i < conflicts.length; i += 1) {
    messages.push("SCANLATCH_PUBLIC_PATHS 的「" + conflicts[i].publicEntry + "」命中 SCANLATCH_ADMIN_ONLY_PATHS「" + conflicts[i].adminOnly.join("、") + "」：启动将返回 503 conflicting_path_config");
  }
  return {
    ok: protect.ok && publicPaths.ok && adminOnly.ok && conflicts.length === 0,
    protect,
    publicPaths,
    adminOnly,
    conflicts,
    messages,
  };
}

function ruleReasonText(reason) {
  switch (reason) {
    case "empty_entry": return "空条目（多余的逗号）";
    case "query_or_fragment": return "不允许 ?query 或 #fragment";
    case "method_prefix_not_allowed": return "不支持 METHOD: 前缀，这里只填纯路径";
    case "missing_slash": return "必须以 / 开头";
    case "colon_not_allowed": return "路径中不允许冒号";
    case "dotdot": return "不允许 ..";
    case "control_char": return "包含控制字符";
    case "missing_method": return "缺少 METHOD: 前缀（例如 GET:/health）";
    case "invalid_method": return "方法不合法（仅允许大写 GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS）";
    case "invalid_path": return "路径非法或含编码陷阱（%2e/%2f/%5c/%00/%3f/%23/%25、//、\\）";
    default: return "非法条目";
  }
}

/**
 * Turn a pasted URL / request line / bare path into the raw path used by the
 * variables above. Never decodes: "/a%2fb" stays "/a%2fb" so the validator can
 * flag it.
 * Returns { ok, path, hadQuery, hadFragment, input }.
 */
export function urlToPath(input) {
  const raw = typeof input === "string" ? input.trim() : "";
  if (raw === "") return { ok: false, path: "", hadQuery: false, hadFragment: false, input: raw };
  let text = raw;
  // "GET https://host/path" / "POST /path" request lines
  const space = text.indexOf(" ");
  if (space > 0 && /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i.test(text.slice(0, space).trim())) {
    text = text.slice(space + 1).trim();
  }
  let hadFragment = false;
  const hash = text.indexOf("#");
  if (hash !== -1) {
    hadFragment = true;
    text = text.slice(0, hash);
  }
  let hadQuery = false;
  const question = text.indexOf("?");
  if (question !== -1) {
    hadQuery = true;
    text = text.slice(0, question);
  }
  const scheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.exec(text);
  if (scheme) {
    const rest = text.slice(scheme[0].length);
    const slash = rest.indexOf("/");
    text = slash === -1 ? "/" : rest.slice(slash);
  }
  if (text === "") text = "/";
  if (text.charAt(0) !== "/") text = "/" + text;
  return { ok: true, path: text, hadQuery, hadFragment, input: raw };
}
