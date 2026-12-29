/**
 * Single source of truth for path validation, normalization and prefix
 * matching. origin.js re-exports these helpers for backwards compatibility;
 * no other module may re-implement decoding or prefix comparison.
 *
 * Rules (frozen by ENGINEERING_GUIDELINES.md §2):
 *   - raw path first (rawPathOf), then AT MOST ONE decodeURIComponent();
 *   - hard rejects: > 2048 chars, not starting with "/", "//", "\", control
 *     chars / NUL, "." / ".." segments and the encoded forms %2e %2f %5c %00
 *     %3f %23 %25 (case-insensitive);
 *   - valid multi-byte UTF-8 percent-encoding (e.g. Chinese paths) is allowed;
 *   - prefix matching is case-insensitive and segment-boundary exact and is
 *     performed against BOTH the raw and the single-decoded form.
 */

export class PathPolicyError extends Error {
  constructor(code = "invalid_path") {
    super(code);
    this.name = "PathPolicyError";
    this.code = code;
  }
}

export class ProtectPathsError extends PathPolicyError {
  constructor() {
    super("invalid_protect_paths");
    this.name = "ProtectPathsError";
  }
}

/**
 * Reject ambiguous paths before any whitelist or route comparison.
 * Returns the raw path when safe, otherwise null.
 */
export function validatePath(rawPath) {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/")) return null;
  if (rawPath.length > 2048) return null;
  if (rawPath.includes("//") || rawPath.includes("\\")) return null;
  const lower = rawPath.toLowerCase();
  if (
    lower.includes("%2e") ||
    lower.includes("%2f") ||
    lower.includes("%5c") ||
    lower.includes("%00") ||
    lower.includes("%3f") ||
    lower.includes("%23") ||
    // Any "%25" is an encoded "%", i.e. a second round of percent-encoding
    // (e.g. /admin%252fusers -> /admin%2fusers -> /admin/users). Rejecting it
    // outright stops upstream double-decoding from turning a bypassed path
    // into a protected one (400 invalid_path).
    lower.includes("%25")
  ) {
    return null;
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return null;
  }
  if (decoded.includes("\\") || decoded.includes("\0")) return null;
  if (/[\u0000-\u001f\u007f]/.test(decoded)) return null;
  for (const segment of decoded.split("/")) {
    if (segment === "." || segment === "..") return null;
  }
  return rawPath;
}

/**
 * Validate one request path and return both safe forms used for matching:
 *   { raw, decoded }  — decoded is the SINGLE decodeURIComponent() pass.
 * Returns null for an invalid path (caller answers 400 invalid_path).
 */
export function normalizePath(rawPath) {
  const raw = validatePath(rawPath);
  if (raw === null) return null;
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    decoded = raw;
  }
  return Object.freeze({ raw, decoded });
}

/**
 * Case-insensitive, segment-boundary exact prefix match on ONE path form.
 *   matchSegmentPrefix("/admin", "/admin")   -> true
 *   matchSegmentPrefix("/admin/users", "/admin") -> true
 *   matchSegmentPrefix("/administrator", "/admin") -> false
 */
export function matchSegmentPrefix(path, prefix) {
  if (typeof path !== "string" || typeof prefix !== "string") return false;
  const candidate = path.toLowerCase();
  const lowered = prefix.toLowerCase();
  if (!candidate.startsWith("/") || !lowered.startsWith("/")) return false;
  if (lowered === "/") return true;
  if (candidate === lowered) return true;
  return candidate.startsWith(lowered) && candidate.charAt(lowered.length) === "/";
}

/** Lower-cased raw + single-decoded forms of a path (deduplicated). */
export function pathForms(rawPath) {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/")) return [];
  const forms = [rawPath.toLowerCase()];
  try {
    const decoded = decodeURIComponent(rawPath);
    if (typeof decoded === "string" && decoded.toLowerCase() !== forms[0]) {
      forms.push(decoded.toLowerCase());
    }
  } catch {
    // Malformed percent-encoding: only the raw form is compared.
  }
  return forms;
}

/**
 * True when [rawPath] hits any configured prefix. Both the request path and
 * the configured prefix are compared in raw + single-decoded form, lowering
 * case, so "/%61dmin" cannot slip past "/admin" and vice versa.
 */
export function matchesPathPrefix(rawPath, prefixes) {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/")) return false;
  if (!Array.isArray(prefixes) || prefixes.length === 0) return false;
  const candidates = pathForms(rawPath);
  if (candidates.length === 0) return false;
  for (const prefix of prefixes) {
    if (typeof prefix !== "string" || !prefix.startsWith("/")) continue;
    for (const form of pathForms(prefix)) {
      if (form === "/") return true;
      for (const candidate of candidates) {
        if (matchSegmentPrefix(candidate, form)) return true;
      }
    }
  }
  return false;
}

/**
 * SCANLATCH_PROTECT_PATHS semantics: null/undefined = protect the whole site,
 * "/" = every path, otherwise segment-exact prefix match.
 */
export function matchesProtectPath(rawPath, protectPaths) {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/")) return false;
  if (protectPaths === null || protectPaths === undefined) return true;
  if (!Array.isArray(protectPaths)) return false;
  return matchesPathPrefix(rawPath, protectPaths);
}

const PATH_RULE_CONTROL = /[\u0000-\u001f\u007f]/;

/**
 * Shared strict Fail-Closed parser for comma-separated pure path prefixes
 * (SCANLATCH_PROTECT_PATHS, SCANLATCH_ADMIN_ONLY_PATHS).
 * Returns null when unset/blank; throws [code] on any malformed entry.
 * Trailing slashes are stripped unless the entry is the root "/".
 */
export function parseCommaPaths(raw, options = {}) {
  const code = typeof options.code === "string" && options.code ? options.code : "invalid_protect_paths";
  const ErrorType = options.errorType || ((message) => new PathPolicyError(message));
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") throw ErrorType(code);
  const text = raw.trim();
  if (text === "") return null;
  const result = [];
  for (const piece of text.split(",")) {
    const entry = piece.trim();
    if (entry === "") throw ErrorType(code);
    if (!entry.startsWith("/")) throw ErrorType(code);
    if (entry.includes("?") || entry.includes("#") || entry.includes("\\") || entry.includes(":")) {
      throw ErrorType(code);
    }
    if (entry.includes("..")) throw ErrorType(code);
    if (PATH_RULE_CONTROL.test(entry)) throw ErrorType(code);
    if (validatePath(entry) !== entry) throw ErrorType(code);
    const prefix = entry.length > 1 ? entry.replace(/\/+$/, "") || "/" : "/";
    if (prefix !== "/" && validatePath(prefix) !== prefix) throw ErrorType(code);
    if (!result.includes(prefix)) result.push(prefix);
  }
  return Object.freeze(result);
}

/** SCANLATCH_PROTECT_PATHS parser (throws ProtectPathsError). */
export function parseProtectPaths(raw) {
  return parseCommaPaths(raw, {
    code: "invalid_protect_paths",
    errorType: (code) => new ProtectPathsError(code),
  });
}

const METHOD_RE = /^[A-Z]+$/;
const HTTP_METHODS = Object.freeze(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

/**
 * Parse a comma-separated `METHOD:/exact/path` list.
 * Returns { entries: [{ method, path }], errors: [{ index, value, reason }] }.
 *   - method is reported as written (callers that want case-insensitivity
 *     upper-case it themselves, exactly like the v1 SCANLATCH_PUBLIC_PATHS
 *     parser did);
 *   - options.strictMethods=true treats a lower-case method as an error.
 */
export function parseMethodPathList(raw, options = {}) {
  const entries = [];
  const errors = [];
  if (typeof raw !== "string" || raw.trim() === "") return { entries, errors };
  const strictMethods = options.strictMethods === true;
  raw.split(",").forEach((piece, index) => {
    const entry = piece.trim();
    if (!entry) {
      errors.push({ index, value: piece, reason: "empty_entry" });
      return;
    }
    const colon = entry.indexOf(":");
    if (colon <= 0) {
      errors.push({ index, value: entry, reason: "missing_method" });
      return;
    }
    const method = entry.slice(0, colon).trim();
    const path = entry.slice(colon + 1).trim();
    const normalizedMethod = method.toUpperCase();
    if (!METHOD_RE.test(normalizedMethod) || !HTTP_METHODS.includes(normalizedMethod)) {
      errors.push({ index, value: entry, reason: "invalid_method" });
      return;
    }
    if (strictMethods && method !== method.toUpperCase()) {
      errors.push({ index, value: entry, reason: "invalid_method" });
      return;
    }
    if (!path.startsWith("/")) {
      errors.push({ index, value: entry, reason: "missing_slash" });
      return;
    }
    if (path.includes("?") || path.includes("#")) {
      errors.push({ index, value: entry, reason: "query_or_fragment_not_allowed" });
      return;
    }
    if (path.includes("\\")) {
      errors.push({ index, value: entry, reason: "invalid_path" });
      return;
    }
    if (validatePath(path) !== path) {
      errors.push({ index, value: entry, reason: "invalid_path" });
      return;
    }
    entries.push({ method: normalizedMethod, path });
  });
  return { entries, errors };
}

/**
 * Validate an array (or comma-separated string) of policy path prefixes.
 * Returns { ok: true, paths } with normalized (trailing slash stripped,
 * de-duplicated) entries, or { ok: false, error: "invalid_path" }.
 */
export function validatePolicyPaths(input) {
  let list;
  if (Array.isArray(input)) list = input;
  else if (typeof input === "string") list = input.split(",");
  else return { ok: false, error: "invalid_path" };

  const paths = [];
  for (const item of list) {
    if (typeof item !== "string") return { ok: false, error: "invalid_path" };
    const value = item.trim();
    if (value === "" || value.length > 2048) return { ok: false, error: "invalid_path" };
    if (!value.startsWith("/")) return { ok: false, error: "invalid_path" };
    if (value.includes("?") || value.includes("#") || value.includes("\\") || value.includes(":")) {
      return { ok: false, error: "invalid_path" };
    }
    // ".." anywhere in a configured prefix is ambiguous; reject outright.
    if (value.includes("..")) return { ok: false, error: "invalid_path" };
    if (validatePath(value) !== value) return { ok: false, error: "invalid_path" };
    const prefix = value.length > 1 ? value.replace(/\/+$/, "") || "/" : "/";
    if (prefix !== "/" && validatePath(prefix) !== prefix) return { ok: false, error: "invalid_path" };
    if (!paths.includes(prefix)) paths.push(prefix);
  }
  return { ok: true, paths };
}

/**
 * Validate __scanlatch_policies.methods_json input: either exactly ["*"]
 * or a non-empty array of upper-case HTTP methods.
 */
export function validatePolicyMethods(input) {
  if (!Array.isArray(input) || input.length === 0) return { ok: false, error: "invalid_method" };
  if (input.length === 1 && input[0] === "*") return { ok: true, methods: ["*"] };
  const methods = [];
  for (const item of input) {
    if (typeof item !== "string" || !HTTP_METHODS.includes(item)) {
      return { ok: false, error: "invalid_method" };
    }
    if (!methods.includes(item)) methods.push(item);
  }
  return { ok: true, methods };
}

export const POLICY_ID_RE = /^[a-z0-9_-]{1,48}$/;
/** Reserved policy ids: `admin` and `default` are header labels, never templates. */
export const RESERVED_POLICY_IDS = Object.freeze(["admin", "default"]);

export function validPolicyId(value) {
  return typeof value === "string" && POLICY_ID_RE.test(value) && !RESERVED_POLICY_IDS.includes(value);
}
