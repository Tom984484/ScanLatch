/**
 * Origin, path and redirect normalization shared by the edge gate.
 * All comparisons are performed against canonical, ASCII/Punycode origins.
 */

const DEV_HTTP_HOSTS = new Set(["127.0.0.1", "localhost"]);
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CONTROL_OR_SPACE = /[\u0000-\u0020\u007f]/;

/**
 * Canonicalize an origin according to SPEC §3.2.
 * Returns null for anything that is not a safe, permitted origin.
 * Paths, queries and fragments are intentionally discarded.
 */
export function canonicalizeOrigin(input) {
  if (typeof input !== "string") return null;
  const raw = input.trim();
  if (raw.length === 0 || raw.length > 512 || CONTROL_OR_SPACE.test(raw)) return null;
  if (raw.includes("\\")) return null;

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//.exec(raw);
  if (!schemeMatch) return null;
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== "https" && scheme !== "http") return null;

  const afterScheme = raw.slice(schemeMatch[0].length);
  let end = afterScheme.length;
  for (const ch of ["/", "?", "#"]) {
    const i = afterScheme.indexOf(ch);
    if (i !== -1 && i < end) end = i;
  }
  const authority = afterScheme.slice(0, end);
  if (!authority || authority.includes("@") || authority.endsWith(".")) return null;

  let host;
  let portText = "";
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close === -1) return null;
    host = authority.slice(0, close + 1);
    const tail = authority.slice(close + 1);
    if (tail) {
      if (!tail.startsWith(":") || !/^\d{1,5}$/.test(tail.slice(1))) return null;
      portText = tail.slice(1);
    }
  } else {
    const firstColon = authority.indexOf(":");
    const lastColon = authority.lastIndexOf(":");
    if (firstColon !== lastColon) return null; // unbracketed IPv6 or malformed authority
    if (lastColon !== -1) {
      host = authority.slice(0, lastColon);
      portText = authority.slice(lastColon + 1);
      if (!/^\d{1,5}$/.test(portText)) return null;
    } else {
      host = authority;
    }
  }
  if (!host || host.includes("%") || host.endsWith(".")) return null;

  let asciiHost;
  if (host.startsWith("[")) {
    // Only canonicalize IPv6 literals through the URL parser.
    if (!/^\[[0-9a-fA-F:.]+\]$/.test(host)) return null;
    try {
      const parsed = new URL(`${scheme}://${host}/`).hostname;
      if (!parsed.startsWith("[") || !parsed.endsWith("]")) return null;
      asciiHost = parsed.toLowerCase();
    } catch {
      return null;
    }
    if (scheme === "http") return null; // HTTP exception is limited to 127.0.0.1 / localhost
  } else {
    if (host.includes(":")) return null;
    let url;
    try {
      // WHATWG URL performs IDNA/Punycode conversion and lowercases the host.
      url = new URL(`https://${host}/`);
    } catch {
      return null;
    }
    if (url.username !== "" || url.password !== "" || url.port !== "" || url.pathname !== "/") return null;
    asciiHost = url.hostname.toLowerCase();
    if (!asciiHost || asciiHost.length > 253 || asciiHost.endsWith(".")) return null;
    const labels = asciiHost.split(".");
    if (labels.length === 0) return null;
    for (const label of labels) {
      if (!HOST_LABEL.test(label)) return null;
    }
  }

  if (scheme === "http" && !DEV_HTTP_HOSTS.has(asciiHost)) return null;

  let port = portText === "" ? null : Number(portText);
  if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) return null;
  if ((scheme === "https" && port === 443) || (scheme === "http" && port === 80)) port = null;

  return `${scheme}://${asciiHost}${port === null ? "" : `:${port}`}`;
}

/** Extract the raw path exactly as received, before WHATWG URL dot-segment folding. */
export function rawPathOf(urlString) {
  if (typeof urlString !== "string") return null;
  const scheme = urlString.indexOf("://");
  if (scheme < 0) return null;
  const authorityStart = scheme + 3;
  let pathStart = -1;
  for (let i = authorityStart; i < urlString.length; i++) {
    const c = urlString[i];
    if (c === "/" || c === "?" || c === "#") {
      pathStart = i;
      break;
    }
  }
  if (pathStart === -1) return "/";
  if (urlString[pathStart] !== "/") return "/";
  let pathEnd = urlString.length;
  for (let i = pathStart; i < urlString.length; i++) {
    if (urlString[i] === "?" || urlString[i] === "#") {
      pathEnd = i;
      break;
    }
  }
  return urlString.slice(pathStart, pathEnd);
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
 * Parse SCANLATCH_PUBLIC_PATHS: comma-separated METHOD:/exact/path entries.
 * Invalid entries are dropped (the resulting default is deny).
 */
export function parsePublicPaths(raw) {
  const result = new Set();
  if (typeof raw !== "string" || raw.trim() === "") return result;
  for (const piece of raw.split(",")) {
    const entry = piece.trim();
    if (!entry) continue;
    const colon = entry.indexOf(":");
    if (colon <= 0) continue;
    const method = entry.slice(0, colon).trim().toUpperCase();
    const path = entry.slice(colon + 1).trim();
    if (!/^[A-Z]+$/.test(method) || !path.startsWith("/")) continue;
    if (path.includes("?") || path.includes("#") || path.includes("\\")) continue;
    if (validatePath(path) !== path) continue;
    result.add(`${method}:${path}`);
  }
  return result;
}

export function matchesPublicPath(method, rawPath, publicPaths) {
  if (!publicPaths || typeof publicPaths.has !== "function") return false;
  return publicPaths.has(`${String(method).toUpperCase()}:${rawPath}`);
}

export class ProtectPathsError extends Error {
  constructor() {
    super("invalid_protect_paths");
    this.name = "ProtectPathsError";
    this.code = "invalid_protect_paths";
  }
}

const PROTECT_PATH_CONTROL = /[\u0000-\u001f\u007f]/;

/**
 * Parse SCANLATCH_PROTECT_PATHS: comma-separated path prefixes such as
 * "/admin,/api/admin". Returns null when unset/blank, which keeps the default
 * "protect the whole site" behaviour (100% backwards compatible).
 *
 * Strict Fail-Closed: once the variable is configured, EVERY entry must be a
 * safe absolute path. Any entry that does not start with "/", contains
 * "?" / "#" / "\\" / ".." / control characters, or fails validatePath() throws
 * ProtectPathsError (config.js maps it to 503 invalid_protect_paths).
 * Trailing slashes are stripped unless the entry is the root "/".
 */
export function parseProtectPaths(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") throw new ProtectPathsError();
  const text = raw.trim();
  if (text === "") return null;
  const result = [];
  for (const piece of text.split(",")) {
    const entry = piece.trim();
    if (entry === "") throw new ProtectPathsError();
    if (!entry.startsWith("/")) throw new ProtectPathsError();
    if (entry.includes("?") || entry.includes("#") || entry.includes("\\")) throw new ProtectPathsError();
    if (entry.includes("..")) throw new ProtectPathsError();
    if (PROTECT_PATH_CONTROL.test(entry)) throw new ProtectPathsError();
    if (validatePath(entry) !== entry) throw new ProtectPathsError();
    const prefix = entry.length > 1 ? entry.replace(/\/+$/, "") || "/" : "/";
    if (prefix !== "/" && validatePath(prefix) !== prefix) throw new ProtectPathsError();
    if (!result.includes(prefix)) result.push(prefix);
  }
  return Object.freeze(result);
}

/**
 * Segment-exact prefix match against the request path.
 *   null/undefined -> true  (variable unset: protect the whole site)
 *   "/"            -> true  (every path)
 *   "/admin"       -> matches "/admin" and "/admin/..." but NEVER "/administrator"
 *
 * Hardened against encoding/case bypasses:
 *   - matches BOTH the raw path and its single decodeURIComponent() form
 *     (either one hitting a protected prefix marks the request protected), so
 *     "/%61dmin" and "/%61dmin/users" can never slip past "/admin";
 *   - the CONFIGURED PREFIX is decoded the same way, so a prefix written as
 *     "/%61dmin" still protects "/admin" (and "/%61dmin" itself);
 *   - comparisons are case-insensitive (".toLowerCase()"), so "/ADMIN" and
 *     "/Admin/panel" are protected too.
 * Double-encoded input (containing "%25") never reaches this function: it is
 * rejected earlier by validatePath() as 400 invalid_path.
 */
export function matchesProtectPath(rawPath, protectPaths) {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/")) return false;
  if (protectPaths === null || protectPaths === undefined) return true;
  if (!Array.isArray(protectPaths)) return false;

  const candidates = [rawPath.toLowerCase()];
  try {
    const decoded = decodeURIComponent(rawPath);
    if (typeof decoded === "string" && decoded !== rawPath) candidates.push(decoded.toLowerCase());
  } catch {
    // Malformed percent-encoding: only the raw form is compared.
  }

  const candidateSet = new Set(candidates);
  for (const prefix of protectPaths) {
    if (typeof prefix !== "string" || !prefix.startsWith("/")) continue;
    const prefixForms = new Set([prefix.toLowerCase()]);
    try {
      const decodedPrefix = decodeURIComponent(prefix);
      if (typeof decodedPrefix === "string") prefixForms.add(decodedPrefix.toLowerCase());
    } catch {
      // Malformed prefix encoding: only the literal form is compared.
    }
    for (const lowered of prefixForms) {
      if (lowered === "/") return true;
      for (const candidate of candidateSet) {
        if (candidate === lowered) return true;
        if (candidate.startsWith(lowered) && candidate.charAt(lowered.length) === "/") return true;
      }
    }
  }
  return false;
}

/**
 * Prevent open redirects. Only same-origin absolute URLs under the configured
 * origin are accepted; the returned value is always a relative path.
 */
export function sanitizeNext(next, origin) {
  if (typeof next !== "string" || next.length === 0 || next.length > 2048) return "/";
  if (/[\u0000-\u001f\u007f]/.test(next)) return "/";
  let parsed;
  try {
    parsed = new URL(next, origin);
  } catch {
    return "/";
  }
  if (parsed.origin !== origin) return "/";
  const out = `${parsed.pathname}${parsed.search}${parsed.hash}`;
  if (!out.startsWith("/") || out.startsWith("//") || out.startsWith("/\\")) return "/";
  return out;
}

export function acceptsHtml(acceptHeader) {
  if (typeof acceptHeader !== "string") return false;
  return acceptHeader.toLowerCase().split(",").some((part) => {
    const media = part.split(";")[0].trim();
    return media === "text/html";
  });
}

export function isUpgradeRequest(request) {
  return Boolean(request.headers.get("Upgrade"));
}
