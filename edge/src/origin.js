/**
 * Origin, path and redirect normalization shared by the edge gate.
 * All comparisons are performed against canonical, ASCII/Punycode origins.
 *
 * Path validation and prefix matching live in ./path-policy.js (single source
 * of truth) and are re-exported here for backwards compatibility.
 */

import {
  ProtectPathsError,
  matchesProtectPath,
  parseMethodPathList,
  parseProtectPaths,
  validatePath,
} from "./path-policy.js";

export { ProtectPathsError, matchesProtectPath, parseProtectPaths, validatePath };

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
 * Parse SCANLATCH_PUBLIC_PATHS: comma-separated METHOD:/exact/path entries.
 * Invalid entries are dropped (the resulting default is deny).
 */
export function parsePublicPaths(raw) {
  const result = new Set();
  const parsed = parseMethodPathList(raw);
  for (const entry of parsed.entries) result.add(`${entry.method}:${entry.path}`);
  return result;
}

export function matchesPublicPath(method, rawPath, publicPaths) {
  if (!publicPaths || typeof publicPaths.has !== "function") return false;
  return publicPaths.has(`${String(method).toUpperCase()}:${rawPath}`);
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

/**
 * True when the client prefers an HTML response over JSON. A text/html entry
 * needs a valid q > 0 (missing q defaults to 1; an invalid or <= 0 weight is
 * not acceptable) and must not rank below application/json.
 */
export function acceptsHtml(acceptHeader) {
  if (typeof acceptHeader !== "string") return false;
  let htmlQ = 0;
  let jsonQ = 0;
  for (const part of acceptHeader.split(",")) {
    const segments = part.split(";");
    const media = segments[0].trim().toLowerCase();
    if (media !== "text/html" && media !== "application/json") continue;
    let q = 1;
    for (const param of segments.slice(1)) {
      const eq = param.indexOf("=");
      if (eq < 0) continue;
      if (param.slice(0, eq).trim().toLowerCase() !== "q") continue;
      const value = Number(param.slice(eq + 1).trim());
      q = Number.isFinite(value) && value > 0 && value <= 1 ? value : 0;
      break;
    }
    if (media === "text/html") htmlQ = Math.max(htmlQ, q);
    else jsonQ = Math.max(jsonQ, q);
  }
  return htmlQ > 0 && htmlQ >= jsonQ;
}

export function isUpgradeRequest(request) {
  return Boolean(request.headers.get("Upgrade"));
}
