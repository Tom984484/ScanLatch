/**
 * ScanLatch cryptography helpers (WebCrypto only; no external packages).
 *
 * Wire signature format: Base64URL(IEEE P1363 r || s), 64 bytes = 86 chars.
 * The signed payload is the SPEC §3.3 block: the `scanlatch-v1` version line
 * followed by the 14 listed fields, joined with "\n" (15 lines total, no
 * trailing newline; empty fields are kept as empty lines).
 */

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const utf8 = (value) => encoder.encode(String(value));
export const fromUtf8 = (bytes) => decoder.decode(bytes);

export function b64urlEncode(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < data.length; i += 3) {
    const a = data[i];
    const hasB = i + 1 < data.length;
    const hasC = i + 2 < data.length;
    const b = hasB ? data[i + 1] : 0;
    const c = hasC ? data[i + 2] : 0;
    const triple = (a << 16) | (b << 8) | c;
    out += B64URL[(triple >>> 18) & 63];
    out += B64URL[(triple >>> 12) & 63];
    if (hasB) out += B64URL[(triple >>> 6) & 63];
    if (hasC) out += B64URL[triple & 63];
  }
  return out;
}

/** Strict, unpadded Base64URL decoder. Returns null for malformed input. */
export function b64urlDecode(text) {
  if (typeof text !== "string" || text.length === 0) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(text)) return null;
  if (text.length % 4 === 1) return null;
  const padding = (4 - (text.length % 4)) % 4;
  const padded = text + "=".repeat(padding);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const out = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < padded.length; i++) {
    const ch = padded[i];
    if (ch === "=") break;
    const index = alphabet.indexOf(ch === "-" ? "+" : ch === "_" ? "/" : ch);
    if (index < 0) return null;
    buffer = (buffer << 6) | index;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  // Reject non-canonical trailing bits so two strings cannot encode one signature.
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) return null;
  return new Uint8Array(out);
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomBytes(length) {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function randomToken(bytes = 32) {
  return b64urlEncode(randomBytes(bytes));
}

export async function sha256(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

export async function sha256B64url(bytes) {
  return b64urlEncode(await sha256(bytes));
}

export async function hmacSha256(secret, data) {
  const keyBytes = typeof secret === "string" ? utf8(secret) : secret;
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, typeof data === "string" ? utf8(data) : data);
  return new Uint8Array(sig);
}

export function constantTimeEqual(a, b) {
  const left = typeof a === "string" ? utf8(a) : a;
  const right = typeof b === "string" ? utf8(b) : b;
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array)) return false;
  // Compare a fixed number of bytes regardless of the first differing position.
  let diff = left.length ^ right.length;
  const max = Math.max(left.length, right.length);
  for (let i = 0; i < max; i++) {
    diff |= (left[i % (left.length || 1)] ?? 0) ^ (right[i % (right.length || 1)] ?? 0);
  }
  return diff === 0 && left.length === right.length;
}

/** Import an SPKI Base64URL public key and verify that it is ECDSA P-256. */
export async function importSpkiPublicKey(spkiB64url) {
  const bytes = b64urlDecode(spkiB64url);
  if (!bytes || bytes.length < 60 || bytes.length > 512) throw new Error("invalid_spki");
  const key = await crypto.subtle.importKey(
    "spki",
    bytes,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  return { key, bytes };
}

export async function deriveDeviceIdentity(spkiB64url) {
  const { key, bytes } = await importSpkiPublicKey(spkiB64url);
  const digest = await sha256(bytes);
  const deviceId = b64urlEncode(digest.slice(0, 16));
  const fingerprint = `${bytesToHex(digest.slice(0, 2)).toUpperCase()}-${bytesToHex(digest.slice(2, 4)).toUpperCase()}`;
  return { key, spkiBytes: bytes, deviceId, fingerprint };
}

export async function fingerprintFromSpki(spkiB64url) {
  const { spkiBytes } = await importSpkiPublicKey(spkiB64url);
  const digest = await sha256(spkiBytes);
  return `${bytesToHex(digest.slice(0, 2)).toUpperCase()}-${bytesToHex(digest.slice(2, 4)).toUpperCase()}`;
}

/**
 * Verify a 64-byte IEEE P1363 signature over the EXACT payload string.
 * @param {CryptoKey} publicKey
 */
export async function verifySignature(publicKey, signatureB64url, payload) {
  if (typeof signatureB64url !== "string") return false;
  const signature = b64urlDecode(signatureB64url);
  if (!signature || signature.length !== 64) return false;
  try {
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      signature,
      typeof payload === "string" ? utf8(payload) : payload,
    );
  } catch {
    return false;
  }
}

export async function signPayloadForTests(privateKey, payload) {
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    typeof payload === "string" ? utf8(payload) : payload,
  );
  return b64urlEncode(new Uint8Array(sig));
}

export const KID_RE = /^[a-zA-Z0-9_-]{4,24}$/;
const MAX_ADMIN_KEYS = 5;

/**
 * Parse SCANLATCH_ADMIN_KEYS (`kid1:spki_b64url,kid2:spki_b64url`).
 * Throws a plain Error on any syntax or key-material problem; config.js
 * converts that into the `invalid_admin_keys` fail-closed code.
 */
export async function parseAdminKeys(raw) {
  if (typeof raw !== "string") throw new Error("invalid_admin_keys");
  const trimmed = raw.trim();
  if (!trimmed) throw new Error("invalid_admin_keys");
  const parts = trimmed.split(",").map((p) => p.trim());
  if (parts.length < 1 || parts.length > MAX_ADMIN_KEYS) throw new Error("invalid_admin_keys");

  const entries = [];
  const seen = new Set();
  for (const part of parts) {
    if (!part) throw new Error("invalid_admin_keys");
    const colon = part.indexOf(":");
    if (colon <= 0 || colon !== part.lastIndexOf(":")) throw new Error("invalid_admin_keys");
    const kid = part.slice(0, colon);
    const spki = part.slice(colon + 1);
    if (!KID_RE.test(kid) || seen.has(kid)) throw new Error("invalid_admin_keys");
    const identity = await deriveDeviceIdentity(spki);
    seen.add(kid);
    entries.push({ kid, spki, key: identity.key, spkiBytes: identity.spkiBytes });
  }
  return { entries, hash: await sha256B64url(utf8(trimmed)), raw: trimmed };
}

/** Build the canonical signed payload from SPEC §3.3. */
export function buildPayload({
  actorId,
  action,
  origin,
  method,
  apiPath,
  sid = "",
  verifyCode = "",
  targetDeviceId = "",
  decision = "",
  grantExpMs = "",
  nonce,
  expMs,
  bodySha256,
}) {
  const grantLine = grantExpMs === null || grantExpMs === undefined ? "" : String(grantExpMs);
  return [
    "scanlatch-v1",
    "ES256",
    String(actorId ?? ""),
    String(action ?? ""),
    String(origin ?? ""),
    String(method ?? "").toUpperCase(),
    String(apiPath ?? ""),
    String(sid ?? ""),
    String(verifyCode ?? ""),
    String(targetDeviceId ?? ""),
    String(decision ?? ""),
    grantLine,
    String(nonce ?? ""),
    String(expMs ?? ""),
    String(bodySha256 ?? ""),
  ].join("\n");
}

export async function randomVerifyCode() {
  const n = crypto.getRandomValues(new Uint16Array(1))[0] % 10000;
  const digits = String(n).padStart(4, "0");
  return `${digits.slice(0, 2)}-${digits.slice(2)}`;
}

export function validNonce(nonce) {
  if (typeof nonce !== "string" || nonce.length < 22 || nonce.length > 86) return false;
  const bytes = b64urlDecode(nonce);
  return Boolean(bytes && bytes.length >= 16 && bytes.length <= 64);
}

export function validSid(sid) {
  if (typeof sid !== "string" || sid.length < 22 || sid.length > 86) return false;
  const bytes = b64urlDecode(sid);
  return Boolean(bytes && bytes.length >= 16 && bytes.length <= 64);
}

export function validDeviceId(id) {
  if (typeof id !== "string" || id.length !== 22) return false;
  const bytes = b64urlDecode(id);
  return Boolean(bytes && bytes.length === 16);
}

/* ------------------------- Browser-cookie helpers ------------------------- */

export async function hashBindCookie(rawCookieValue) {
  return sha256B64url(utf8(rawCookieValue));
}

/** Bind cookie wire value: <32-byte random token>.<HMAC(secret, "bind:"+token)>. */
export async function createBindCookie(secret) {
  const token = randomToken(32);
  const mac = b64urlEncode(await hmacSha256(secret, `bind:${token}`));
  const raw = `${token}.${mac}`;
  return { raw, hash: await hashBindCookie(raw) };
}

export async function verifyBindCookie(raw, secret) {
  if (typeof raw !== "string") return false;
  const dot = raw.indexOf(".");
  if (dot <= 0 || dot !== raw.lastIndexOf(".")) return false;
  const token = raw.slice(0, dot);
  const mac = raw.slice(dot + 1);
  if (b64urlDecode(token)?.length !== 32 || b64urlDecode(mac)?.length !== 32) return false;
  const expected = b64urlEncode(await hmacSha256(secret, `bind:${token}`));
  return constantTimeEqual(expected, mac);
}

/** Session cookie wire value: <session_id>.<HMAC(secret, "session:"+origin+":"+id)>. */
export async function signSessionCookie(sessionId, secret, origin) {
  const mac = b64urlEncode(await hmacSha256(secret, `session:${origin}:${sessionId}`));
  return `${sessionId}.${mac}`;
}

export async function verifySessionCookie(raw, secret, origin) {
  if (typeof raw !== "string") return null;
  const dot = raw.indexOf(".");
  if (dot <= 0 || dot !== raw.lastIndexOf(".")) return null;
  const sessionId = raw.slice(0, dot);
  const mac = raw.slice(dot + 1);
  if (!/^[A-Za-z0-9_-]+$/.test(sessionId) || !b64urlDecode(mac)) return null;
  const expected = b64urlEncode(await hmacSha256(secret, `session:${origin}:${sessionId}`));
  if (!constantTimeEqual(expected, mac)) return null;
  return sessionId;
}

/** Deterministic per-challenge session id prevents duplicate rows on concurrent polls. */
export async function deriveSessionId(secret, origin, sid) {
  return b64urlEncode(await hmacSha256(secret, `session-id:${origin}:${sid}`));
}

/* ------------------------------ Small helpers ----------------------------- */

export function cleanText(value, maxLength = 300) {
  if (typeof value !== "string") return "";
  return value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLength);
}

export function sanitizeRemark(value) {
  if (typeof value !== "string") return "";
  // Strip control characters/newlines, normalize whitespace, and cap at 100 chars.
  return value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 100);
}
