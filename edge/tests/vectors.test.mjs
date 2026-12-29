import test from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, verify as nodeVerify } from "node:crypto";
import { loadVectors } from "./helpers/test-helpers.mjs";
import {
  b64urlDecode,
  b64urlEncode,
  buildPayload,
  bytesToHex,
  deriveDeviceIdentity,
  fingerprintFromSpki,
  importSpkiPublicKey,
  sha256B64url,
  utf8,
  verifySignature,
} from "../src/crypto.js";
import { canonicalizeOrigin, sanitizeNext } from "../src/origin.js";

const vectors = loadVectors();

function lengthOfDer(buffer, offset) {
  const first = buffer[offset];
  if (first < 0x80) return { length: first, next: offset + 1 };
  const count = first & 0x7f;
  let length = 0;
  for (let i = 0; i < count; i++) length = (length << 8) | buffer[offset + 1 + i];
  return { length, next: offset + 1 + count };
}

function readInteger(buffer, offset) {
  assert.equal(buffer[offset], 0x02, "expected INTEGER tag");
  const { length, next } = lengthOfDer(buffer, offset + 1);
  let value = buffer.subarray(next, next + length);
  if (value.length > 1 && value[0] === 0) value = value.subarray(1);
  assert.ok(value.length <= 32, "ECDSA integer must fit in 32 bytes");
  return { value, next: next + length };
}

/** Reference DER -> fixed 64-byte P1363 (r || s) conversion used by the tests. */
function derToP1363(der) {
  assert.equal(der[0], 0x30, "expected SEQUENCE");
  const seq = lengthOfDer(der, 1);
  let offset = seq.next;
  const r = readInteger(der, offset);
  offset = r.next;
  const s = readInteger(der, offset);
  assert.equal(s.next, der.length, "unexpected trailing DER bytes");
  const out = new Uint8Array(64);
  out.set(r.value, 32 - r.value.length);
  out.set(s.value, 64 - s.value.length);
  return out;
}

test("vector keys: SPKI import, device_id and short fingerprint match SPEC §3.1", async () => {
  for (const [name, key] of Object.entries(vectors.keys)) {
    const imported = await importSpkiPublicKey(key.spki_b64url);
    assert.ok(imported.key, `${name} imports as P-256 SPKI`);
    const identity = await deriveDeviceIdentity(key.spki_b64url);
    assert.equal(identity.deviceId, key.device_id, `${name} device_id`);
    assert.equal(identity.deviceId.length, 22);
    assert.match(identity.deviceId, /^[A-Za-z0-9_-]{22}$/);
    assert.equal(identity.fingerprint, key.fingerprint, `${name} fingerprint`);
    assert.match(identity.fingerprint, /^[0-9A-F]{4}-[0-9A-F]{4}$/);
    assert.equal(await fingerprintFromSpki(key.spki_b64url), key.fingerprint, `${name} fingerprintFromSpki`);
  }
});

test("all signature vectors: payload, body hash, SPKI, DER→r||s and WebCrypto verification", async () => {
  assert.ok(vectors.signatures.length >= 4);
  for (const sig of vectors.signatures) {
    const key = vectors.keys[sig.signer];
    assert.ok(key, `${sig.name}: signer exists`);
    assert.equal(sig.origin, "https://panel.example.com");
    assert.equal(sig.method, "POST");
    assert.equal(sig.exp_ms, 1766930400000);

    const rebuilt = buildPayload({
      actorId: sig.actor_id,
      action: sig.action,
      origin: sig.origin,
      method: sig.method,
      apiPath: sig.api_path,
      sid: sig.sid,
      verifyCode: sig.verify_code,
      targetDeviceId: sig.target_device_id,
      decision: sig.decision,
      grantExpMs: sig.grant_exp_ms,
      nonce: sig.nonce,
      expMs: sig.exp_ms,
      bodySha256: sig.body_sha256_b64url,
    });
    assert.equal(rebuilt, sig.payload, `${sig.name}: canonical payload is byte-identical`);
    assert.equal(sig.payload.split("\n").length, 15, "version line + 14 fields = 15 lines");
    assert.equal(sig.payload.split("\n")[0], "scanlatch-v1");
    assert.equal(sig.payload.split("\n")[1], "ES256");

    const bodyHash = await sha256B64url(utf8(sig.request_body));
    assert.equal(bodyHash, sig.body_sha256_b64url, `${sig.name}: body_sha256`);

    const raw = b64urlDecode(sig.signature_p1363_b64url);
    assert.ok(raw);
    assert.equal(raw.length, 64, "P1363 signature is exactly 64 bytes");
    assert.equal(sig.signature_p1363_b64url.length, 86);
    assert.equal(bytesToHex(raw), sig.signature_p1363_hex);

    const der = Buffer.from(sig.signature_der_hex, "hex");
    const converted = derToP1363(der);
    assert.equal(bytesToHex(converted), sig.signature_p1363_hex, `${sig.name}: DER → r||s matches`);

    const imported = await importSpkiPublicKey(key.spki_b64url);
    assert.equal(await verifySignature(imported.key, sig.signature_p1363_b64url, sig.payload), true);
    assert.equal(
      await verifySignature(imported.key, b64urlEncode(converted), sig.payload),
      true,
    );
    assert.equal(await verifySignature(imported.key, sig.signature_p1363_b64url, `${sig.payload} `), false);

    // Independent check with Node OpenSSL: the DER vector is a real signature.
    const publicKey = createPublicKey({
      key: Buffer.from(key.spki_b64url, "base64url"),
      format: "der",
      type: "spki",
    });
    assert.equal(
      nodeVerify("sha256", Buffer.from(sig.payload, "utf8"), { key: publicKey, dsaEncoding: "der" }, der),
      true,
    );
    assert.equal(
      nodeVerify("sha256", Buffer.from(`${sig.payload}x`, "utf8"), { key: publicKey, dsaEncoding: "der" }, der),
      false,
    );
  }
});

test("request body hash binds all body fields, including member pubkey/remark", () => {
  const apply = vectors.signatures.find((sig) => sig.name === "device_access_apply");
  const parsed = JSON.parse(apply.request_body);
  assert.equal(parsed.device_pubkey, vectors.keys.device_member.spki_b64url);
  assert.equal(parsed.remark, "我的备用机");
  assert.equal(parsed.actor_id, vectors.keys.device_member.device_id);
});

test("origin normalization positive and negative vectors", () => {
  for (const item of vectors.origin_vectors.positive) {
    assert.equal(canonicalizeOrigin(item.input), item.expected, `positive: ${item.input}`);
  }
  for (const item of vectors.origin_vectors.negative) {
    assert.equal(canonicalizeOrigin(item.input), null, `negative: ${item.input}`);
  }
});

test("open-redirect guard / next sanitization vectors", () => {
  for (const item of vectors.next_vectors) {
    assert.equal(sanitizeNext(item.input, "https://panel.example.com"), item.expected, item.input);
  }
});
