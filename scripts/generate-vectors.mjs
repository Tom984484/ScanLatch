#!/usr/bin/env node
/**
 * Regenerate vectors/SCANLATCH_TEST_VECTORS.json using WebCrypto only.
 * Run from the ScanLatch repository root:
 *   node scripts/generate-vectors.mjs
 *
 * The generated keys are throwaway test vectors, never production keys.
 */

import { writeFile, mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  b64urlEncode,
  buildPayload,
  bytesToHex,
  deriveDeviceIdentity,
  sha256B64url,
  utf8,
} from "../edge/src/crypto.js";
import { canonicalizeOrigin, sanitizeNext } from "../edge/src/origin.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, "..");
const subtle = globalThis.crypto.subtle;
const ORIGIN = "https://panel.example.com";

function lengthBytes(n) {
  return n < 128 ? [n] : [0x81, n & 0xff];
}

function derInteger(bytes) {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start++;
  let value = Array.from(bytes.slice(start));
  if (value[0] & 0x80) value = [0x00, ...value];
  return [0x02, ...lengthBytes(value.length), ...value];
}

/** Convert 64-byte P1363 r||s to ASN.1 DER ECDSA-Sig-Value. */
function p1363ToDer(raw) {
  const r = derInteger(raw.slice(0, 32));
  const s = derInteger(raw.slice(32, 64));
  const body = [...r, ...s];
  return Uint8Array.from([0x30, ...lengthBytes(body.length), ...body]);
}

async function makeKey() {
  const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = new Uint8Array(await subtle.exportKey("spki", pair.publicKey));
  const spkiB64 = b64urlEncode(spki);
  const identity = await deriveDeviceIdentity(spkiB64);
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    spkiB64,
    deviceId: identity.deviceId,
    fingerprint: identity.fingerprint,
  };
}

async function makeSignatureVector({ name, signerKey, signerName, action, apiPath, actorId, bodyFields, payloadFields }) {
  const requestBody = JSON.stringify(bodyFields);
  const bodyBytes = utf8(requestBody);
  const bodySha = await sha256B64url(bodyBytes);
  const payload = buildPayload({
    actorId,
    action,
    origin: ORIGIN,
    method: "POST",
    apiPath,
    sid: payloadFields.sid ?? "",
    verifyCode: payloadFields.verifyCode ?? "",
    targetDeviceId: payloadFields.targetDeviceId ?? "",
    decision: payloadFields.decision ?? "",
    grantExpMs: payloadFields.grantExpMs ?? "",
    nonce: bodyFields.nonce,
    expMs: bodyFields.exp_ms,
    bodySha256: bodySha,
  });
  const raw = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signerKey.privateKey, utf8(payload)));
  if (raw.length !== 64) throw new Error("Unexpected WebCrypto ECDSA signature length");
  const der = p1363ToDer(raw);
  const verifiedRaw = await subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    signerKey.publicKey,
    raw,
    utf8(payload),
  );
  const verifiedDerSignature = await subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    signerKey.publicKey,
    raw,
    utf8(payload),
  );
  if (!verifiedRaw || !verifiedDerSignature) throw new Error("Self-verification failed");
  return {
    name,
    signer: signerName,
    action,
    method: "POST",
    api_path: apiPath,
    origin: ORIGIN,
    actor_id: actorId,
    sid: payloadFields.sid ?? "",
    verify_code: payloadFields.verifyCode ?? "",
    target_device_id: payloadFields.targetDeviceId ?? "",
    decision: payloadFields.decision ?? "",
    grant_exp_ms: payloadFields.grantExpMs ?? "",
    nonce: bodyFields.nonce,
    exp_ms: bodyFields.exp_ms,
    request_body: requestBody,
    body_sha256_b64url: bodySha,
    payload,
    signature_p1363_b64url: b64urlEncode(raw),
    signature_p1363_hex: bytesToHex(raw),
    signature_der_hex: bytesToHex(der),
  };
}

function fixedNonce(seed) {
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = (seed * 31 + i * 7 + 3) & 0xff;
  return b64urlEncode(bytes);
}

async function main() {
  const adminPrimary = await makeKey();
  const adminBackup = await makeKey();
  const device = await makeKey();
  const sid = b64urlEncode(Uint8Array.from([0x91, 0x2a, 0x7c, 0x33, 0xd4, 0x18, 0x55, 0xaa, 0x0e, 0x61, 0xf0, 0x9d, 0x42, 0xbb, 0x27, 0xc8]));
  const expMs = 1766930400000;

  const signatures = [];
  signatures.push(await makeSignatureVector({
    name: "admin_login_approve",
    signerKey: adminPrimary,
    signerName: "admin_primary",
    action: "login_approve",
    apiPath: "/__scanlatch/approve",
    actorId: "admin-primary",
    bodyFields: {
      actor_id: "admin-primary",
      sid,
      verify_code: "48-92",
      nonce: fixedNonce(1),
      exp_ms: expMs,
    },
    payloadFields: { sid, verifyCode: "48-92" },
  }));

  signatures.push(await makeSignatureVector({
    name: "device_access_apply",
    signerKey: device,
    signerName: "device_member",
    action: "access_apply",
    apiPath: "/__scanlatch/apply",
    actorId: device.deviceId,
    bodyFields: {
      actor_id: device.deviceId,
      device_pubkey: device.spkiB64,
      remark: "我的备用机",
      nonce: fixedNonce(2),
      exp_ms: expMs,
    },
    payloadFields: {},
  }));

  signatures.push(await makeSignatureVector({
    name: "admin_decide_approve",
    signerKey: adminBackup,
    signerName: "admin_backup",
    action: "admin_decide",
    apiPath: "/__scanlatch/admin/decide",
    actorId: "admin-backup",
    bodyFields: {
      actor_id: "admin-backup",
      target_device_id: device.deviceId,
      decision: "approve",
      grant_exp_ms: 1767016800000,
      nonce: fixedNonce(3),
      exp_ms: expMs,
    },
    payloadFields: {
      targetDeviceId: device.deviceId,
      decision: "approve",
      grantExpMs: 1767016800000,
    },
  }));

  signatures.push(await makeSignatureVector({
    name: "device_login_approve",
    signerKey: device,
    signerName: "device_member",
    action: "login_approve",
    apiPath: "/__scanlatch/approve",
    actorId: device.deviceId,
    bodyFields: {
      actor_id: device.deviceId,
      device_pubkey: device.spkiB64,
      sid,
      verify_code: "48-92",
      nonce: fixedNonce(4),
      exp_ms: expMs,
    },
    payloadFields: { sid, verifyCode: "48-92" },
  }));

  const positiveInputs = [
    "https://panel.example.com",
    "HTTPS://Panel.Example.COM/",
    "https://panel.example.com:443/login?from=qr#frag",
    "https://Panel.Example.com:8443/app?x=1",
    "https://münich.example/",
    "http://127.0.0.1:8787/login",
    "http://localhost:80/",
  ];
  const originPositive = positiveInputs.map((input) => {
    const expected = canonicalizeOrigin(input);
    if (!expected) throw new Error(`Positive origin vector rejected: ${input}`);
    return { input, expected };
  });

  const negativeInputs = [
    "http://panel.example.com",
    "https://user@panel.example.com",
    "https://user:pass@panel.example.com",
    "https://panel.example.com./",
    "https://panel.example.com:0",
    "https://panel.example.com:70000",
    "ftp://panel.example.com",
    "javascript:alert(1)",
    "https://",
    "https://panel..example.com",
    "https://-bad.example.com",
    "https://bad_host.example.com",
    "https://例子.example:abc",
    "http://localhost.evil",
    " https://panel.example .com ",
  ];
  const originNegative = negativeInputs.map((input) => {
    if (canonicalizeOrigin(input) !== null) throw new Error(`Negative origin vector accepted: ${input}`);
    return { input, expected: null };
  });

  const nextInputs = [
    "/dashboard?tab=2",
    "/__scanlatch/login?next=%2Fok",
    "https://evil.example/steal",
    "//evil.example/steal",
    "https://panel.example.com.evil.example/",
    "javascript:alert(1)",
    "https://panel.example.com/dashboard?x=1#top",
    "/\\evil.example",
  ];
  const nextVectors = nextInputs.map((input) => ({ input, expected: sanitizeNext(input, ORIGIN) }));

  const vectors = {
    version: 1,
    algorithm: "ES256",
    note: "Throwaway ECDSA P-256 test vectors. Payload is the SPEC section 3.3 version line plus 14 fields, joined by newline (15 lines).",
    keys: {
      admin_primary: {
        kid: "admin-primary",
        role: "admin",
        spki_b64url: adminPrimary.spkiB64,
        device_id: adminPrimary.deviceId,
        fingerprint: adminPrimary.fingerprint,
      },
      admin_backup: {
        kid: "admin-backup",
        role: "admin",
        spki_b64url: adminBackup.spkiB64,
        device_id: adminBackup.deviceId,
        fingerprint: adminBackup.fingerprint,
      },
      device_member: {
        kid: null,
        role: "member",
        spki_b64url: device.spkiB64,
        device_id: device.deviceId,
        fingerprint: device.fingerprint,
      },
    },
    signatures,
    origin_vectors: {
      positive: originPositive,
      negative: originNegative,
    },
    next_vectors: nextVectors,
  };

  const out = resolve(root, "vectors/SCANLATCH_TEST_VECTORS.json");
  await mkdir(dirname(out), { recursive: true });
  await writeFile(out, `${JSON.stringify(vectors, null, 2)}\n`, "utf8");
  process.stdout.write(`Wrote ${out}\n`);
  process.stdout.write(`signatures=${signatures.length} origin+=${originPositive.length} origin-=${originNegative.length}\n`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
