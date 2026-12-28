package com.scanlatch.app

import com.scanlatch.app.crypto.CryptoCodec
import com.scanlatch.app.data.OriginNormalizer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * JVM unit tests run by GitHub Actions (never locally in the build sandbox).
 * They read the same cross-end vectors as edge/tests.
 */
class CryptoVectorsTest {
    private val vectors: JSONObject = loadVectors()

    private fun loadVectors(): JSONObject {
        val candidates = listOf(
            File("../vectors/SCANLATCH_TEST_VECTORS.json"),
            File("vectors/SCANLATCH_TEST_VECTORS.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
            ?: error("SCANLATCH_TEST_VECTORS.json not found from ${File(".").absolutePath}")
        return JSONObject(file.readText(Charsets.UTF_8))
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

    private fun optLongOrNull(obj: JSONObject, key: String): Long? {
        if (!obj.has(key) || obj.isNull(key)) return null
        return when (val value = obj.opt(key)) {
            is Number -> value.toLong()
            is String -> value.toLongOrNull()
            else -> null
        }
    }

    @Test
    fun vectorKeysMatchDeviceIdAndShortFingerprint() {
        val keys = vectors.getJSONObject("keys")
        val names = keys.keys()
        var count = 0
        while (names.hasNext()) {
            val name = names.next()
            val key = keys.getJSONObject(name)
            val spki = key.getString("spki_b64url")
            val identity = CryptoCodec.deriveDeviceIdentity(spki)
            assertEquals("$name device_id", key.getString("device_id"), identity.deviceId)
            assertEquals("$name fingerprint", key.getString("fingerprint"), identity.fingerprint)
            assertEquals(22, identity.deviceId.length)
            assertTrue(identity.fingerprint.matches(Regex("^[0-9A-F]{4}-[0-9A-F]{4}$")))
            // P-256 SPKI parses under JCA.
            assertNotNull(CryptoCodec.parseSpkiPublicKey(spki))
            count += 1
        }
        assertEquals(3, count)
    }

    @Test
    fun allSignatureVectorsMatchDerToP1363AndCanonicalPayload() {
        val signatures = vectors.getJSONArray("signatures")
        assertTrue(signatures.length() >= 4)
        for (i in 0 until signatures.length()) {
            val sig = signatures.getJSONObject(i)
            val name = sig.getString("name")
            val payload = CryptoCodec.buildSigningPayload(
                actorId = sig.getString("actor_id"),
                action = sig.getString("action"),
                origin = sig.getString("origin"),
                method = sig.getString("method"),
                apiPath = sig.getString("api_path"),
                sid = sig.optString("sid", ""),
                verifyCode = sig.optString("verify_code", ""),
                targetDeviceId = sig.optString("target_device_id", ""),
                decision = sig.optString("decision", ""),
                grantExpMs = optLongOrNull(sig, "grant_exp_ms"),
                nonce = sig.getString("nonce"),
                expMs = sig.getLong("exp_ms"),
                bodySha256 = sig.getString("body_sha256_b64url"),
            )
            assertEquals("$name canonical payload", sig.getString("payload"), payload)
            assertEquals("$name payload line count", 15, payload.split('\n').size)
            assertEquals("scanlatch-v1", payload.split('\n')[0])
            assertEquals("ES256", payload.split('\n')[1])

            val requestBody = sig.getString("request_body")
            assertEquals(
                "$name body_sha256",
                sig.getString("body_sha256_b64url"),
                CryptoCodec.bodySha256B64Url(requestBody.toByteArray(Charsets.UTF_8)),
            )

            val raw = CryptoCodec.derEcdsaToP1363(hexToBytes(sig.getString("signature_der_hex")))
            assertEquals("$name P1363 length", 64, raw.size)
            assertEquals(
                "$name P1363 hex",
                sig.getString("signature_p1363_hex").uppercase(),
                CryptoCodec.hex(raw),
            )
            val encoded = CryptoCodec.encodeBase64Url(raw)
            assertEquals("$name P1363 base64url", sig.getString("signature_p1363_b64url"), encoded)
            assertEquals("$name wire length", 86, encoded.length)
        }
    }

    @Test
    fun signatureVectorsIncludeEmptyFieldPlaceholders() {
        val signatures = vectors.getJSONArray("signatures")
        val apply = (0 until signatures.length())
            .map { signatures.getJSONObject(it) }
            .first { it.getString("name") == "device_access_apply" }
        val lines = apply.getString("payload").split('\n')
        assertEquals(15, lines.size)
        // access_apply has no sid / verify_code / target / decision / grant_exp values.
        assertEquals("", lines[7])
        assertEquals("", lines[8])
        assertEquals("", lines[9])
        assertEquals("", lines[10])
        assertEquals("", lines[11])
        assertTrue(lines[12].startsWith("nonce") || lines[12].isNotEmpty())
    }

    @Test
    fun originVectorsMatchEdgeNormalization() {
        val originVectors = vectors.getJSONObject("origin_vectors")
        val positive = originVectors.getJSONArray("positive")
        for (i in 0 until positive.length()) {
            val item = positive.getJSONObject(i)
            assertEquals(
                "positive origin ${item.getString("input")}",
                item.getString("expected"),
                OriginNormalizer.normalize(item.getString("input")),
            )
        }
        val negative = originVectors.getJSONArray("negative")
        for (i in 0 until negative.length()) {
            val item = negative.getJSONObject(i)
            assertNull(
                "negative origin ${item.getString("input")}",
                OriginNormalizer.normalize(item.getString("input")),
            )
        }
    }

    @Test
    fun adminKidAndRemarkSanitizerRespectProtocolLimits() {
        repeat(32) {
            val kid = CryptoCodec.generateAdminKid()
            assertTrue(kid, Regex("^[a-zA-Z0-9_-]{4,24}$").matches(kid))
        }
        val clean = CryptoCodec.sanitizeRemark("  第一行\n第二行\r\n" + "x".repeat(140))
        assertTrue(clean.length <= 100)
        assertTrue(!clean.contains('\n') && !clean.contains('\r'))
        assertEquals("第一行 第二行", CryptoCodec.sanitizeRemark("  第一行\n第二行\r\n"))
    }
}
