package com.scanlatch.app.crypto

import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Pure-JVM protocol primitives shared by the app and unit tests.
 *
 * Wire format: Base64URL(IEEE P1363 r || s), 64 bytes = 86 chars.
 * Canonical payload: the SPEC §3.3 `scanlatch-v1` version line plus the 14
 * listed fields joined with "\n" (15 lines, no trailing newline).
 */
object CryptoCodec {
    private val secureRandom = SecureRandom()
    private val urlEncoder: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()
    private val urlDecoder: Base64.Decoder = Base64.getUrlDecoder()
    private val P256_ORDER =
        BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

    fun encodeBase64Url(bytes: ByteArray): String = urlEncoder.encodeToString(bytes)

    fun decodeBase64Url(text: String): ByteArray {
        require(
            text.isNotEmpty() &&
                text.length % 4 != 1 &&
                text.all { it.isLetterOrDigit() || it == '-' || it == '_' },
        ) {
            "invalid base64url"
        }
        val decoded = urlDecoder.decode(text)
        // Reject non-canonical encodings (e.g. non-zero trailing bits) by re-encoding.
        require(urlEncoder.encodeToString(decoded) == text) { "non-canonical base64url" }
        return decoded
    }

    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun bodySha256B64Url(body: ByteArray): String = encodeBase64Url(sha256(body))

    fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { String.format(Locale.ROOT, "%02X", it.toInt() and 0xFF) }

    data class DeviceIdentity(
        val spkiB64Url: String,
        val deviceId: String,
        val fingerprint: String,
    )

    /** device_id = Base64URL(SHA-256(spki)[0..16]); short fingerprint = first 4 bytes as XXXX-XXXX. */
    fun deriveDeviceIdentity(spkiBytes: ByteArray): DeviceIdentity {
        val digest = sha256(spkiBytes)
        val id = encodeBase64Url(digest.copyOfRange(0, 16))
        val fingerprint = hex(digest.copyOfRange(0, 2)) + "-" + hex(digest.copyOfRange(2, 4))
        return DeviceIdentity(
            spkiB64Url = encodeBase64Url(spkiBytes),
            deviceId = id,
            fingerprint = fingerprint,
        )
    }

    fun deriveDeviceIdentity(spkiB64Url: String): DeviceIdentity =
        deriveDeviceIdentity(decodeBase64Url(spkiB64Url))

    /** Parse an SPKI key and enforce ECDSA P-256 rather than accepting any EC curve. */
    fun parseSpkiPublicKey(spkiB64Url: String): ECPublicKey {
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decodeBase64Url(spkiB64Url)))
        val ec = key as? ECPublicKey ?: throw IllegalArgumentException("not an EC public key")
        val fieldSize = ec.params.curve.field.fieldSize
        val orderBits = ec.params.order.bitLength()
        if (fieldSize != 256 || orderBits != 256) {
            throw IllegalArgumentException("only P-256 SPKI keys are accepted")
        }
        if (ec.params.order != P256_ORDER || ec.params.cofactor != 1) {
            throw IllegalArgumentException("only P-256 SPKI keys are accepted")
        }
        return ec
    }

    /**
     * Convert Android/OpenSSL ASN.1 DER ECDSA-Sig-Value to fixed 64-byte r||s.
     * Each INTEGER is left-padded with zeroes to 32 bytes ("big-endian zero fill").
     */
    fun derEcdsaToP1363(der: ByteArray): ByteArray {
        require(der.size >= 8 && (der[0].toInt() and 0xFF) == 0x30) { "invalid DER sequence" }
        val (seqLength, seqStart) = readDerLength(der, 1)
        require(seqLength >= 0 && seqStart + seqLength == der.size) { "invalid DER sequence length" }
        val (r, afterR) = readDerInteger(der, seqStart)
        val (s, afterS) = readDerInteger(der, afterR)
        require(afterS == der.size) { "trailing DER bytes" }
        require(r.size in 1..32 && s.size in 1..32) { "ECDSA scalar larger than 32 bytes" }
        val out = ByteArray(64)
        System.arraycopy(r, 0, out, 32 - r.size, r.size)
        System.arraycopy(s, 0, out, 64 - s.size, s.size)
        return out
    }

    private fun readDerLength(data: ByteArray, start: Int): Pair<Int, Int> {
        require(start < data.size) { "truncated DER length" }
        val first = data[start].toInt() and 0xFF
        if (first < 0x80) return Pair(first, start + 1)
        val count = first and 0x7F
        require(count in 1..4 && start + 1 + count <= data.size) { "invalid DER length" }
        // Minimal length encoding: no leading zero octet, long form only for >= 128.
        require((data[start + 1].toInt() and 0xFF) != 0) { "non-minimal DER length" }
        var length = 0
        for (i in 0 until count) {
            length = (length shl 8) or (data[start + 1 + i].toInt() and 0xFF)
        }
        require(length >= 0x80) { "non-minimal DER length" }
        return Pair(length, start + 1 + count)
    }

    private fun readDerInteger(data: ByteArray, start: Int): Pair<ByteArray, Int> {
        require(start + 2 <= data.size) { "truncated DER integer" }
        require((data[start].toInt() and 0xFF) == 0x02) { "expected DER INTEGER" }
        val (length, valueStart) = readDerLength(data, start + 1)
        val valueEnd = valueStart + length
        require(length > 0 && valueEnd <= data.size) { "invalid DER integer length" }
        require((data[valueStart].toInt() and 0x80) == 0) { "negative DER integer" }
        // Minimal two's-complement INTEGER: a leading 0x00 is only valid when the next
        // byte has its sign bit set (0x00 0x80...), never as redundant padding.
        if ((data[valueStart].toInt() and 0xFF) == 0) {
            require(length > 1 && (data[valueStart + 1].toInt() and 0x80) != 0) {
                "non-minimal DER integer"
            }
            val value = data.copyOfRange(valueStart + 1, valueEnd)
            require(value.any { it.toInt() != 0 }) { "zero ECDSA scalar" }
            return Pair(value, valueEnd)
        }
        val value = data.copyOfRange(valueStart, valueEnd)
        require(value.any { it.toInt() != 0 }) { "zero ECDSA scalar" }
        return Pair(value, valueEnd)
    }

    fun buildSigningPayload(
        actorId: String,
        action: String,
        origin: String,
        method: String,
        apiPath: String,
        sid: String = "",
        verifyCode: String = "",
        targetDeviceId: String = "",
        decision: String = "",
        grantExpMs: Long? = null,
        nonce: String,
        expMs: Long,
        bodySha256: String,
    ): String = listOf(
        "scanlatch-v1",
        "ES256",
        actorId,
        action,
        origin,
        method.uppercase(Locale.ROOT),
        apiPath,
        sid,
        verifyCode,
        targetDeviceId,
        decision,
        grantExpMs?.toString() ?: "",
        nonce,
        expMs.toString(),
        bodySha256,
    ).joinToString("\n")

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun randomBytes(size: Int): ByteArray {
        val out = ByteArray(size)
        secureRandom.nextBytes(out)
        return out
    }

    fun randomToken(byteCount: Int): String = encodeBase64Url(randomBytes(byteCount))

    fun randomNonce(): String = randomToken(16)

    /** Generates a kid matching ^[a-zA-Z0-9_-]{4,24}$; 15 chars. */
    fun generateAdminKid(): String =
        "adm_" + randomToken(8).replace('-', 'x').replace('_', 'y')

    /** Defensive client-side version of the server's remark hygiene. */
    fun sanitizeRemark(input: String): String {
        val cleaned = buildString {
            for (ch in input) {
                when {
                    ch == '\n' || ch == '\r' || ch == '\t' -> append(' ')
                    ch.isISOControl() -> append(' ')
                    else -> append(ch)
                }
            }
        }
        return cleaned.trim().take(100)
    }

    /**
     * Text-field input filter: keeps literal spaces, maps newlines/tabs to a space,
     * drops other control characters and caps the length at 100. It never trims —
     * trimming is applied once at submit time by [sanitizeRemark].
     */
    fun filterRemarkInput(input: String): String {
        val cleaned = buildString {
            for (ch in input) {
                when {
                    ch == '\n' || ch == '\r' || ch == '\t' -> append(' ')
                    ch.isISOControl() -> Unit
                    else -> append(ch)
                }
            }
        }
        return cleaned.take(100)
    }
}
