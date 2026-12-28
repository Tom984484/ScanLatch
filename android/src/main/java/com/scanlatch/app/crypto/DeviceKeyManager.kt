package com.scanlatch.app.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.PrivateKey
import java.security.ProviderException
import java.security.PublicKey
import java.security.Signature
import java.security.SignatureException
import java.security.UnrecoverableKeyException
import java.security.spec.ECGenParameterSpec

sealed class DeviceKeyException(message: String) : Exception(message) {
    class PermanentlyInvalidated(message: String) : DeviceKeyException(message)
    class Missing(message: String) : DeviceKeyException(message)
    class Unavailable(message: String) : DeviceKeyException(message)
}

/**
 * Signs a canonical payload and returns ASN.1 DER.
 * Implementations may suspend: keys generated with user authentication required
 * are unlocked by BiometricPrompt.CryptoObject before the signature is produced.
 */
interface PayloadSigner {
    suspend fun signDer(payload: ByteArray): ByteArray
}

/** Plain Keystore signer for member keys that are not hardware-bound to biometrics. */
class KeystorePayloadSigner(
    private val keys: DeviceKeyManager,
    private val alias: String,
) : PayloadSigner {
    override suspend fun signDer(payload: ByteArray): ByteArray = keys.signDer(alias, payload)
}

/**
 * Owns per-site Android Keystore P-256 keys.
 * StrongBox is attempted first (API 28+) and falls back to the TEE-backed
 * AndroidKeyStore provider. Private keys never leave the Keystore.
 *
 * Site keys are generated with [requireUserAuth] = false: they stay
 * StrongBox/TEE hardware-backed, while the app-level lock and the per-write
 * BiometricPrompt gate control use (no per-signature system prompt).
 *
 * Keys generated with [requireUserAuth] = true (legacy installs) are per-use auth bound:
 *   .setUserAuthenticationRequired(true)
 *   .setInvalidatedByBiometricEnrollment(true)
 * They can only sign after BiometricPrompt unlocks a CryptoObject(Signature).
 */
class DeviceKeyManager {
    private val keyStore: KeyStore
        get() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun aliasFor(origin: String): String {
        val digest = CryptoCodec.sha256(origin.toByteArray(Charsets.UTF_8))
        return "scanlatch_key_" + CryptoCodec.hex(digest.copyOfRange(0, 8)).lowercase()
    }

    fun hasKey(alias: String): Boolean = try {
        keyStore.containsAlias(alias)
    } catch (_: KeyStoreException) {
        false
    }

    /** True when the key was generated with setUserAuthenticationRequired(true). */
    fun isUserAuthRequired(alias: String): Boolean {
        return try {
            val ks = keyStore
            // KeyInfo is only exposed for the *private* key entry. Passing the
            // certificate's public key throws InvalidKeySpecException on Android,
            // which used to be swallowed below -> auth-bound keys were reported
            // as "not auth required" and signed directly (Key user not authenticated).
            val privateKey = ks.getKey(alias, null) as? PrivateKey ?: return false
            val factory = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(privateKey, KeyInfo::class.java) as? KeyInfo ?: return false
            info.isUserAuthenticationRequired
        } catch (_: Exception) {
            false
        }
    }

    /** Returns the existing public key; null only when no alias exists. Throws on invalidated keys. */
    fun publicKeyOrNull(alias: String): PublicKey? {
        val ks = try {
            keyStore
        } catch (e: KeyStoreException) {
            throw DeviceKeyException.Unavailable("Android Keystore 不可用")
        }
        val exists = try {
            ks.containsAlias(alias)
        } catch (e: KeyStoreException) {
            throw DeviceKeyException.Unavailable("Android Keystore 读取失败")
        }
        if (!exists) return null
        return try {
            val privateKey = ks.getKey(alias, null) as? PrivateKey
                ?: throw DeviceKeyException.Missing("站点密钥已丢失，请重新生成或重新申请")
            val certificate = ks.getCertificate(alias)
                ?: throw DeviceKeyException.Missing("站点密钥证书缺失，请重新生成或重新申请")
            if (privateKey.algorithm != "EC") throw DeviceKeyException.PermanentlyInvalidated("站点密钥类型异常，请恢复密钥")
            certificate.publicKey
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效（生物识别信息可能已变更）")
        } catch (e: UnrecoverableKeyException) {
            throw DeviceKeyException.Missing("站点密钥已丢失或被系统清除")
        } catch (e: KeyStoreException) {
            throw DeviceKeyException.Unavailable("Android Keystore 读取失败")
        } catch (e: InvalidKeyException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效，请恢复密钥")
        }
    }

    fun getOrCreateKeyPair(alias: String, requireUserAuth: Boolean = false): KeyPair {
        val existingPublic = publicKeyOrNull(alias)
        if (existingPublic != null) {
            return try {
                val privateKey = keyStore.getKey(alias, null) as? PrivateKey
                    ?: throw DeviceKeyException.Missing("站点密钥已丢失")
                KeyPair(existingPublic, privateKey)
            } catch (e: KeyPermanentlyInvalidatedException) {
                throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效（生物识别信息可能已变更）")
            } catch (e: UnrecoverableKeyException) {
                throw DeviceKeyException.Missing("站点密钥已丢失或被系统清除")
            } catch (e: KeyStoreException) {
                throw DeviceKeyException.Unavailable("Android Keystore 读取失败")
            } catch (e: InvalidKeyException) {
                throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效，请恢复密钥")
            }
        }
        return generateFreshKeyPair(alias, requireUserAuth)
    }

    private fun keySpec(alias: String, requireUserAuth: Boolean, strongBox: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(requireUserAuth)
        if (requireUserAuth) {
            // Per-use authentication: the key is invalidated if a new biometric is enrolled.
            builder.setInvalidatedByBiometricEnrollment(true)
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        return builder.build()
    }

    /**
     * Used only for a brand-new site, an explicit biometric-gated admin key reset,
     * or a TOFU member key (which may request hardware biometric binding when the
     * device supports it).
     */
    fun generateFreshKeyPair(alias: String, requireUserAuth: Boolean = false): KeyPair {
        try {
            keyStore.deleteEntry(alias)
        } catch (e: KeyStoreException) {
            throw DeviceKeyException.Unavailable("无法重置 Keystore 密钥")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                generator.initialize(keySpec(alias, requireUserAuth, strongBox = true))
                return generator.generateKeyPair()
            } catch (_: StrongBoxUnavailableException) {
                // Expected on devices without StrongBox; retry with TEE below.
            } catch (_: ProviderException) {
                // Some vendors surface StrongBox absence as ProviderException.
            } catch (_: InvalidAlgorithmParameterException) {
                // Retry with the TEE-backed provider below.
            }
        }
        return try {
            val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            generator.initialize(keySpec(alias, requireUserAuth, strongBox = false))
            generator.generateKeyPair()
        } catch (e: Exception) {
            throw DeviceKeyException.Unavailable("无法生成 P-256 硬件密钥")
        }
    }

    /**
     * Creates a Signature bound to the private key. For auth-required keys the
     * object is not yet authorized: hand it to BiometricPrompt.CryptoObject, then
     * call [signWithUnlocked] with the CryptoObject returned on success.
     */
    fun initSignature(alias: String): Signature {
        return try {
            val privateKey = keyStore.getKey(alias, null) as? PrivateKey
                ?: throw DeviceKeyException.Missing("站点密钥已丢失，请重新生成或重新申请")
            Signature.getInstance("SHA256withECDSA").apply { initSign(privateKey) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效（生物识别信息可能已变更）")
        } catch (e: UnrecoverableKeyException) {
            throw DeviceKeyException.Missing("站点密钥已丢失或被系统清除")
        } catch (e: KeyStoreException) {
            throw DeviceKeyException.Unavailable("Android Keystore 不可用")
        } catch (e: InvalidKeyException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效，请恢复密钥")
        } catch (e: DeviceKeyException) {
            throw e
        } catch (e: Exception) {
            throw DeviceKeyException.Unavailable("无法初始化签名")
        }
    }

    /** Completes a signature whose Signature object was unlocked by BiometricPrompt.CryptoObject. */
    fun signWithUnlocked(signature: Signature, payload: ByteArray): ByteArray {
        return try {
            signature.update(payload)
            signature.sign()
        } catch (e: UserNotAuthenticatedException) {
            throw DeviceKeyException.Unavailable("尚未完成生物识别解锁，请重试")
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效（生物识别信息可能已变更）")
        } catch (e: InvalidKeyException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效，请恢复密钥")
        } catch (e: SignatureException) {
            throw DeviceKeyException.Unavailable(signatureFailureMessage(e))
        } catch (e: DeviceKeyException) {
            throw e
        } catch (e: Exception) {
            throw DeviceKeyException.Unavailable(signatureFailureMessage(e))
        }
    }

    /** Sign the UTF-8 payload directly; only for keys without user-authentication binding. */
    fun signDer(alias: String, payload: ByteArray): ByteArray {
        return try {
            val ks = keyStore
            val privateKey = ks.getKey(alias, null) as? PrivateKey
                ?: throw DeviceKeyException.Missing("站点密钥已丢失，请重新生成或重新申请")
            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(privateKey)
            signer.update(payload)
            signer.sign()
        } catch (e: UserNotAuthenticatedException) {
            throw DeviceKeyException.Unavailable(
                "该密钥已绑定生物识别且尚未通过验证（${conciseReason(e).ifEmpty { "Key user not authenticated" }}），请重新验证后重试",
            )
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效（生物识别信息可能已变更）")
        } catch (e: InvalidKeyException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效，请恢复密钥")
        } catch (e: UnrecoverableKeyException) {
            throw DeviceKeyException.Missing("站点密钥已丢失或被系统清除")
        } catch (e: KeyStoreException) {
            throw DeviceKeyException.Unavailable("Android Keystore 不可用")
        } catch (e: SignatureException) {
            throw DeviceKeyException.Unavailable(signatureFailureMessage(e))
        } catch (e: DeviceKeyException) {
            throw e
        } catch (e: Exception) {
            throw DeviceKeyException.Unavailable(signatureFailureMessage(e))
        }
    }

    /**
     * Some vendors wrap the Keystore auth error in SignatureException.cause
     * (e.g. "Key user not authenticated"), so inspect the whole cause chain.
     */
    private fun isNotAuthenticated(e: Throwable): Boolean {
        var cursor: Throwable? = e
        val seen = HashSet<Throwable>()
        while (cursor != null && seen.add(cursor)) {
            if (cursor is UserNotAuthenticatedException) return true
            val message = cursor.message.orEmpty()
            if (message.contains("not authenticated", ignoreCase = true) ||
                message.contains("UserNotAuthenticated", ignoreCase = true) ||
                message.contains("未认证", ignoreCase = true)
            ) {
                return true
            }
            cursor = cursor.cause
        }
        return false
    }

    /** Last non-blank message in the cause chain, flattened and capped for the UI notice. */
    private fun conciseReason(e: Throwable): String {
        var cursor: Throwable? = e
        val seen = HashSet<Throwable>()
        var message = ""
        while (cursor != null && seen.add(cursor)) {
            val candidate = cursor.message.orEmpty().replace(Regex("\\s+"), " ").trim()
            if (candidate.isNotEmpty()) message = candidate
            cursor = cursor.cause
        }
        return if (message.length > 120) message.take(120) + "…" else message
    }

    private fun signatureFailureMessage(e: Throwable): String {
        if (isNotAuthenticated(e)) {
            val reason = conciseReason(e).ifEmpty { "Key user not authenticated" }
            return "生物识别解锁未生效（$reason），请重新验证后重试"
        }
        val reason = conciseReason(e)
        return if (reason.isEmpty()) "签名操作失败（硬件密钥未返回原因）" else "签名操作失败（$reason）"
    }

    fun deleteKey(alias: String) {
        try {
            val ks = keyStore
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        } catch (_: Exception) {
            // Best-effort cleanup only.
        }
    }
}
