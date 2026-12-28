package com.scanlatch.app.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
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
 * Owns per-site Android Keystore P-256 keys.
 * StrongBox is attempted first (API 28+) and falls back to the TEE-backed
 * AndroidKeyStore provider. Private keys never leave the Keystore.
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

    fun getOrCreateKeyPair(alias: String): KeyPair {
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
        return generateFreshKeyPair(alias)
    }

    /** Used only for a brand-new site or explicit, biometric-gated admin key reset. */
    fun generateFreshKeyPair(alias: String): KeyPair {
        try {
            keyStore.deleteEntry(alias)
        } catch (e: KeyStoreException) {
            throw DeviceKeyException.Unavailable("无法重置 Keystore 密钥")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                val strongBoxSpec = KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                )
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(false)
                    .setIsStrongBoxBacked(true)
                    .build()
                generator.initialize(strongBoxSpec)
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
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
                .build()
            generator.initialize(spec)
            generator.generateKeyPair()
        } catch (e: Exception) {
            throw DeviceKeyException.Unavailable("无法生成 P-256 硬件密钥")
        }
    }

    /** Sign the UTF-8 payload; returns ASN.1 DER as produced by Android's SHA256withECDSA. */
    fun signDer(alias: String, payload: ByteArray): ByteArray {
        return try {
            val ks = keyStore
            val privateKey = ks.getKey(alias, null) as? PrivateKey
                ?: throw DeviceKeyException.Missing("站点密钥已丢失，请重新生成或重新申请")
            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(privateKey)
            signer.update(payload)
            signer.sign()
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效（生物识别信息可能已变更）")
        } catch (e: InvalidKeyException) {
            throw DeviceKeyException.PermanentlyInvalidated("硬件密钥已永久失效，请恢复密钥")
        } catch (e: UnrecoverableKeyException) {
            throw DeviceKeyException.Missing("站点密钥已丢失或被系统清除")
        } catch (e: KeyStoreException) {
            throw DeviceKeyException.Unavailable("Android Keystore 不可用")
        } catch (e: SignatureException) {
            throw DeviceKeyException.Unavailable("签名操作失败")
        } catch (e: DeviceKeyException) {
            throw e
        } catch (e: Exception) {
            throw DeviceKeyException.Unavailable("签名操作失败")
        }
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
