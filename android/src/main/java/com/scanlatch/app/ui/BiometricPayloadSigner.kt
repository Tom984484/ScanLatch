package com.scanlatch.app.ui

import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import com.scanlatch.app.crypto.DeviceKeyException
import com.scanlatch.app.crypto.DeviceKeyManager
import com.scanlatch.app.crypto.PayloadSigner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.security.Signature
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * [PayloadSigner] for Keystore keys generated with setUserAuthenticationRequired(true)
 * (administrator keys, and member keys created on biometric-capable devices).
 *
 * The private key is unlocked in hardware by BiometricPrompt.CryptoObject: the
 * Signature object is created first, handed to BiometricPrompt, and only the
 * authenticated CryptoObject returned on success can produce the signature.
 * A UI-only callback check would not be enough — without the CryptoObject the
 * Keystore itself throws UserNotAuthenticatedException on sign().
 *
 * Every call prompts once: the keys are per-use authenticated and invalidated
 * when new biometrics are enrolled.
 */
class BiometricPayloadSigner(
    private val activity: FragmentActivity,
    private val keys: DeviceKeyManager,
    private val alias: String,
    private val title: String,
    private val subtitle: String,
) : PayloadSigner {
    override suspend fun signDer(payload: ByteArray): ByteArray {
        val signature: Signature = keys.initSignature(alias)
        val unlocked: Signature = withContext(Dispatchers.Main) {
            suspendCancellableCoroutine<Signature> { continuation ->
                BiometricGate.authenticate(
                    activity = activity,
                    cryptoObject = BiometricPrompt.CryptoObject(signature),
                    title = title,
                    subtitle = subtitle,
                    onSuccess = { cryptoObject ->
                        val unlockedSignature = cryptoObject?.signature
                        if (continuation.isActive) {
                            if (unlockedSignature != null) {
                                continuation.resume(unlockedSignature)
                            } else {
                                continuation.resumeWithException(
                                    DeviceKeyException.Unavailable("生物识别未返回可用的签名对象"),
                                )
                            }
                        }
                    },
                    onError = { message ->
                        if (continuation.isActive) {
                            continuation.resumeWithException(DeviceKeyException.Unavailable(message))
                        }
                    },
                )
            }
        }
        return keys.signWithUnlocked(unlocked, payload)
    }
}
