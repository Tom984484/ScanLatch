package com.scanlatch.app.ui

import android.content.Context
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * Thin BiometricPrompt gate for high-risk operations (permanent grants, revoke,
 * block, admin key generation/reset) plus the CryptoObject path that unlocks
 * Keystore keys generated with setUserAuthenticationRequired(true).
 *
 * Two distinct capabilities:
 *  - [isAvailable] / [authenticate]: UI confirmation gate (biometric or device credential).
 *  - [isBiometricAvailable] / [authenticate] with a CryptoObject: strong biometric only,
 *    because hardware auth-bound keys are unlocked by BiometricPrompt.CryptoObject.
 */
object BiometricGate {
    private fun allowedAuthenticators(): Int =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL
        } else {
            Authenticators.BIOMETRIC_STRONG
        }

    /** Any allowed authenticator (strong biometric or device credential) is enrolled. */
    fun isAvailable(context: Context): Boolean {
        return try {
            BiometricManager.from(context).canAuthenticate(allowedAuthenticators()) ==
                BiometricManager.BIOMETRIC_SUCCESS
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Strong biometrics (fingerprint / face) are enrolled. Required to generate
     * or use hardware auth-bound Keystore keys and BiometricPrompt.CryptoObject.
     */
    fun isBiometricAvailable(context: Context): Boolean {
        return try {
            BiometricManager.from(context).canAuthenticate(Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
        } catch (_: Exception) {
            false
        }
    }

    /** UI-only confirmation gate (no CryptoObject). */
    fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        if (!isAvailable(activity)) {
            onError("本机未设置可用的强生物识别或设备凭据")
            return
        }
        if (activity.isFinishing || activity.isDestroyed) {
            onError("页面已关闭，请重试")
            return
        }
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    if (!activity.isFinishing && !activity.isDestroyed) onSuccess()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED -> onError("已取消身份验证")
                        else -> onError(errString.toString().ifBlank { "身份验证失败，请重试" })
                    }
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setAllowedAuthenticators(allowedAuthenticators())
                } else {
                    setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG)
                    setNegativeButtonText("取消")
                }
            }
            .build()
        try {
            prompt.authenticate(info)
        } catch (_: Exception) {
            onError("无法启动生物识别验证")
        }
    }

    /**
     * Hardware-layer unlock: hands [cryptoObject] (typically
     * BiometricPrompt.CryptoObject(signature)) to BiometricPrompt. On success the
     * callback receives the authenticated CryptoObject; its Signature is then
     * authorized to sign exactly once.
     *
     * Only BIOMETRIC_STRONG is allowed here: Android refuses DEVICE_CREDENTIAL
     * together with a CryptoObject for auth-bound keys.
     */
    fun authenticate(
        activity: FragmentActivity,
        cryptoObject: BiometricPrompt.CryptoObject,
        title: String,
        subtitle: String,
        onSuccess: (BiometricPrompt.CryptoObject?) -> Unit,
        onError: (String) -> Unit,
    ) {
        if (!isBiometricAvailable(activity)) {
            onError("本机未设置强生物识别（指纹/面部），无法解锁受保护的硬件密钥")
            return
        }
        if (activity.isFinishing || activity.isDestroyed) {
            onError("页面已关闭，请重试")
            return
        }
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    if (!activity.isFinishing && !activity.isDestroyed) {
                        onSuccess(result.cryptoObject)
                    } else {
                        onError("页面已关闭，请重试")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED -> onError("已取消身份验证")
                        else -> onError(errString.toString().ifBlank { "身份验证失败，请重试" })
                    }
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("取消")
            .build()
        try {
            prompt.authenticate(info, cryptoObject)
        } catch (_: Exception) {
            onError("无法启动生物识别验证")
        }
    }
}
