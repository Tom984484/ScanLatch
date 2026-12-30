package com.scanlatch.app.ui

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Counts the system dialogs that pause the hosting activity while they are on
 * screen: BiometricPrompt (unlock gate, write-action confirmations and the
 * CryptoObject signer), the camera permission dialog, and the keyguard
 * credential confirmation. MainActivity/Lifecycle ON_STOP must not lock the app
 * while one of these is still in flight — the prompt itself fires ON_STOP.
 *
 * Every acquisition returns an idempotent [Handle]: releasing twice is a no-op,
 * so callbacks, lifecycle observers and onDispose can all defensively release.
 */
object ActiveSystemPrompt {
    private val active = AtomicInteger(0)

    class Handle internal constructor() {
        private val released = AtomicBoolean(false)

        fun release() {
            if (released.compareAndSet(false, true)) {
                active.updateAndGet { if (it > 0) it - 1 else 0 }
            }
        }
    }

    fun acquire(): Handle {
        active.incrementAndGet()
        return Handle()
    }

    val isActive: Boolean
        get() = active.get() > 0
}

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
    private const val CREDENTIAL_REQUEST_CODE = 0x5CA7

    /** An in-flight Keyguard credential confirmation (API 26-29 fallback). */
    private class PendingCredential(
        activity: FragmentActivity,
        val handle: ActiveSystemPrompt.Handle,
        val onSuccess: () -> Unit,
        val onError: (String) -> Unit,
    ) {
        private val activityRef = WeakReference(activity)
        val activity: FragmentActivity? get() = activityRef.get()
        var observer: LifecycleEventObserver? = null
    }

    private var pendingCredential: PendingCredential? = null

    private fun keyguardManager(context: Context): KeyguardManager? =
        context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager

    /** True when a device credential (PIN / pattern / password) is configured. */
    fun isDeviceSecure(context: Context): Boolean {
        return try {
            keyguardManager(context)?.isDeviceSecure == true
        } catch (_: Exception) {
            false
        }
    }

    /** API 30+ is the first version where BiometricPrompt accepts DEVICE_CREDENTIAL. */
    private fun promptSupportsDeviceCredential(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R

    private fun allowedAuthenticators(): Int =
        if (promptSupportsDeviceCredential()) {
            Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL
        } else {
            Authenticators.BIOMETRIC_STRONG
        }

    /** Any allowed authenticator (strong biometric or device credential) is enrolled. */
    fun isAvailable(context: Context): Boolean {
        return try {
            if (BiometricManager.from(context).canAuthenticate(allowedAuthenticators()) ==
                BiometricManager.BIOMETRIC_SUCCESS
            ) {
                true
            } else {
                // API 26-29 has no BiometricPrompt device-credential mode; a secure
                // keyguard is still a valid gate (confirmed via KeyguardManager).
                !promptSupportsDeviceCredential() && isDeviceSecure(context)
            }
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
        // API 26-29: BiometricPrompt cannot combine with DEVICE_CREDENTIAL, so a
        // device secured only by PIN/pattern/password confirms through the
        // Keyguard credential screen instead of being locked out of every action.
        if (!promptSupportsDeviceCredential() && !isBiometricAvailable(activity)) {
            if (!confirmDeviceCredential(activity, title, subtitle, onSuccess, onError)) {
                onError("本机未设置可用的强生物识别或设备凭据")
            }
            return
        }
        // Build PromptInfo BEFORE taking the ActiveSystemPrompt handle: a throw
        // from Builder().build() must never leak an acquired handle.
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
        val handle = ActiveSystemPrompt.acquire()
        val settled = AtomicBoolean(false)
        val destroyObserver = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_DESTROY) {
                // Host destroyed while the prompt is still up: release the count.
                if (settled.compareAndSet(false, true)) handle.release()
            }
        }
        activity.lifecycle.addObserver(destroyObserver)
        val settle: () -> Unit = {
            if (settled.compareAndSet(false, true)) {
                handle.release()
                runCatching { activity.lifecycle.removeObserver(destroyObserver) }
            }
        }
        try {
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        settle()
                        if (!activity.isFinishing && !activity.isDestroyed) onSuccess()
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        super.onAuthenticationError(errorCode, errString)
                        settle()
                        when (errorCode) {
                            BiometricPrompt.ERROR_USER_CANCELED,
                            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                            BiometricPrompt.ERROR_CANCELED -> onError("已取消身份验证")
                            else -> onError(errString.toString().ifBlank { "身份验证失败，请重试" })
                        }
                    }
                },
            )
            prompt.authenticate(info)
        } catch (_: Exception) {
            settle()
            onError("无法启动生物识别验证")
        }
    }

    /** Release an in-flight Keyguard confirmation without invoking its callback. */
    private fun dropPendingCredential(pending: PendingCredential) {
        if (pendingCredential === pending) pendingCredential = null
        pending.observer?.let { observer ->
            runCatching { pending.activity?.lifecycle?.removeObserver(observer) }
        }
        pending.observer = null
        pending.handle.release()
    }

    /**
     * Keyguard device-credential confirmation (API 26-29 fallback). The result
     * is routed back by MainActivity.onActivityResult -> onActivityResult().
     */
    private fun confirmDeviceCredential(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ): Boolean {
        // Never overwrite an in-flight confirmation: release its handle and tell
        // the previous caller it was cancelled.
        pendingCredential?.let { old ->
            dropPendingCredential(old)
            old.onError("已取消身份验证")
        }
        var created: PendingCredential? = null
        return try {
            val km = keyguardManager(activity)
            if (km == null || !km.isDeviceSecure) return false
            val intent = km.createConfirmDeviceCredentialIntent(title, subtitle) ?: return false
            val handle = ActiveSystemPrompt.acquire()
            val pending = PendingCredential(activity, handle, onSuccess, onError)
            created = pending
            val observer = LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_DESTROY) {
                    // Host destroyed with the Keyguard screen still pending.
                    dropPendingCredential(pending)
                }
            }
            pending.observer = observer
            activity.lifecycle.addObserver(observer)
            pendingCredential = pending
            activity.startActivityForResult(intent, CREDENTIAL_REQUEST_CODE)
            true
        } catch (_: Exception) {
            // Release only the PendingCredential created by THIS call; a previous
            // caller's pending prompt must never be dropped by a failed retry.
            created?.let { dropPendingCredential(it) }
            false
        }
    }

    /** Called from FragmentActivity.onActivityResult after super. */
    fun onActivityResult(activity: FragmentActivity, requestCode: Int, resultCode: Int) {
        if (requestCode != CREDENTIAL_REQUEST_CODE) return
        val pending = pendingCredential ?: return
        if (pending.activity !== activity) return
        dropPendingCredential(pending)
        if (activity.isFinishing || activity.isDestroyed) return
        if (resultCode == Activity.RESULT_OK) pending.onSuccess() else pending.onError("已取消身份验证")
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
        // Build PromptInfo before acquiring the ActiveSystemPrompt handle so a
        // builder exception cannot leak the lock count.
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("取消")
            .build()
        val handle = ActiveSystemPrompt.acquire()
        val settled = AtomicBoolean(false)
        val destroyObserver = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_DESTROY) {
                if (settled.compareAndSet(false, true)) handle.release()
            }
        }
        activity.lifecycle.addObserver(destroyObserver)
        val settle: () -> Unit = {
            if (settled.compareAndSet(false, true)) {
                handle.release()
                runCatching { activity.lifecycle.removeObserver(destroyObserver) }
            }
        }
        try {
            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        settle()
                        if (!activity.isFinishing && !activity.isDestroyed) {
                            onSuccess(result.cryptoObject)
                        } else {
                            onError("页面已关闭，请重试")
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        super.onAuthenticationError(errorCode, errString)
                        settle()
                        when (errorCode) {
                            BiometricPrompt.ERROR_USER_CANCELED,
                            BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                            BiometricPrompt.ERROR_CANCELED -> onError("已取消身份验证")
                            else -> onError(errString.toString().ifBlank { "身份验证失败，请重试" })
                        }
                    }
                },
            )
            prompt.authenticate(info, cryptoObject)
        } catch (_: Exception) {
            settle()
            onError("无法启动生物识别验证")
        }
    }
}
