package com.scanlatch.app.ui

import android.app.Application
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.scanlatch.app.crypto.CryptoCodec
import com.scanlatch.app.crypto.DeviceKeyException
import com.scanlatch.app.crypto.DeviceKeyManager
import com.scanlatch.app.crypto.KeystorePayloadSigner
import com.scanlatch.app.crypto.PayloadSigner
import com.scanlatch.app.data.AdminListData
import com.scanlatch.app.data.AdminSetup
import com.scanlatch.app.data.ApiException
import com.scanlatch.app.data.AuditEvent
import com.scanlatch.app.data.GrantInfo
import com.scanlatch.app.data.MemberStatusInfo
import com.scanlatch.app.data.OnlineSession
import com.scanlatch.app.data.OriginNormalizer
import com.scanlatch.app.data.PolicyTemplate
import com.scanlatch.app.data.ProbeInfo
import com.scanlatch.app.data.QrPayload
import com.scanlatch.app.data.ScanLatchApi
import com.scanlatch.app.data.SiteRecord
import com.scanlatch.app.data.SiteRole
import com.scanlatch.app.data.SiteStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong

data class KeyIdentity(
    val alias: String,
    val kid: String?,
    val deviceId: String,
    val fingerprint: String,
    val spkiB64: String,
    val requiresUserAuth: Boolean = false,
)

data class RecoveryState(
    val origin: String,
    val role: SiteRole,
    val message: String,
)

/** A scanlatch://approve payload queued until the app lock is unlocked. */
data class PendingDeepLink(
    val v: Int,
    val origin: String,
    val sid: String,
    val code: String,
    val exp: Long,
)

sealed interface ScanUiState {
    data object Idle : ScanUiState
    data class Loading(val origin: String? = null) : ScanUiState
    data class Approval(
        val origin: String,
        val qr: QrPayload,
        val probe: ProbeInfo,
        val identity: KeyIdentity,
        val site: SiteRecord,
        val role: String,
        val fromDeepLink: Boolean = false,
    ) : ScanUiState

    data class Tofu(
        val origin: String,
        val qr: QrPayload,
        val identity: KeyIdentity,
        val probe: ProbeInfo,
    ) : ScanUiState

    data class Pending(
        val origin: String,
        val message: String,
        val title: String = "已提交申请",
    ) : ScanUiState
    data class Rejected(val origin: String, val message: String) : ScanUiState
    data class Success(val origin: String, val role: String) : ScanUiState
    data class Error(val title: String, val message: String) : ScanUiState
}

/** Result of a site-wide purge + local cleanup attempt. */
sealed interface PurgeResult {
    data object Purged : PurgeResult
    /** Remote site is offline/unreachable: the UI may offer local-only cleanup. */
    data class Unreachable(val message: String) : PurgeResult
    data class Failed(val message: String) : PurgeResult
}

/** Result of notifying the site about a member leave + local cleanup. */
sealed interface MemberLeaveResult {
    /** Server acknowledged the leave/withdrawal and local state was removed. */
    data object Left : MemberLeaveResult
    /** Site unreachable: the UI may offer an authenticated local-only delete. */
    data class Unreachable(val message: String) : MemberLeaveResult
    data class Failed(val message: String) : MemberLeaveResult
}

/** Audit tab state: one filtered, cursor-paginated stream per admin site. */
data class AuditUiState(
    val items: List<AuditEvent> = emptyList(),
    val category: String = "all",
    val hasMore: Boolean = false,
    val nextBeforeId: Long? = null,
    val loading: Boolean = false,
    val loadingMore: Boolean = false,
    val error: String? = null,
)

sealed interface AuditDeleteResult {
    data class Done(val deleted: Int) : AuditDeleteResult
    data class Failed(val message: String) : AuditDeleteResult
}

/** v2 permission templates for one admin site. */
data class PolicyUiState(
    val items: List<PolicyTemplate> = emptyList(),
    val loading: Boolean = false,
    val error: String? = null,
)

/** v2 online sessions for one admin site (masked handles only). */
data class SessionUiState(
    val items: List<OnlineSession> = emptyList(),
    val loading: Boolean = false,
    val error: String? = null,
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val store = SiteStore(application)
    private val keyManager = DeviceKeyManager()
    private val api = ScanLatchApi()
    private val initialSites = store.loadSites()

    // Newest added site first; every later mutation keeps addedAt, so the order is stable.
    val sites = MutableStateFlow(sortSitesByAddedAtDesc(initialSites.sites))
    val storeError = MutableStateFlow(initialSites.error)
    val refreshing = MutableStateFlow(false)
    val adminData = MutableStateFlow<Map<String, AdminListData>>(emptyMap())
    val siteErrors = MutableStateFlow<Map<String, String>>(emptyMap())
    val adminLoading = MutableStateFlow(false)
    val adminError = MutableStateFlow<String?>(null)
    val lastSetup = MutableStateFlow<AdminSetup?>(null)
    val scanState = MutableStateFlow<ScanUiState>(ScanUiState.Idle)
    val recovery = MutableStateFlow<RecoveryState?>(null)
    val notice = MutableStateFlow<String?>(null)
    val auditState = MutableStateFlow(AuditUiState())
    val policyState = MutableStateFlow<Map<String, PolicyUiState>>(emptyMap())
    val sessionState = MutableStateFlow<Map<String, SessionUiState>>(emptyMap())

    /** Incremented by the Quick Settings tile / launcher shortcut to open the scanner. */
    val scannerRequest = MutableStateFlow(0)

    /** A Deep Link from an Intent waiting for the app lock to be unlocked. */
    val pendingDeepLink = MutableStateFlow<PendingDeepLink?>(null)

    private var scanJob: Job? = null

    /**
     * Monotonic scan generation. api.probe() is a blocking call, so cancel()
     * alone cannot stop an old probe from writing its result: every write path
     * compares its captured sequence against this value first.
     */
    private val scanSeq = AtomicLong(0L)

    fun requestScanner() {
        scannerRequest.value = scannerRequest.value + 1
    }

    fun consumeScannerRequest() {
        scannerRequest.value = 0
    }

    fun enqueueDeepLink(v: Int, origin: String, sid: String, code: String, exp: Long) {
        pendingDeepLink.value = PendingDeepLink(v, origin, sid, code, exp)
    }

    fun consumePendingDeepLink(): PendingDeepLink? {
        val pending = pendingDeepLink.value
        pendingDeepLink.value = null
        return pending
    }

    /** Sids already consumed by a deep link (idempotent across rebuilds/recomposition). */
    private val handledDeepLinkSids: MutableSet<String> = java.util.Collections.synchronizedSet(HashSet())

    @Volatile
    private var activityRef: FragmentActivity? = null

    fun attachActivity(activity: FragmentActivity) {
        activityRef = activity
    }

    fun detachActivity(activity: FragmentActivity) {
        if (activityRef === activity) activityRef = null
    }

    /** Server-calibrated millisecond clock; UI countdowns and grant expiry checks use this. */
    fun calibratedNow(): Long = api.calibratedNow()

    /** Same clock, isolated to one site's calibration (clocks are tracked per origin). */
    fun calibratedNow(origin: String): Long = api.calibratedNow(origin)

    /** True when this origin's signing key is hardware-bound to biometric authentication. */
    fun isHardwareBiometricBound(origin: String): Boolean =
        keyManager.isUserAuthRequired(keyManager.aliasFor(origin))

    fun clearStoreError() {
        storeError.value = null
    }

    fun setNotice(message: String?) {
        notice.value = message
    }

    fun clearNotice() {
        notice.value = null
    }

    fun clearSetup() {
        lastSetup.value = null
    }

    fun clearScan() {
        scanSeq.incrementAndGet()
        scanJob?.cancel()
        scanJob = null
        scanState.value = ScanUiState.Idle
    }

    fun dismissRecovery() {
        recovery.value = null
    }

    /**
     * Keys with hardware biometric binding (admin keys, and member keys created on
     * biometric-capable devices) are unlocked per signature via
     * BiometricPrompt.CryptoObject; other member keys sign directly in the Keystore.
     */
    private fun signerFor(alias: String, title: String, subtitle: String): PayloadSigner {
        if (!keyManager.isUserAuthRequired(alias)) return KeystorePayloadSigner(keyManager, alias)
        val activity = activityRef
            ?: throw DeviceKeyException.Unavailable("页面不可用，无法完成生物识别签名，请重试")
        if (!BiometricGate.isBiometricAvailable(activity)) {
            throw DeviceKeyException.Unavailable("本机未设置强生物识别（指纹/面部），无法解锁受生物识别保护的站点密钥")
        }
        return BiometricPayloadSigner(activity, keyManager, alias, title, subtitle)
    }

    /** Missing/invalidated keys lead to the recovery flow; cancelled prompts are only a notice. */
    private fun reportKeyProblem(origin: String, role: SiteRole, e: DeviceKeyException) {
        if (e is DeviceKeyException.Unavailable) {
            notice.value = e.message ?: "硬件密钥暂不可用，请重试"
        } else {
            recovery.value = RecoveryState(origin, role, e.message ?: "硬件密钥不可用")
        }
    }

    private fun buildIdentity(origin: String, kid: String?, requireExisting: Boolean): KeyIdentity {
        val alias = keyManager.aliasFor(origin)
        val publicKey = if (requireExisting) {
            keyManager.publicKeyOrNull(alias)
                ?: throw DeviceKeyException.Missing("该站点密钥已丢失，请重置管理员密钥或移除成员站点后重新扫码")
        } else {
            // Hardware-backed (StrongBox/TEE) P-256 key; the app-level lock and the
            // per-write BiometricPrompt gate authorize use, not per-signature auth.
            keyManager.getOrCreateKeyPair(alias, requireUserAuth = false).public
        }
        val encoded = publicKey.encoded
            ?: throw DeviceKeyException.Unavailable("无法读取站点公钥")
        val identity = CryptoCodec.deriveDeviceIdentity(encoded)
        return KeyIdentity(
            alias = alias,
            kid = kid,
            deviceId = identity.deviceId,
            fingerprint = identity.fingerprint,
            spkiB64 = identity.spkiB64Url,
            requiresUserAuth = keyManager.isUserAuthRequired(alias),
        )
    }

    private fun buildSetup(origin: String, identity: KeyIdentity, kid: String): AdminSetup =
        AdminSetup(
            origin = origin,
            kid = kid,
            fingerprint = identity.fingerprint,
            adminKeysLine = "$kid:${identity.spkiB64}",
            sessionSecret = CryptoCodec.randomToken(32),
        )

    private fun saveSites(updated: List<SiteRecord>) {
        val ordered = sortSitesByAddedAtDesc(updated)
        store.saveSites(ordered)
        sites.value = ordered
    }

    /**
     * Strictly increasing addedAt so two sites added in the same millisecond
     * still sort newest-first instead of colliding.
     */
    private fun newAddedAt(): Long {
        val latest = sites.value.maxOfOrNull { it.addedAt } ?: 0L
        return maxOf(System.currentTimeMillis(), latest + 1)
    }

    private fun updatePendingCount(origin: String, count: Int) {
        val snapshot = sites.value
        val updated = snapshot.map { if (it.origin == origin) it.copy(pendingCount = count) else it }
        if (updated != snapshot) saveSites(updated)
    }

    private fun updateMemberPending(origin: String, pending: Boolean) {
        val snapshot = sites.value
        val updated = snapshot.map {
            if (it.origin == origin && it.role == SiteRole.MEMBER) {
                it.copy(pending = pending, memberStatus = if (pending) "pending" else "active")
            } else {
                it
            }
        }
        if (updated != snapshot) saveSites(updated)
    }

    /**
     * Adopt the server-reported member state: pending <-> active/rejected/revoked/
     * blocked, plus siteName, mode and the effective policy template.
     */
    private fun applyMemberStatus(origin: String, info: MemberStatusInfo) {
        val snapshot = sites.value
        var changed = false
        val updated = snapshot.map { site ->
            if (site.origin != origin || site.role != SiteRole.MEMBER) {
                site
            } else {
                val serverName = info.siteName.trim()
                val normalizedMode = info.mode.trim().lowercase()
                var next = site.copy(
                    pending = info.status == "pending",
                    memberStatus = info.status,
                    memberPolicyId = info.policyId.orEmpty(),
                    memberPolicyName = info.policyName.orEmpty(),
                    memberExpiresAt = info.expiresAt,
                )
                if (!site.isCustomName && serverName.isNotEmpty() && next.displayName != serverName) {
                    next = next.copy(displayName = serverName)
                }
                if ((normalizedMode == "single" || normalizedMode == "multi") && next.mode != normalizedMode) {
                    next = next.copy(mode = normalizedMode)
                }
                if (next != site) changed = true
                next
            }
        }
        if (changed) saveSites(updated)
    }

    fun addAdminSite(input: String, siteNameInput: String = "") {
        val origin = OriginNormalizer.normalize(input)
        if (origin == null) {
            notice.value = "站点地址无效：仅支持 https://（本地开发仅 127.0.0.1 / localhost）"
            return
        }
        if (sites.value.any { it.origin == origin }) {
            notice.value = "该站点已保存在本机，无需重复添加"
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                if (!BiometricGate.isAvailable(getApplication<Application>())) {
                    notice.value = "本机未设置锁屏或生物识别，无法生成管理员密钥"
                    return@launch
                }
                val alias = keyManager.aliasFor(origin)
                // Hardware-backed key (StrongBox/TEE); writes are gated by BiometricPrompt in the UI.
                val keyPair = keyManager.generateFreshKeyPair(alias, requireUserAuth = false)
                val encoded = keyPair.public.encoded
                    ?: throw DeviceKeyException.Unavailable("无法读取新生成的公钥")
                val identity = CryptoCodec.deriveDeviceIdentity(encoded)
                val kid = CryptoCodec.generateAdminKid()
                val keyIdentity = KeyIdentity(alias, kid, identity.deviceId, identity.fingerprint, identity.spkiB64Url, requiresUserAuth = false)
                val setup = buildSetup(origin, keyIdentity, kid)
                val customName = sanitizeSiteNameInput(siteNameInput)
                val record = SiteRecord(
                    origin = origin,
                    role = SiteRole.ADMIN,
                    kid = kid,
                    deviceId = identity.deviceId,
                    fingerprint = identity.fingerprint,
                    spkiB64 = identity.spkiB64Url,
                    addedAt = newAddedAt(),
                    displayName = customName,
                    isCustomName = customName.isNotEmpty(),
                )
                val updated = sites.value.filterNot { it.origin == origin } + record
                saveSites(updated)
                lastSetup.value = setup
                recovery.value = null
                notice.value = null
            } catch (e: DeviceKeyException) {
                reportKeyProblem(origin, SiteRole.ADMIN, e)
            } catch (e: Exception) {
                notice.value = "无法生成管理员密钥：${e.message ?: "未知错误"}"
            }
        }
    }

    /** Called after BiometricPrompt confirms an admin key reset. */
    fun resetAdminKey(origin: String) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                if (!BiometricGate.isAvailable(getApplication<Application>())) {
                    notice.value = "本机未设置锁屏或生物识别，无法重置管理员密钥"
                    return@launch
                }
                val existing = sites.value.firstOrNull { it.origin == origin }
                val alias = keyManager.aliasFor(origin)
                val keyPair = keyManager.generateFreshKeyPair(alias, requireUserAuth = false)
                val encoded = keyPair.public.encoded
                    ?: throw DeviceKeyException.Unavailable("无法读取新生成的公钥")
                val identity = CryptoCodec.deriveDeviceIdentity(encoded)
                val kid = CryptoCodec.generateAdminKid()
                val keyIdentity = KeyIdentity(alias, kid, identity.deviceId, identity.fingerprint, identity.spkiB64Url, requiresUserAuth = false)
                val setup = buildSetup(origin, keyIdentity, kid)
                val record = SiteRecord(
                    origin = origin,
                    role = SiteRole.ADMIN,
                    kid = kid,
                    deviceId = identity.deviceId,
                    fingerprint = identity.fingerprint,
                    spkiB64 = identity.spkiB64Url,
                    pendingCount = existing?.pendingCount ?: 0,
                    addedAt = existing?.addedAt ?: newAddedAt(),
                    displayName = existing?.displayName ?: "",
                    isCustomName = existing?.isCustomName ?: false,
                    pinned = existing?.pinned ?: false,
                    mode = existing?.mode ?: "",
                )
                val updated = sites.value.filterNot { it.origin == origin } + record
                saveSites(updated)
                lastSetup.value = setup
                recovery.value = null
                notice.value = "管理员密钥已重置：请更新 SCANLATCH_ADMIN_KEYS 并轮换 SCANLATCH_SESSION_SECRET"
            } catch (e: DeviceKeyException) {
                reportKeyProblem(origin, SiteRole.ADMIN, e)
            } catch (e: Exception) {
                notice.value = "无法重置管理员密钥：${e.message ?: "未知错误"}"
            }
        }
    }

    /**
     * Errors that must route to the "仅删除本机记录" fallback instead of a
     * dead-end error. Besides transport/unreachable failures this includes the
     * terminal identity/domain rejections: after the one clock-calibration
     * retry a 401 invalid_signature means the site no longer accepts this
     * device's key (admin key rotated), 403 origin_mismatch means the origin
     * changed, and — for a member leaving a site — 403 access_denied means the
     * grant is gone. None of these can ever succeed on retry, so the user must
     * still be able to drop the local record (behind a fresh biometric check).
     */
    private fun isUnreachableApiError(e: ApiException, includeAccessDenied: Boolean = false): Boolean =
        e.statusCode == 0 || e.statusCode >= 500 || e.code == "network_error" || e.code == "not_found" ||
            e.code == "invalid_response" || e.code == "invalid_url" || e.code == "response_too_large" ||
            e.code.startsWith("http_") ||
            (e.statusCode == 401 && e.code == "invalid_signature") ||
            e.code == "origin_mismatch" ||
            (includeAccessDenied && e.statusCode == 403 && e.code == "access_denied")

    /**
     * Member-initiated site removal: notify the site first (revokes an active
     * grant/sessions or withdraws a pending application) and only then delete the
     * local record + Keystore key. Callers gate this behind a local identity
     * check (or the hardware-bound key prompt inside the signature call).
     */
    suspend fun leaveMemberSite(origin: String): MemberLeaveResult = withContext(Dispatchers.IO) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return@withContext MemberLeaveResult.Left
        try {
            val signer = signerFor(
                alias = keyManager.aliasFor(origin),
                title = "移除站点",
                subtitle = biometricSubtitle("移除站点", resolveSiteName(origin, site)),
            )
            api.memberLeave(origin, signer, site.deviceId, site.spkiB64)
            removeSiteLocally(origin)
            notice.value = "已退出站点并移除本机记录"
            MemberLeaveResult.Left
        } catch (e: DeviceKeyException) {
            reportKeyProblem(origin, SiteRole.MEMBER, e)
            MemberLeaveResult.Failed(e.message ?: "签名失败")
        } catch (e: ApiException) {
            if (isUnreachableApiError(e, includeAccessDenied = true)) {
                MemberLeaveResult.Unreachable(mapApiError(e))
            } else {
                MemberLeaveResult.Failed(mapApiError(e))
            }
        } catch (_: Exception) {
            MemberLeaveResult.Unreachable("网络异常")
        }
    }

    /** Local-only cleanup: drop the SiteStore record, the per-site Keystore key and cached admin data. */
    private fun removeSiteLocally(origin: String) {
        val updated = sites.value.filterNot { it.origin == origin }
        if (updated != sites.value) saveSites(updated)
        keyManager.deleteKey(keyManager.aliasFor(origin))
        adminData.value = adminData.value - origin
        siteErrors.value = siteErrors.value - origin
        policyState.value = policyState.value - origin
        sessionState.value = sessionState.value - origin
        recovery.value = null
        scanState.value = ScanUiState.Idle
    }

    /** Fallback after an unreachable purge: remove the local record/key only. */
    fun deleteLocalSiteOnly(origin: String) {
        removeSiteLocally(origin)
        notice.value = "已删除本机记录"
    }

    /** Sign and call POST /__scanlatch/admin/purge; on success delete the local record and key. */
    suspend fun purgeAdminSite(origin: String): PurgeResult = withContext(Dispatchers.IO) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return@withContext PurgeResult.Purged
        val kid = site.kid ?: return@withContext PurgeResult.Failed("本机缺少管理员标识")
        try {
            val signer = signerFor(
                alias = keyManager.aliasFor(origin),
                title = "删除站点",
                subtitle = biometricSubtitle("删除站点", resolveSiteName(origin, site)),
            )
            api.adminPurge(origin, signer, kid)
            removeSiteLocally(origin)
            notice.value = "站点已删除，全部授权与会话已撤销"
            PurgeResult.Purged
        } catch (e: DeviceKeyException) {
            reportKeyProblem(origin, SiteRole.ADMIN, e)
            PurgeResult.Failed(e.message ?: "签名失败")
        } catch (e: ApiException) {
            if (isUnreachableApiError(e)) PurgeResult.Unreachable(mapApiError(e)) else PurgeResult.Failed(mapApiError(e))
        } catch (_: Exception) {
            PurgeResult.Unreachable("网络异常")
        }
    }

    /** Rename a site locally (empty name clears the custom name and restores server/host fallback). */
    fun renameSite(origin: String, rawName: String) {
        val cleaned = sanitizeSiteNameInput(rawName)
        val updated = sites.value.map { site ->
            if (site.origin != origin) site
            else if (cleaned.isEmpty()) site.copy(displayName = "", isCustomName = false)
            else site.copy(displayName = cleaned, isCustomName = true)
        }
        if (updated != sites.value) saveSites(updated)
    }

    /** Effective label for a site: custom name > server site_name > bare host. */
    fun siteNameOf(origin: String, serverName: String = ""): String =
        resolveSiteName(origin, sites.value.firstOrNull { it.origin == origin }, serverName)

    /** Adopt the server SCANLATCH_SITE_NAME unless the user set a custom name. */
    private fun adoptServerSiteName(origin: String, serverName: String) {
        val trimmed = serverName.trim()
        if (trimmed.isEmpty()) return
        val latest = sites.value
        val updated = latest.map { site ->
            if (site.origin == origin && !site.isCustomName && site.displayName != trimmed) {
                site.copy(displayName = trimmed)
            } else {
                site
            }
        }
        if (updated != latest) saveSites(updated)
    }

    /** Cache SCANLATCH_MODE so admin tabs render without a single/multi flash. */
    private fun adoptServerMode(origin: String, mode: String) {
        val normalized = mode.trim().lowercase()
        if (normalized != "single" && normalized != "multi") return
        val latest = sites.value
        val updated = latest.map { site ->
            if (site.origin == origin && site.mode != normalized) site.copy(mode = normalized) else site
        }
        if (updated != latest) saveSites(updated)
    }

    /* ------------------------------ audit log ------------------------------ */

    /** Start a fresh audit view (category = all) whenever an admin screen opens. */
    fun resetAudit() {
        auditState.value = AuditUiState()
    }

    /** Switch the audit filter; the AuditTab LaunchedEffect then loads page one. */
    fun setAuditCategory(origin: String, category: String) {
        auditState.value = AuditUiState(category = category, loading = true)
    }

    /** Load/reload the first page for the current category. */
    fun loadAudit(origin: String) {
        val category = auditState.value.category
        auditState.value = auditState.value.copy(loading = true, loadingMore = false, error = null)
        viewModelScope.launch(Dispatchers.IO) { fetchAuditPage(origin, category, null, append = false) }
    }

    /** Append the next cursor page when the list is near its end. */
    fun loadMoreAudit(origin: String) {
        val snapshot = auditState.value
        if (snapshot.loading || snapshot.loadingMore || !snapshot.hasMore) return
        val beforeId = snapshot.nextBeforeId ?: return
        auditState.value = snapshot.copy(loadingMore = true)
        viewModelScope.launch(Dispatchers.IO) { fetchAuditPage(origin, snapshot.category, beforeId, append = true) }
    }

    private suspend fun fetchAuditPage(origin: String, category: String, beforeId: Long?, append: Boolean) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        if (site.role != SiteRole.ADMIN) return
        try {
            val signer = signerFor(
                alias = keyManager.aliasFor(origin),
                title = "读取审计日志",
                subtitle = biometricSubtitle("读取审计日志", resolveSiteName(origin, site)),
            )
            val page = api.adminAuditList(origin, signer, kid, category, AUDIT_PAGE_LIMIT, beforeId)
            val current = auditState.value
            if (current.category != category) return
            val merged = if (append) {
                val known = current.items.map { it.id }.toHashSet()
                current.items + page.items.filter { it.id !in known }
            } else {
                page.items
            }
            auditState.value = current.copy(
                items = merged,
                hasMore = page.hasMore,
                nextBeforeId = page.nextBeforeId,
                loading = false,
                loadingMore = false,
                error = null,
            )
        } catch (e: DeviceKeyException) {
            reportKeyProblem(origin, SiteRole.ADMIN, e)
            auditState.value = auditState.value.copy(loading = false, loadingMore = false, error = e.message ?: "读取失败")
        } catch (e: ApiException) {
            auditState.value = auditState.value.copy(loading = false, loadingMore = false, error = mapApiError(e))
        } catch (_: Exception) {
            auditState.value = auditState.value.copy(loading = false, loadingMore = false, error = "读取失败")
        }
    }

    /**
     * Delete audit rows for the current origin: explicit ids, a category filter
     * or clear_all. Callers gate this behind BiometricPrompt.
     */
    suspend fun deleteAudit(
        origin: String,
        ids: List<Long>? = null,
        clearAll: Boolean = false,
        category: String? = null,
    ): AuditDeleteResult = withContext(Dispatchers.IO) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return@withContext AuditDeleteResult.Failed("站点不存在")
        val kid = site.kid ?: return@withContext AuditDeleteResult.Failed("本机缺少管理员标识")
        try {
            val signer = signerFor(
                alias = keyManager.aliasFor(origin),
                title = "删除审计日志",
                subtitle = biometricSubtitle("删除审计日志", resolveSiteName(origin, site)),
            )
            val json = when {
                ids != null -> api.adminAuditDeleteByIds(origin, signer, kid, ids)
                clearAll -> api.adminAuditClearAll(origin, signer, kid)
                category != null -> api.adminAuditDeleteByCategory(origin, signer, kid, category)
                else -> return@withContext AuditDeleteResult.Failed("参数无效")
            }
            AuditDeleteResult.Done(json.optInt("deleted_count", 0))
        } catch (e: DeviceKeyException) {
            reportKeyProblem(origin, SiteRole.ADMIN, e)
            AuditDeleteResult.Failed(e.message ?: "签名失败")
        } catch (e: ApiException) {
            AuditDeleteResult.Failed(mapApiError(e))
        } catch (_: Exception) {
            AuditDeleteResult.Failed("删除失败")
        }
    }

    fun refreshAdminBadges() {
        if (refreshing.value) return
        viewModelScope.launch(Dispatchers.IO) {
            refreshing.value = true
            val snapshot = sites.value.filter { it.role == SiteRole.ADMIN && it.kid != null }
            val pendingCounts = HashMap<String, Int>()
            val dataUpdates = HashMap<String, AdminListData>()
            val errors = LinkedHashMap<String, String>()
            for (site in snapshot) {
                val kid = site.kid ?: continue
                try {
                    val signer = signerFor(
                        alias = keyManager.aliasFor(site.origin),
                        title = "刷新待审",
                        subtitle = biometricSubtitle("刷新待审", resolveSiteName(site.origin, site)),
                    )
                    val data = api.adminList(site.origin, signer, kid)
                    dataUpdates[site.origin] = data
                    pendingCounts[site.origin] = data.pending.size
                } catch (e: DeviceKeyException) {
                    // Only this site fails; the remaining sites still refresh.
                    errors[site.origin] = e.message ?: "站点密钥失效"
                } catch (e: ApiException) {
                    errors[site.origin] = mapApiError(e)
                } catch (_: Exception) {
                    errors[site.origin] = "刷新待审数量失败，请稍后重试"
                }
            }
            // Merge by origin into the *latest* sites so concurrent add/remove is never clobbered.
            val latest = sites.value
            val merged = latest.map { site ->
                val count = pendingCounts[site.origin]
                val data = dataUpdates[site.origin]
                val serverName = data?.siteName?.trim().orEmpty()
                val serverMode = data?.mode?.trim().orEmpty()
                var next = site
                if (!site.isCustomName && serverName.isNotEmpty() && site.displayName != serverName) {
                    next = next.copy(displayName = serverName)
                }
                if (count != null && next.pendingCount != count) next = next.copy(pendingCount = count)
                if ((serverMode == "single" || serverMode == "multi") && next.mode != serverMode) {
                    next = next.copy(mode = serverMode)
                }
                next
            }
            if (merged != latest) saveSites(merged)
            if (dataUpdates.isNotEmpty()) adminData.value = adminData.value + dataUpdates
            // Explicit user refresh also syncs every member site. Hardware-bound
            // member keys are included here (the signature call shows the prompt).
            val memberErrors = refreshMemberSitesInternal(includeHardwareBound = true, interactive = true)
            val allErrors = LinkedHashMap<String, String>()
            allErrors.putAll(errors)
            allErrors.putAll(memberErrors)
            siteErrors.value = allErrors
            refreshing.value = false
            if (allErrors.isNotEmpty()) {
                notice.value = if (allErrors.size == 1) {
                    val only = allErrors.entries.first()
                    "${only.key} 刷新失败：${only.value}"
                } else {
                    "${allErrors.size} 个站点刷新失败：" + allErrors.entries.joinToString("；") { "${it.key}（${it.value}）" }
                }
            }
        }
    }

    /**
     * Refresh every member site through POST /__scanlatch/member/status.
     * `includeHardwareBound=false` is the app-launch silent pass: keys bound to
     * strong biometrics are skipped so startup never chains BiometricPrompts.
     */
    private suspend fun refreshMemberSitesInternal(
        includeHardwareBound: Boolean,
        interactive: Boolean,
    ): LinkedHashMap<String, String> {
        val errors = LinkedHashMap<String, String>()
        val snapshot = sites.value.filter { it.role == SiteRole.MEMBER }
        for (site in snapshot) {
            if (!includeHardwareBound && isHardwareBiometricBound(site.origin)) continue
            val error = refreshOneMemberStatus(site.origin, interactive)
            if (error != null) errors[site.origin] = error
        }
        return errors
    }

    private suspend fun refreshOneMemberStatus(origin: String, interactive: Boolean): String? {
        val site = sites.value.firstOrNull { it.origin == origin && it.role == SiteRole.MEMBER } ?: return null
        return try {
            val signer = signerFor(
                alias = keyManager.aliasFor(origin),
                title = "刷新站点状态",
                subtitle = biometricSubtitle("刷新站点状态", resolveSiteName(origin, site)),
            )
            val info = api.memberStatus(origin, signer, site.deviceId, site.spkiB64)
            applyMemberStatus(origin, info)
            null
        } catch (e: DeviceKeyException) {
            if (interactive) reportKeyProblem(origin, SiteRole.MEMBER, e)
            e.message ?: "站点密钥不可用"
        } catch (e: ApiException) {
            mapApiError(e)
        } catch (_: Exception) {
            "刷新站点状态失败"
        }
    }

    private val launchMemberSyncStarted = java.util.concurrent.atomic.AtomicBoolean(false)

    /** App-launch refresh (once per process): regular member keys only, fully silent. */
    fun refreshMemberStatusesOnLaunch() {
        if (!launchMemberSyncStarted.compareAndSet(false, true)) return
        viewModelScope.launch(Dispatchers.IO) {
            refreshMemberSitesInternal(includeHardwareBound = false, interactive = false)
        }
    }

    /** On-demand refresh (member detail dialog / explicit refresh). */
    fun refreshMemberStatusOnDemand(origin: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val error = refreshOneMemberStatus(origin, interactive = true)
            if (error != null) notice.value = "${siteNameOf(origin)} 状态刷新失败：$error"
        }
    }

    fun loadAdminData(origin: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid
        if (site.role != SiteRole.ADMIN || kid == null) return
        viewModelScope.launch(Dispatchers.IO) {
            adminLoading.value = true
            adminError.value = null
            try {
                val signer = signerFor(
                    alias = keyManager.aliasFor(origin),
                    title = "读取管理后台",
                    subtitle = biometricSubtitle("读取管理后台", resolveSiteName(origin, site)),
                )
                val data = api.adminList(origin, signer, kid)
                adminData.value = adminData.value + (origin to data)
                updatePendingCount(origin, data.pending.size)
                adoptServerSiteName(origin, data.siteName)
                adoptServerMode(origin, data.mode)
                adminError.value = null
            } catch (e: DeviceKeyException) {
                reportKeyProblem(origin, SiteRole.ADMIN, e)
            } catch (e: ApiException) {
                adminError.value = mapApiError(e)
            } catch (_: Exception) {
                adminError.value = "加载失败，请稍后重试"
            } finally {
                adminLoading.value = false
            }
        }
    }

    private fun runAdminAction(
        origin: String,
        actionTitle: String,
        action: suspend (PayloadSigner) -> Unit,
    ) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        site.kid ?: return
        if (site.role != SiteRole.ADMIN) return
        viewModelScope.launch(Dispatchers.IO) {
            adminError.value = null
            try {
                val signer = signerFor(
                    keyManager.aliasFor(origin),
                    actionTitle,
                    biometricSubtitle(actionTitle, resolveSiteName(origin, site)),
                )
                action(signer)
            } catch (e: DeviceKeyException) {
                reportKeyProblem(origin, SiteRole.ADMIN, e)
            } catch (e: ApiException) {
                adminError.value = mapApiError(e)
            } catch (_: Exception) {
                adminError.value = "操作失败，请稍后重试"
            }
        }
    }

    fun decide(
        origin: String,
        targetDeviceId: String,
        decision: String,
        durationMs: Long?,
        policyId: String? = null,
        policyProvided: Boolean = false,
    ) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin, "审批申请") { signer ->
            val grantExp = if (decision == "approve") {
                if (durationMs == null) null else api.calibratedNow(origin) + durationMs
            } else {
                null
            }
            api.adminDecide(origin, signer, kid, targetDeviceId, decision, grantExp, policyId, policyProvided)
            applyDecisionLocally(origin, targetDeviceId, decision, grantExp, policyId, policyProvided, kid)
            if (policyProvided && decision == "approve") {
                markGrantPolicyLocally(origin, targetDeviceId, policyId)
            }
        }
    }

    private fun markGrantPolicyLocally(origin: String, targetDeviceId: String, policyId: String?) {
        val current = adminData.value[origin] ?: return
        val grants = current.grants.map {
            if (it.deviceId == targetDeviceId) it.copy(policyId = policyId) else it
        }
        adminData.value = adminData.value + (origin to current.copy(grants = grants))
    }

    /** Switch an active grant's template; takes effect on the member's next request. */
    fun setGrantPolicy(origin: String, targetDeviceId: String, policyId: String?) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin, "切换权限模板") { signer ->
            api.adminGrantPolicy(origin, signer, kid, targetDeviceId, policyId)
            markGrantPolicyLocally(origin, targetDeviceId, policyId)
            notice.value = if (policyId == null) "已解除模板绑定" else "已切换权限模板"
        }
    }

    /** Edit a granted member's remark ("" clears it); updates the list in place. */
    fun setGrantRemark(origin: String, targetDeviceId: String, remarkInput: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        // Same hygiene as the server-side sanitizeRemark(): control chars become
        // spaces, whitespace collapses and the result is capped at 100 chars.
        val remark = CryptoCodec.sanitizeRemark(remarkInput)
        runAdminAction(origin, "修改成员备注") { signer ->
            api.adminGrantRemark(origin, signer, kid, targetDeviceId, remark)
            markGrantRemarkLocally(origin, targetDeviceId, remark)
            notice.value = if (remark.isEmpty()) "已清空备注" else "已更新备注"
        }
    }

    private fun markGrantRemarkLocally(origin: String, targetDeviceId: String, remark: String) {
        val current = adminData.value[origin] ?: return
        val grants = current.grants.map {
            if (it.deviceId == targetDeviceId) {
                it.copy(remark = remark, updatedAt = api.calibratedNow(origin))
            } else {
                it
            }
        }
        adminData.value = adminData.value + (origin to current.copy(grants = grants))
    }

    /** Delete one revoked grant record from the admin list (server rejects active/blocked). */
    fun deleteRevokedGrant(origin: String, targetDeviceId: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin, "删除授权记录") { signer ->
            api.adminGrantDelete(origin, signer, kid, targetDeviceId)
            val current = adminData.value[origin]
            if (current != null) {
                adminData.value = adminData.value + (
                    origin to current.copy(grants = current.grants.filterNot { it.deviceId == targetDeviceId })
                    )
            }
            notice.value = "已删除授权记录"
        }
    }

    /* ----------------------- v2: templates & sessions --------------------- */

    fun loadPolicies(origin: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid
        if (site.role != SiteRole.ADMIN || kid == null) return
        viewModelScope.launch(Dispatchers.IO) {
            policyState.value = policyState.value + (origin to PolicyUiState(items = policyState.value[origin]?.items ?: emptyList(), loading = true, error = null))
            try {
                val signer = signerFor(
                    keyManager.aliasFor(origin),
                    "读取权限模板",
                    biometricSubtitle("读取权限模板", resolveSiteName(origin, site)),
                )
                val items = api.adminPolicyList(origin, signer, kid)
                policyState.value = policyState.value + (origin to PolicyUiState(items = items))
            } catch (e: DeviceKeyException) {
                reportKeyProblem(origin, SiteRole.ADMIN, e)
                policyState.value = policyState.value + (origin to PolicyUiState(error = e.message ?: "读取失败"))
            } catch (e: ApiException) {
                policyState.value = policyState.value + (origin to PolicyUiState(error = mapApiError(e)))
            } catch (_: Exception) {
                policyState.value = policyState.value + (origin to PolicyUiState(error = "读取失败"))
            }
        }
    }

    fun loadSessions(origin: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid
        if (site.role != SiteRole.ADMIN || kid == null) return
        viewModelScope.launch(Dispatchers.IO) {
            sessionState.value = sessionState.value + (origin to SessionUiState(items = sessionState.value[origin]?.items ?: emptyList(), loading = true, error = null))
            try {
                val signer = signerFor(
                    keyManager.aliasFor(origin),
                    "读取在线会话",
                    biometricSubtitle("读取在线会话", resolveSiteName(origin, site)),
                )
                val items = api.adminSessionList(origin, signer, kid)
                sessionState.value = sessionState.value + (origin to SessionUiState(items = items))
            } catch (e: DeviceKeyException) {
                reportKeyProblem(origin, SiteRole.ADMIN, e)
                sessionState.value = sessionState.value + (origin to SessionUiState(error = e.message ?: "读取失败"))
            } catch (e: ApiException) {
                sessionState.value = sessionState.value + (origin to SessionUiState(error = mapApiError(e)))
            } catch (_: Exception) {
                sessionState.value = sessionState.value + (origin to SessionUiState(error = "读取失败"))
            }
        }
    }

    /** Save a template; returns null on success or a user-facing error while keeping the editor open. */
    suspend fun upsertPolicy(
        origin: String,
        policyId: String,
        name: String,
        description: String,
        allowPaths: List<String>,
        denyPaths: List<String>,
        methods: List<String>,
    ): String? = withContext(Dispatchers.IO) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return@withContext "站点不存在"
        val kid = site.kid ?: return@withContext "本机缺少管理员标识"
        if (site.role != SiteRole.ADMIN) return@withContext "本机不是管理员"
        try {
            val signer = signerFor(
                keyManager.aliasFor(origin),
                "保存权限模板",
                biometricSubtitle("保存权限模板", resolveSiteName(origin, site)),
            )
            api.adminPolicyUpsert(origin, signer, kid, policyId, name, description, allowPaths, denyPaths, methods)
            // Optimistically apply the saved template so hardware-bound keys
            // do not need a second BiometricPrompt just to re-read the list.
            val now = api.calibratedNow(origin)
            val current = policyState.value[origin]
            val old = current?.items?.firstOrNull { it.policyId == policyId }
            val saved = PolicyTemplate(
                policyId = policyId,
                name = name,
                description = description,
                allowPaths = allowPaths,
                denyPaths = denyPaths,
                methods = methods,
                activeGrants = old?.activeGrants ?: 0,
                createdAt = old?.createdAt ?: now,
                updatedAt = now,
            )
            val optimistic = if (old == null) {
                (current?.items ?: emptyList()) + saved
            } else {
                (current?.items ?: emptyList()).map { if (it.policyId == policyId) saved else it }
            }
            policyState.value = policyState.value + (
                origin to (current ?: PolicyUiState()).copy(items = optimistic, loading = false, error = null)
                )
            if (!isHardwareBiometricBound(origin)) {
                try {
                    val items = api.adminPolicyList(origin, signer, kid)
                    policyState.value = policyState.value + (origin to PolicyUiState(items = items))
                } catch (_: Exception) {
                    // The upsert succeeded; a failed list refresh must not keep the editor open.
                }
            }
            notice.value = "权限模板已保存"
            null
        } catch (e: DeviceKeyException) {
            reportKeyProblem(origin, SiteRole.ADMIN, e)
            e.message ?: "保存失败"
        } catch (e: ApiException) {
            val message = mapApiError(e)
            adminError.value = message
            message
        } catch (_: Exception) {
            "保存失败，请稍后重试"
        }
    }

    fun deletePolicy(origin: String, policyId: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin, "删除权限模板") { signer ->
            api.adminPolicyDelete(origin, signer, kid, policyId)
            val current = policyState.value[origin]
            if (current != null) {
                policyState.value = policyState.value + (
                    origin to current.copy(items = current.items.filterNot { it.policyId == policyId })
                    )
            }
            notice.value = "权限模板已删除"
            if (!isHardwareBiometricBound(origin)) {
                try {
                    val items = api.adminPolicyList(origin, signer, kid)
                    policyState.value = policyState.value + (origin to PolicyUiState(items = items))
                } catch (_: Exception) {
                    // The delete already succeeded; keep the optimistic list.
                }
            }
        }
    }

    fun revokeSession(origin: String, session: OnlineSession) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin, "下线该会话") { signer ->
            api.adminSessionRevokeByHandle(origin, signer, kid, session.sessionHandle)
            val current = sessionState.value[origin]
            if (current != null) {
                sessionState.value = sessionState.value + (
                    origin to current.copy(items = current.items.filterNot { it.sessionHandle == session.sessionHandle })
                    )
            }
            notice.value = "已下线该会话"
            if (!isHardwareBiometricBound(origin)) {
                try {
                    reloadSessionsInternal(origin, signer, kid)
                } catch (_: Exception) {
                    // The revoke already succeeded; keep the optimistic list.
                }
            }
        }
    }

    fun revokeActorSessions(origin: String, actorId: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin, "下线该成员全部会话") { signer ->
            api.adminSessionRevokeByActor(origin, signer, kid, actorId)
            val current = sessionState.value[origin]
            if (current != null) {
                sessionState.value = sessionState.value + (
                    origin to current.copy(items = current.items.filterNot { it.actorId == actorId })
                    )
            }
            notice.value = "已下线该成员全部会话"
            if (!isHardwareBiometricBound(origin)) {
                try {
                    reloadSessionsInternal(origin, signer, kid)
                } catch (_: Exception) {
                    // The revoke already succeeded; keep the optimistic list.
                }
            }
        }
    }

    private suspend fun reloadSessionsInternal(origin: String, signer: PayloadSigner, kid: String) {
        val items = api.adminSessionList(origin, signer, kid)
        sessionState.value = sessionState.value + (origin to SessionUiState(items = items))
    }

    /** Local-only pin toggle for the home list (persisted in the encrypted site store). */
    fun togglePinned(origin: String) {
        val updated = sites.value.map { if (it.origin == origin) it.copy(pinned = !it.pinned) else it }
        if (updated != sites.value) saveSites(updated)
    }

    /** This device's admin public key material (`kid` + SPKI). Never a private key. */
    fun adminKeyMaterialFor(origin: String): Pair<String, String>? {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return null
        val kid = site.kid ?: return null
        return kid to site.spkiB64
    }

    /**
     * scanlatch://approve?v=1&origin=...&sid=...&code=...&exp=...
     * Only an ALREADY-ADDED site may enter the confirm page. The same sid is
     * processed at most once per process (idempotent across rebuilds).
     */
    fun handleDeepLink(v: Int, origin: String, sid: String, code: String, exp: Long) {
        if (v != 1) return
        val normalized = OriginNormalizer.normalize(origin) ?: return
        if (!SID_RE.matches(sid) || !CODE_RE.matches(code) || exp <= 0L) return
        if (sites.value.none { it.origin == normalized }) {
            notice.value = "该站点未添加：请先核验站点地址并手动添加"
            return
        }
        if (!handledDeepLinkSids.add(sid)) return
        val payload = JSONObject()
            .put("v", 1)
            .put("origin", normalized)
            .put("sid", sid)
            .put("code", code)
            .put("exp", exp)
        handleScan(payload.toString(), fromDeepLink = true)
    }

    fun revoke(origin: String, targetDeviceId: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin, "吊销设备") { signer ->
            api.adminRevoke(origin, signer, kid, targetDeviceId)
            markGrantRevokedLocally(origin, targetDeviceId)
        }
    }

    fun renew(origin: String, targetDeviceId: String, durationMs: Long?) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin, "续期设备") { signer ->
            val grantExp = if (durationMs == null) null else api.calibratedNow(origin) + durationMs
            api.adminRenew(origin, signer, kid, targetDeviceId, grantExp)
            markGrantRenewedLocally(origin, targetDeviceId, grantExp)
        }
    }

    /** Optimistic local patch after an admin action; no extra signed admin_list round-trip. */
    private fun applyDecisionLocally(
        origin: String,
        targetDeviceId: String,
        decision: String,
        grantExp: Long? = null,
        policyId: String? = null,
        policyProvided: Boolean = false,
        actorKid: String = "",
    ) {
        val current = adminData.value[origin] ?: return
        val removesPending = decision == "approve" || decision == "reject" || decision == "block"
        val remaining = if (removesPending) {
            current.pending.filterNot { it.deviceId == targetDeviceId }
        } else {
            current.pending
        }
        val now = api.calibratedNow(origin)
        val pending = current.pending.firstOrNull { it.deviceId == targetDeviceId }
        val grants = when (decision) {
            "approve" -> {
                val existing = current.grants.firstOrNull { it.deviceId == targetDeviceId }
                val nextPolicyId = if (policyProvided) policyId else existing?.policyId
                val grantedBy = existing?.grantedByKid?.takeIf { it.isNotBlank() } ?: actorKid
                val grant = GrantInfo(
                    deviceId = targetDeviceId,
                    fingerprint = pending?.fingerprint ?: existing?.fingerprint ?: "",
                    remark = pending?.remark ?: existing?.remark ?: "",
                    status = "active",
                    grantVersion = (existing?.grantVersion ?: 0) + 1,
                    expiresAt = grantExp,
                    grantedByKid = grantedBy,
                    createdAt = existing?.createdAt ?: now,
                    updatedAt = now,
                    policyId = nextPolicyId,
                )
                if (existing != null) {
                    current.grants.map { if (it.deviceId == targetDeviceId) grant else it }
                } else {
                    current.grants + grant
                }
            }

            "block" -> current.grants.map {
                if (it.deviceId == targetDeviceId) {
                    it.copy(status = "blocked", grantVersion = it.grantVersion + 1, updatedAt = now)
                } else {
                    it
                }
            }

            else -> current.grants
        }
        adminData.value = adminData.value + (
            origin to current.copy(pending = remaining, pendingCount = remaining.size, grants = grants)
            )
        updatePendingCount(origin, remaining.size)
    }

    private fun markGrantRevokedLocally(origin: String, targetDeviceId: String) {
        val current = adminData.value[origin] ?: return
        val grants = current.grants.map {
            if (it.deviceId == targetDeviceId) {
                it.copy(status = "revoked", grantVersion = it.grantVersion + 1, updatedAt = api.calibratedNow(origin))
            } else {
                it
            }
        }
        adminData.value = adminData.value + (origin to current.copy(grants = grants))
    }

    private fun markGrantRenewedLocally(origin: String, targetDeviceId: String, grantExpMs: Long?) {
        val current = adminData.value[origin] ?: return
        val grants = current.grants.map {
            if (it.deviceId == targetDeviceId) {
                it.copy(expiresAt = grantExpMs, updatedAt = api.calibratedNow(origin))
            } else {
                it
            }
        }
        adminData.value = adminData.value + (origin to current.copy(grants = grants))
    }

    fun handleScan(raw: String, fromDeepLink: Boolean = false) {
        val mySeq = scanSeq.incrementAndGet()
        scanJob?.cancel()
        scanJob = null
        val qr = parseQrPayload(raw)
        if (qr == null) {
            scanState.value = ScanUiState.Error("无法识别二维码", "不是有效的扫闩二维码。")
            return
        }
        scanState.value = ScanUiState.Loading(qr.origin)
        scanJob = viewModelScope.launch(Dispatchers.IO) {
            val local = sites.value.firstOrNull { it.origin == qr.origin }
            try {
                val identity = if (local != null) {
                    buildIdentity(qr.origin, local.kid, requireExisting = true)
                } else {
                    buildIdentity(qr.origin, null, requireExisting = false)
                }
                val adminKid = if (local?.role == SiteRole.ADMIN) local.kid else null
                val probe = api.probe(qr.origin, qr.sid, identity.spkiB64, adminKid)
                // A blocking probe cannot be interrupted by cancel(): after it
                // returns, refuse to write unless this scan is still the newest.
                ensureActive()
                if (mySeq != scanSeq.get()) return@launch
                // The site response must echo exactly what the QR encoded.
                if (probe.origin != qr.origin || probe.verifyCode != qr.code) {
                    scanState.value = ScanUiState.Error(
                        "核对码不一致",
                        "域名或核对码不一致，已中止。请刷新二维码后重扫。",
                    )
                    return@launch
                }
                if (probe.challengeStatus != "pending") {
                    scanState.value = ScanUiState.Error(
                        "二维码已失效",
                        "二维码已过期或被使用，请刷新后重扫。",
                    )
                    return@launch
                }
                adoptServerSiteName(qr.origin, probe.siteName)
                adoptServerMode(qr.origin, probe.mode)
                when (probe.status) {
                    "admin", "member" -> {
                        // A member probe result is authoritative: clear the local
                        // "pending approval" flag immediately, before the user has
                        // to confirm this login.
                        if (probe.status == "member") updateMemberPending(qr.origin, false)
                        if (local == null) {
                            scanState.value = ScanUiState.Error(
                                "未找到本机站点密钥",
                                "本机没有该站点密钥。",
                            )
                            return@launch
                        }
                        if (probe.status == "admin" && (local.role != SiteRole.ADMIN || local.kid == null)) {
                            scanState.value = ScanUiState.Error(
                                "管理员身份不匹配",
                                "本机缺少管理员站点记录。",
                            )
                            return@launch
                        }
                        scanState.value = ScanUiState.Approval(
                            origin = qr.origin,
                            qr = qr,
                            probe = probe,
                            identity = identity,
                            site = local,
                            role = probe.status,
                            fromDeepLink = fromDeepLink,
                        )
                    }
                    "pending" -> scanState.value = ScanUiState.Pending(
                        qr.origin,
                        "申请待审批。",
                    )
                    "blocked" -> scanState.value = ScanUiState.Rejected(
                        qr.origin,
                        "该设备已被管理员拉黑。",
                    )
                    else -> {
                        if (probe.mode == "single") {
                            scanState.value = ScanUiState.Rejected(qr.origin, "该站点仅限管理员访问，已拒绝。")
                        } else if (local?.role == SiteRole.ADMIN) {
                            scanState.value = ScanUiState.Error(
                                "管理员密钥未被站点接受",
                                "站点未接受本机管理员密钥，请检查 SCANLATCH_ADMIN_KEYS。",
                            )
                        } else {
                            scanState.value = ScanUiState.Tofu(qr.origin, qr, identity, probe)
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: DeviceKeyException) {
                ensureActive()
                if (mySeq != scanSeq.get()) return@launch
                val role = sites.value.firstOrNull { it.origin == qr.origin }?.role ?: SiteRole.MEMBER
                reportKeyProblem(qr.origin, role, e)
                scanState.value = ScanUiState.Idle
            } catch (e: ApiException) {
                ensureActive()
                if (mySeq != scanSeq.get()) return@launch
                scanState.value = if (e.code == "challenge_expired") {
                    ScanUiState.Error("二维码已失效", mapApiError(e))
                } else {
                    ScanUiState.Error("扫码确认失败", mapApiError(e))
                }
            } catch (_: Exception) {
                ensureActive()
                if (mySeq != scanSeq.get()) return@launch
                scanState.value = ScanUiState.Error("扫码失败", "请稍后重试。")
            }
        }
    }

    /** Invoked only after the UI has completed the optional BiometricPrompt. */
    fun approveLogin() {
        val current = scanState.value as? ScanUiState.Approval ?: return
        scanState.value = ScanUiState.Loading(current.origin)
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val signer = signerFor(
                    alias = current.identity.alias,
                    title = "批准登录",
                    subtitle = biometricSubtitle(
                        "批准登录",
                        resolveSiteName(current.origin, current.site, current.probe.siteName),
                    ),
                )
                if (current.role == "admin") {
                    val kid = current.site.kid
                        ?: throw ApiException(0, "missing_kid", "本机缺少管理员标识")
                    api.approveAsAdmin(
                        origin = current.origin,
                        signer = signer,
                        kid = kid,
                        sid = current.qr.sid,
                        verifyCode = current.qr.code,
                    )
                } else {
                    api.approveAsMember(
                        origin = current.origin,
                        signer = signer,
                        deviceId = current.identity.deviceId,
                        devicePubkey = current.identity.spkiB64,
                        sid = current.qr.sid,
                        verifyCode = current.qr.code,
                    )
                }
                if (current.role == "member") updateMemberPending(current.origin, false)
                scanState.value = ScanUiState.Success(current.origin, current.role)
            } catch (e: DeviceKeyException) {
                scanState.value = current
                reportKeyProblem(current.origin, current.site.role, e)
            } catch (e: ApiException) {
                scanState.value = ScanUiState.Error("批准失败", mapApiError(e))
            } catch (_: Exception) {
                scanState.value = ScanUiState.Error("批准失败", "请稍后重试。")
            }
        }
    }

    fun submitTofu(remarkInput: String) {
        val current = scanState.value as? ScanUiState.Tofu ?: return
        val remark = CryptoCodec.sanitizeRemark(remarkInput)
        scanState.value = ScanUiState.Loading(current.origin)
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val signer = signerFor(
                    alias = current.identity.alias,
                    title = "提交访问申请",
                    subtitle = biometricSubtitle(
                        "提交访问申请",
                        resolveSiteName(current.origin, null, current.probe.siteName),
                    ),
                )
                val json = api.applyAccess(
                    origin = current.origin,
                    signer = signer,
                    deviceId = current.identity.deviceId,
                    devicePubkey = current.identity.spkiB64,
                    remark = remark,
                )
                val status = json.optString("status", "pending")
                val existing = sites.value.firstOrNull { it.origin == current.origin }
                val record = SiteRecord(
                    origin = current.origin,
                    role = SiteRole.MEMBER,
                    kid = null,
                    deviceId = current.identity.deviceId,
                    fingerprint = current.identity.fingerprint,
                    spkiB64 = current.identity.spkiB64,
                    pending = status == "pending",
                    pendingCount = existing?.pendingCount ?: 0,
                    addedAt = existing?.addedAt ?: newAddedAt(),
                    displayName = existing?.displayName ?: "",
                    isCustomName = existing?.isCustomName ?: false,
                    pinned = existing?.pinned ?: false,
                    mode = existing?.mode ?: current.probe.mode,
                    memberStatus = if (status == "pending") "pending" else "active",
                )
                val updated = sites.value.filterNot { it.origin == current.origin } + record
                saveSites(updated)
                scanState.value = if (status == "approved") {
                    // This device already holds an active grant: nothing was queued
                    // for approval — it has to rescan the browser QR to sign in.
                    ScanUiState.Pending(
                        current.origin,
                        "该设备已获授权，请重新扫码登录",
                        title = "设备已获授权",
                    )
                } else {
                    ScanUiState.Pending(
                        current.origin,
                        "申请已提交，等待管理员审批。",
                    )
                }
            } catch (e: DeviceKeyException) {
                scanState.value = current
                reportKeyProblem(current.origin, SiteRole.MEMBER, e)
            } catch (e: ApiException) {
                scanState.value = ScanUiState.Error("提交申请失败", mapApiError(e))
            } catch (_: Exception) {
                scanState.value = ScanUiState.Error("提交申请失败", "请稍后重试。")
            }
        }
    }

    private fun parseQrPayload(raw: String): QrPayload? {
        return try {
            val obj = JSONObject(raw.trim())
            if (obj.optInt("v", 0) != 1) return null
            val origin = OriginNormalizer.normalize(obj.optString("origin", "")) ?: return null
            val sid = obj.optString("sid", "")
            val code = obj.optString("code", "")
            val exp = obj.optLong("exp", 0L)
            if (!SID_RE.matches(sid) || !CODE_RE.matches(code) || exp <= 0L) return null
            val sidBytes = try {
                CryptoCodec.decodeBase64Url(sid)
            } catch (_: Exception) {
                return null
            }
            if (sidBytes.size !in 16..64) return null
            QrPayload(1, origin, sid, code, exp)
        } catch (_: Exception) {
            null
        }
    }

    private fun mapApiError(e: ApiException): String = when (e.code) {
        "network_error" -> "无法连接站点。"
        "challenge_expired" -> "二维码已过期，请刷新后重扫。"
        "device_revoked" -> "设备授权已被吊销。"
        "access_denied" -> "没有访问权限。"
        "invalid_signature" -> "签名校验失败。"
        "replay_detected" -> "请求被判定为重放，请重试。"
        "already_decided" -> "该申请已被处理。"
        "grant_not_found" -> "未找到授权记录。"
        "grant_not_active" -> "授权当前不可操作。"
        "grant_blocked" -> "该设备已被拉黑，不能通过删除绕过拉黑；请继续保留该记录。"
        "invalid_remark" -> "备注无效：不能包含控制字符，且最长 100 个字符。"
        "policy_in_use" -> "该权限模板仍被有效授权引用，请先切换或吊销相关成员。"
        "invalid_policy_id" -> "权限模板 ID 无效或使用了保留名称。"
        "policy_not_found" -> "未找到该权限模板。"
        "invalid_path" -> "路径非法：需以 / 开头，且不能包含 ?、#、..、//、\\ 或编码陷阱。"
        "invalid_method" -> "HTTP 方法无效，仅支持 GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS 或 *。"
        "session_not_found" -> "该在线会话不存在或已下线。"
        "single_mode_only" -> "站点处于单人模式（single），成员与权限模板管理不可用。"
        "rate_limited" -> "操作过于频繁，请稍后重试。"
        "queue_full" -> "待审批队列已满。"
        "origin_mismatch" -> "站点域名校验失败。"
        "verify_code_mismatch" -> "核对码不一致，请重扫。"
        "response_too_large" -> "站点响应过大。"
        else -> "请求失败（${e.code}）"
    }

    private companion object {
        const val AUDIT_PAGE_LIMIT = 30
        val SID_RE = Regex("^[A-Za-z0-9_-]{22,86}$")
        val CODE_RE = Regex("^[0-9]{2}-[0-9]{2}$")
    }
}
