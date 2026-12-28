package com.scanlatch.app.ui

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.scanlatch.app.crypto.CryptoCodec
import com.scanlatch.app.crypto.DeviceKeyException
import com.scanlatch.app.crypto.DeviceKeyManager
import com.scanlatch.app.data.AdminListData
import com.scanlatch.app.data.AdminSetup
import com.scanlatch.app.data.ApiException
import com.scanlatch.app.data.OriginNormalizer
import com.scanlatch.app.data.ProbeInfo
import com.scanlatch.app.data.QrPayload
import com.scanlatch.app.data.ScanLatchApi
import com.scanlatch.app.data.SiteRecord
import com.scanlatch.app.data.SiteRole
import com.scanlatch.app.data.SiteStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject

data class KeyIdentity(
    val alias: String,
    val kid: String?,
    val deviceId: String,
    val fingerprint: String,
    val spkiB64: String,
)

data class RecoveryState(
    val origin: String,
    val role: SiteRole,
    val message: String,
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
        val biometricRequired: Boolean,
    ) : ScanUiState

    data class Tofu(
        val origin: String,
        val qr: QrPayload,
        val identity: KeyIdentity,
        val probe: ProbeInfo,
    ) : ScanUiState

    data class Pending(val origin: String, val message: String) : ScanUiState
    data class Rejected(val origin: String, val message: String) : ScanUiState
    data class Success(val origin: String, val role: String) : ScanUiState
    data class Error(val title: String, val message: String) : ScanUiState
}

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val store = SiteStore(application)
    private val keyManager = DeviceKeyManager()
    private val api = ScanLatchApi(keyManager)
    private val prefs = application.getSharedPreferences("scanlatch_prefs", Context.MODE_PRIVATE)

    val sites = MutableStateFlow(store.loadSites())
    val refreshing = MutableStateFlow(false)
    val adminData = MutableStateFlow<Map<String, AdminListData>>(emptyMap())
    val adminLoading = MutableStateFlow(false)
    val adminError = MutableStateFlow<String?>(null)
    val lastSetup = MutableStateFlow<AdminSetup?>(null)
    val scanState = MutableStateFlow<ScanUiState>(ScanUiState.Idle)
    val recovery = MutableStateFlow<RecoveryState?>(null)
    val notice = MutableStateFlow<String?>(null)
    val biometricForApprove = MutableStateFlow(prefs.getBoolean(KEY_BIOMETRIC_APPROVE, true))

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
        scanState.value = ScanUiState.Idle
    }

    fun dismissRecovery() {
        recovery.value = null
    }

    fun setBiometricForApprove(enabled: Boolean) {
        biometricForApprove.value = enabled
        prefs.edit().putBoolean(KEY_BIOMETRIC_APPROVE, enabled).apply()
    }

    private fun buildIdentity(origin: String, kid: String?, requireExisting: Boolean): KeyIdentity {
        val alias = keyManager.aliasFor(origin)
        val publicKey = if (requireExisting) {
            keyManager.publicKeyOrNull(alias)
                ?: throw DeviceKeyException.Missing("该站点密钥已丢失，请重置管理员密钥或移除成员站点后重新扫码")
        } else {
            keyManager.getOrCreateKeyPair(alias).public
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
        store.saveSites(updated)
        sites.value = updated
    }

    private fun updatePendingCount(origin: String, count: Int) {
        val snapshot = sites.value
        val updated = snapshot.map { if (it.origin == origin) it.copy(pendingCount = count) else it }
        if (updated != snapshot) saveSites(updated)
    }

    private fun updateMemberPending(origin: String, pending: Boolean) {
        val snapshot = sites.value
        val updated = snapshot.map {
            if (it.origin == origin && it.role == SiteRole.MEMBER) it.copy(pending = pending) else it
        }
        if (updated != snapshot) saveSites(updated)
    }

    fun addAdminSite(input: String) {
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
                val alias = keyManager.aliasFor(origin)
                val keyPair = keyManager.generateFreshKeyPair(alias)
                val encoded = keyPair.public.encoded
                    ?: throw DeviceKeyException.Unavailable("无法读取新生成的公钥")
                val identity = CryptoCodec.deriveDeviceIdentity(encoded)
                val kid = CryptoCodec.generateAdminKid()
                val keyIdentity = KeyIdentity(alias, kid, identity.deviceId, identity.fingerprint, identity.spkiB64Url)
                val setup = buildSetup(origin, keyIdentity, kid)
                val record = SiteRecord(
                    origin = origin,
                    role = SiteRole.ADMIN,
                    kid = kid,
                    deviceId = identity.deviceId,
                    fingerprint = identity.fingerprint,
                    spkiB64 = identity.spkiB64Url,
                    addedAt = System.currentTimeMillis(),
                )
                val updated = sites.value.filterNot { it.origin == origin } + record
                saveSites(updated)
                lastSetup.value = setup
                recovery.value = null
                notice.value = null
            } catch (e: DeviceKeyException) {
                recovery.value = RecoveryState(origin, SiteRole.ADMIN, e.message ?: "硬件密钥不可用")
            } catch (e: Exception) {
                notice.value = "无法生成管理员密钥：${e.message ?: "未知错误"}"
            }
        }
    }

    /** Called after BiometricPrompt confirms an admin key reset. */
    fun resetAdminKey(origin: String) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val existing = sites.value.firstOrNull { it.origin == origin }
                val alias = keyManager.aliasFor(origin)
                val keyPair = keyManager.generateFreshKeyPair(alias)
                val encoded = keyPair.public.encoded
                    ?: throw DeviceKeyException.Unavailable("无法读取新生成的公钥")
                val identity = CryptoCodec.deriveDeviceIdentity(encoded)
                val kid = CryptoCodec.generateAdminKid()
                val keyIdentity = KeyIdentity(alias, kid, identity.deviceId, identity.fingerprint, identity.spkiB64Url)
                val setup = buildSetup(origin, keyIdentity, kid)
                val record = SiteRecord(
                    origin = origin,
                    role = SiteRole.ADMIN,
                    kid = kid,
                    deviceId = identity.deviceId,
                    fingerprint = identity.fingerprint,
                    spkiB64 = identity.spkiB64Url,
                    pendingCount = existing?.pendingCount ?: 0,
                    addedAt = existing?.addedAt ?: System.currentTimeMillis(),
                )
                val updated = sites.value.filterNot { it.origin == origin } + record
                saveSites(updated)
                lastSetup.value = setup
                recovery.value = null
                notice.value = "管理员密钥已重置：请立即更新 Cloudflare 的 SCANLATCH_ADMIN_KEYS，并同时轮换 SCANLATCH_SESSION_SECRET"
            } catch (e: DeviceKeyException) {
                notice.value = e.message ?: "无法重置管理员密钥"
            } catch (e: Exception) {
                notice.value = "无法重置管理员密钥：${e.message ?: "未知错误"}"
            }
        }
    }

    fun removeMemberSite(origin: String) {
        val updated = sites.value.filterNot { it.origin == origin }
        saveSites(updated)
        keyManager.deleteKey(keyManager.aliasFor(origin))
        recovery.value = null
        scanState.value = ScanUiState.Idle
        notice.value = "已移除失效的成员站点，请重新扫描站点二维码提交首次信任申请"
    }

    fun refreshAdminBadges() {
        if (refreshing.value) return
        viewModelScope.launch(Dispatchers.IO) {
            refreshing.value = true
            val snapshot = sites.value
            val updated = snapshot.toMutableList()
            val dataMap = adminData.value.toMutableMap()
            var pendingNotice: String? = null
            for ((index, site) in snapshot.withIndex()) {
                if (site.role != SiteRole.ADMIN) continue
                val kid = site.kid ?: continue
                try {
                    val data = api.adminList(site.origin, keyManager.aliasFor(site.origin), kid)
                    dataMap[site.origin] = data
                    updated[index] = site.copy(pendingCount = data.pending.size)
                } catch (e: DeviceKeyException) {
                    recovery.value = RecoveryState(site.origin, SiteRole.ADMIN, e.message ?: "站点密钥失效")
                    break
                } catch (e: ApiException) {
                    pendingNotice = mapApiError(e)
                } catch (_: Exception) {
                    pendingNotice = "刷新待审数量失败，请稍后重试"
                }
            }
            adminData.value = dataMap
            if (updated != snapshot) saveSites(updated)
            refreshing.value = false
            if (pendingNotice != null && recovery.value == null) notice.value = pendingNotice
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
                val data = api.adminList(origin, keyManager.aliasFor(origin), kid)
                adminData.value = adminData.value + (origin to data)
                updatePendingCount(origin, data.pending.size)
                adminError.value = null
            } catch (e: DeviceKeyException) {
                recovery.value = RecoveryState(origin, SiteRole.ADMIN, e.message ?: "站点密钥失效")
            } catch (e: ApiException) {
                adminError.value = mapApiError(e)
            } catch (_: Exception) {
                adminError.value = "加载失败，请稍后重试"
            } finally {
                adminLoading.value = false
            }
        }
    }

    private fun runAdminAction(origin: String, action: (suspend () -> AdminListData)) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        if (site.role != SiteRole.ADMIN) return
        viewModelScope.launch(Dispatchers.IO) {
            adminError.value = null
            try {
                val data = action()
                adminData.value = adminData.value + (origin to data)
                updatePendingCount(origin, data.pending.size)
            } catch (e: DeviceKeyException) {
                recovery.value = RecoveryState(origin, SiteRole.ADMIN, e.message ?: "站点密钥失效")
            } catch (e: ApiException) {
                adminError.value = mapApiError(e)
            } catch (_: Exception) {
                adminError.value = "操作失败，请稍后重试"
            }
        }
    }

    fun decide(origin: String, targetDeviceId: String, decision: String, durationMs: Long?) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin) {
            val grantExp = if (decision == "approve") {
                if (durationMs == null) null else api.calibratedNow() + durationMs
            } else {
                null
            }
            api.adminDecide(origin, keyManager.aliasFor(origin), kid, targetDeviceId, decision, grantExp)
            api.adminList(origin, keyManager.aliasFor(origin), kid)
        }
    }

    fun revoke(origin: String, targetDeviceId: String) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin) {
            api.adminRevoke(origin, keyManager.aliasFor(origin), kid, targetDeviceId)
            api.adminList(origin, keyManager.aliasFor(origin), kid)
        }
    }

    fun renew(origin: String, targetDeviceId: String, durationMs: Long?) {
        val site = sites.value.firstOrNull { it.origin == origin } ?: return
        val kid = site.kid ?: return
        runAdminAction(origin) {
            val grantExp = if (durationMs == null) null else api.calibratedNow() + durationMs
            api.adminRenew(origin, keyManager.aliasFor(origin), kid, targetDeviceId, grantExp)
            api.adminList(origin, keyManager.aliasFor(origin), kid)
        }
    }

    fun handleScan(raw: String) {
        val qr = parseQrPayload(raw)
        if (qr == null) {
            scanState.value = ScanUiState.Error("无法识别二维码", "这不是有效的扫闩二维码，或内容格式不正确。")
            return
        }
        scanState.value = ScanUiState.Loading(qr.origin)
        viewModelScope.launch(Dispatchers.IO) {
            val local = sites.value.firstOrNull { it.origin == qr.origin }
            try {
                val identity = if (local != null) {
                    buildIdentity(qr.origin, local.kid, requireExisting = true)
                } else {
                    buildIdentity(qr.origin, null, requireExisting = false)
                }
                val adminKid = if (local?.role == SiteRole.ADMIN) local.kid else null
                val probe = api.probe(qr.origin, qr.sid, identity.spkiB64, adminKid)
                if (probe.challengeStatus != "pending") {
                    scanState.value = ScanUiState.Error(
                        "二维码已失效",
                        "该登录二维码已被处理或已过期，请刷新网页二维码后重新扫描。",
                    )
                    return@launch
                }
                when (probe.status) {
                    "admin", "member" -> {
                        if (local == null) {
                            scanState.value = ScanUiState.Error(
                                "未找到本机站点密钥",
                                "该站点没有保存在本机，无法以${if (probe.status == "admin") "管理员" else "成员"}身份批准登录。",
                            )
                            return@launch
                        }
                        if (probe.status == "admin" && (local.role != SiteRole.ADMIN || local.kid == null)) {
                            scanState.value = ScanUiState.Error(
                                "管理员身份不匹配",
                                "服务器认为本机是管理员，但本机缺少对应的管理员站点记录。",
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
                            biometricRequired = biometricForApprove.value,
                        )
                    }
                    "pending" -> scanState.value = ScanUiState.Pending(
                        qr.origin,
                        "该设备已提交访问申请，正在等待管理员审批。",
                    )
                    "blocked" -> scanState.value = ScanUiState.Rejected(
                        qr.origin,
                        "该设备已被管理员拉黑，无法访问此站点。",
                    )
                    else -> {
                        if (probe.mode == "single") {
                            scanState.value = ScanUiState.Rejected(qr.origin, "该站点仅限管理员访问，已拒绝。")
                        } else if (local?.role == SiteRole.ADMIN) {
                            scanState.value = ScanUiState.Error(
                                "管理员密钥未被站点接受",
                                "服务器未把本机识别为管理员。请在 Cloudflare 更新 SCANLATCH_ADMIN_KEYS，或在站点设置中重置管理员密钥。",
                            )
                        } else {
                            scanState.value = ScanUiState.Tofu(qr.origin, qr, identity, probe)
                        }
                    }
                }
            } catch (e: DeviceKeyException) {
                val role = sites.value.firstOrNull { it.origin == qr.origin }?.role ?: SiteRole.MEMBER
                recovery.value = RecoveryState(qr.origin, role, e.message ?: "硬件密钥不可用")
                scanState.value = ScanUiState.Idle
            } catch (e: ApiException) {
                scanState.value = if (e.code == "challenge_expired") {
                    ScanUiState.Error("二维码已失效", mapApiError(e))
                } else {
                    ScanUiState.Error("扫码确认失败", mapApiError(e))
                }
            } catch (_: Exception) {
                scanState.value = ScanUiState.Error("扫码失败", "网络或解析异常，请稍后重试。")
            }
        }
    }

    /** Invoked only after the UI has completed the optional BiometricPrompt. */
    fun approveLogin() {
        val current = scanState.value as? ScanUiState.Approval ?: return
        scanState.value = ScanUiState.Loading(current.origin)
        viewModelScope.launch(Dispatchers.IO) {
            try {
                if (current.role == "admin") {
                    val kid = current.site.kid
                        ?: throw ApiException(0, "missing_kid", "本机缺少管理员标识")
                    api.approveAsAdmin(
                        origin = current.origin,
                        alias = current.identity.alias,
                        kid = kid,
                        sid = current.qr.sid,
                        verifyCode = current.qr.code,
                    )
                } else {
                    api.approveAsMember(
                        origin = current.origin,
                        alias = current.identity.alias,
                        deviceId = current.identity.deviceId,
                        devicePubkey = current.identity.spkiB64,
                        sid = current.qr.sid,
                        verifyCode = current.qr.code,
                    )
                }
                if (current.role == "member") updateMemberPending(current.origin, false)
                scanState.value = ScanUiState.Success(current.origin, current.role)
            } catch (e: DeviceKeyException) {
                recovery.value = RecoveryState(current.origin, current.site.role, e.message ?: "硬件密钥不可用")
                scanState.value = ScanUiState.Idle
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
                val json = api.applyAccess(
                    origin = current.origin,
                    alias = current.identity.alias,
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
                    addedAt = existing?.addedAt ?: System.currentTimeMillis(),
                )
                val updated = sites.value.filterNot { it.origin == current.origin } + record
                saveSites(updated)
                scanState.value = if (status == "approved") {
                    ScanUiState.Success(current.origin, "member")
                } else {
                    ScanUiState.Pending(
                        current.origin,
                        "首次信任申请已提交，等待管理员批准。获批后请重新扫描登录二维码。",
                    )
                }
            } catch (e: DeviceKeyException) {
                recovery.value = RecoveryState(current.origin, SiteRole.MEMBER, e.message ?: "硬件密钥不可用")
                scanState.value = ScanUiState.Idle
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
        "network_error" -> "无法连接站点，请检查网络后重试。"
        "challenge_expired" -> "二维码已过期或已被使用，请刷新网页二维码后重新扫描。"
        "device_revoked" -> "该设备授权已被吊销，请联系管理员。"
        "access_denied" -> "没有访问权限，或站点当前不允许此操作。"
        "invalid_signature" -> "签名校验失败：本机密钥可能已失效或与站点配置不匹配。"
        "replay_detected" -> "请求被判定为重放，请重试。"
        "already_decided" -> "该申请已被其他管理员处理，列表将刷新。"
        "grant_not_found" -> "未找到该成员的授权记录。"
        "grant_not_active" -> "该授权当前不可操作（可能已被吊销或拉黑）。"
        "rate_limited" -> "操作过于频繁，请稍后重试。"
        "queue_full" -> "待审批队列已满，请稍后重试。"
        "origin_mismatch" -> "站点域名校验失败，请确认正式域名。"
        "verify_code_mismatch" -> "核对码不一致，请重新扫描。"
        else -> "请求失败（${e.code}），请稍后重试。"
    }

    private companion object {
        const val KEY_BIOMETRIC_APPROVE = "biometric_approve"
        val SID_RE = Regex("^[A-Za-z0-9_-]{22,86}$")
        val CODE_RE = Regex("^[0-9]{2}-[0-9]{2}$")
    }
}
