package com.scanlatch.app.data

import com.scanlatch.app.crypto.CryptoCodec
import com.scanlatch.app.crypto.PayloadSigner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

/**
 * Minimal OkHttp/JSON client for the /__scanlatch/ endpoints.
 *
 * Every signed request hashes the exact JSON bytes sent, signs the 15-line
 * canonical payload with the per-site Keystore key, converts DER to r||s and
 * sends the signature in X-ScanLatch-Signature. exp_ms is based on serverNow
 * calibration returned by previous responses (and the HTTP Date fallback).
 */
class ScanLatchApi {
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()
    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .callTimeout(25, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    @Volatile
    private var clockOffsetMs: Long = 0L

    @Volatile
    private var calibratedFromServer = false

    fun calibratedNow(): Long = System.currentTimeMillis() + clockOffsetMs

    fun probe(origin: String, sid: String, devicePubkey: String?, adminKid: String?): ProbeInfo {
        val body = JSONObject().put("sid", sid)
        if (devicePubkey != null) body.put("device_pubkey", devicePubkey)
        if (adminKid != null) body.put("admin_kid", adminKid)
        val json = executeJson("$origin/__scanlatch/probe", body.toString(), null)
        return ProbeInfo(
            origin = json.optString("origin", origin),
            sid = json.optString("sid", sid),
            verifyCode = json.optString("verify_code", ""),
            clientIp = json.optString("client_ip", ""),
            clientGeo = json.optString("client_geo", ""),
            clientUa = json.optString("client_ua", ""),
            mode = json.optString("mode", "single"),
            status = json.optString("status", "none"),
            deviceId = json.optString("device_id", ""),
            fingerprint = json.optString("fingerprint", ""),
            challengeStatus = json.optString("challenge_status", "pending"),
            expiresAt = json.optLong("expires_at", 0L),
            serverNow = json.optLong("serverNow", 0L),
            siteName = json.optString("site_name", ""),
        )
    }

    suspend fun approveAsAdmin(origin: String, signer: PayloadSigner, kid: String, sid: String, verifyCode: String): JSONObject =
        postSigned(
            origin = origin,
            apiPath = "/__scanlatch/approve",
            action = "login_approve",
            actorId = kid,
            signer = signer,
            extra = linkedMapOf("sid" to sid, "verify_code" to verifyCode),
            sid = sid,
            verifyCode = verifyCode,
        )

    suspend fun approveAsMember(
        origin: String,
        signer: PayloadSigner,
        deviceId: String,
        devicePubkey: String,
        sid: String,
        verifyCode: String,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/approve",
        action = "login_approve",
        actorId = deviceId,
        signer = signer,
        extra = linkedMapOf(
            "device_pubkey" to devicePubkey,
            "sid" to sid,
            "verify_code" to verifyCode,
        ),
        sid = sid,
        verifyCode = verifyCode,
    )

    suspend fun applyAccess(
        origin: String,
        signer: PayloadSigner,
        deviceId: String,
        devicePubkey: String,
        remark: String,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/apply",
        action = "access_apply",
        actorId = deviceId,
        signer = signer,
        extra = linkedMapOf("device_pubkey" to devicePubkey, "remark" to remark),
    )

    suspend fun adminList(origin: String, signer: PayloadSigner, kid: String): AdminListData {
        val json = postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/list",
            action = "admin_list",
            actorId = kid,
            signer = signer,
            extra = emptyMap(),
        )
        return parseAdminList(json)
    }

    suspend fun adminDecide(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        targetDeviceId: String,
        decision: String,
        grantExpMs: Long?,
    ): JSONObject {
        val extra = linkedMapOf<String, Any?>(
            "target_device_id" to targetDeviceId,
            "decision" to decision,
        )
        if (grantExpMs != null) extra["grant_exp_ms"] = grantExpMs
        return postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/decide",
            action = "admin_decide",
            actorId = kid,
            signer = signer,
            extra = extra,
            targetDeviceId = targetDeviceId,
            decision = decision,
            grantExpMs = grantExpMs,
        )
    }

    suspend fun adminRevoke(origin: String, signer: PayloadSigner, kid: String, targetDeviceId: String): JSONObject =
        postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/revoke",
            action = "admin_revoke",
            actorId = kid,
            signer = signer,
            extra = linkedMapOf("target_device_id" to targetDeviceId, "decision" to "revoke"),
            targetDeviceId = targetDeviceId,
            decision = "revoke",
            grantExpMs = null,
        )

    /** Site-wide purge: revokes every grant/request/session for this origin. */
    suspend fun adminPurge(origin: String, signer: PayloadSigner, kid: String): JSONObject =
        postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/purge",
            action = "admin_purge",
            actorId = kid,
            signer = signer,
            extra = emptyMap(),
        )

    /** Cursor-paginated audit log read: category filter + optional before_id cursor. */
    suspend fun adminAuditList(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        category: String,
        limit: Int,
        beforeId: Long?,
    ): AuditPage {
        val extra = linkedMapOf<String, Any?>(
            "category" to category,
            "limit" to limit,
        )
        if (beforeId != null) extra["before_id"] = beforeId
        val json = postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/audit",
            action = "admin_audit_list",
            actorId = kid,
            signer = signer,
            extra = extra,
            targetDeviceId = beforeId?.toString() ?: "",
            decision = category,
            grantExpMs = limit.toLong(),
        )
        return parseAuditPage(json)
    }

    /** Delete explicit audit ids (1..100) of the current origin. */
    suspend fun adminAuditDeleteByIds(origin: String, signer: PayloadSigner, kid: String, ids: List<Long>): JSONObject {
        val sorted = ids.distinct().sorted()
        val arr = JSONArray()
        for (id in sorted) arr.put(id)
        return postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/audit/delete",
            action = "admin_audit_delete",
            actorId = kid,
            signer = signer,
            extra = linkedMapOf("ids" to arr),
            targetDeviceId = sorted.joinToString(","),
            decision = "ids",
        )
    }

    /** Delete all audit rows matching a category (never "all"). */
    suspend fun adminAuditDeleteByCategory(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        category: String,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/admin/audit/delete",
        action = "admin_audit_delete",
        actorId = kid,
        signer = signer,
        extra = linkedMapOf("category" to category),
        targetDeviceId = category,
        decision = "category",
    )

    /** Clear every audit row of the current origin. */
    suspend fun adminAuditClearAll(origin: String, signer: PayloadSigner, kid: String): JSONObject =
        postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/audit/delete",
            action = "admin_audit_delete",
            actorId = kid,
            signer = signer,
            extra = linkedMapOf("clear_all" to true),
            targetDeviceId = "",
            decision = "clear_all",
        )

    suspend fun adminRenew(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        targetDeviceId: String,
        grantExpMs: Long?,
    ): JSONObject {
        val extra = linkedMapOf<String, Any?>(
            "target_device_id" to targetDeviceId,
            "decision" to "renew",
        )
        if (grantExpMs != null) extra["grant_exp_ms"] = grantExpMs
        return postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/revoke",
            action = "admin_revoke",
            actorId = kid,
            signer = signer,
            extra = extra,
            targetDeviceId = targetDeviceId,
            decision = "renew",
            grantExpMs = grantExpMs,
        )
    }

    private suspend fun postSigned(
        origin: String,
        apiPath: String,
        action: String,
        actorId: String,
        signer: PayloadSigner,
        extra: Map<String, Any?>,
        sid: String = "",
        verifyCode: String = "",
        targetDeviceId: String = "",
        decision: String = "",
        grantExpMs: Long? = null,
    ): JSONObject {
        var lastError: ApiException? = null
        // Retry once on invalid_signature in case local clock was skewed and the
        // first HTTP Date header just calibrated us.
        repeat(2) { attempt ->
            val nonce = CryptoCodec.randomNonce()
            val expMs = calibratedNow() + 55_000L
            val body = JSONObject().put("actor_id", actorId)
            for ((key, value) in extra) {
                if (value != null) body.put(key, value)
            }
            body.put("nonce", nonce)
            body.put("exp_ms", expMs)
            val bodyString = body.toString()
            val bodySha = CryptoCodec.bodySha256B64Url(bodyString.toByteArray(Charsets.UTF_8))
            val payload = CryptoCodec.buildSigningPayload(
                actorId = actorId,
                action = action,
                origin = origin,
                method = "POST",
                apiPath = apiPath,
                sid = sid,
                verifyCode = verifyCode,
                targetDeviceId = targetDeviceId,
                decision = decision,
                grantExpMs = grantExpMs,
                nonce = nonce,
                expMs = expMs,
                bodySha256 = bodySha,
            )
            val der = signer.signDer(payload.toByteArray(Charsets.UTF_8))
            val p1363 = CryptoCodec.derEcdsaToP1363(der)
            val signature = CryptoCodec.encodeBase64Url(p1363)
            try {
                return executeJson("$origin$apiPath", bodyString, signature)
            } catch (e: ApiException) {
                lastError = e
                if (attempt == 0 && e.statusCode == 401 && e.code == "invalid_signature") {
                    // Fall through and retry once with the refreshed clock.
                } else {
                    throw e
                }
            }
        }
        throw lastError ?: ApiException(0, "network_error", "无法连接站点")
    }

    private fun executeJson(url: String, bodyString: String, signature: String?): JSONObject {
        val builder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .header("User-Agent", "ScanLatch-Android/1.0")
            .post(bodyString.toRequestBody(jsonMedia))
        if (signature != null) builder.header("X-ScanLatch-Signature", signature)
        val response = try {
            client.newCall(builder.build()).execute()
        } catch (e: IOException) {
            throw ApiException(0, "network_error", "无法连接站点，请检查网络")
        } catch (e: IllegalArgumentException) {
            throw ApiException(0, "invalid_url", "站点地址无效")
        }
        response.use { res ->
            val text = res.body?.string().orEmpty()
            val json = try {
                if (text.isBlank()) JSONObject() else JSONObject(text)
            } catch (_: Exception) {
                JSONObject()
            }
            val serverNow = if (json.has("serverNow") && !json.isNull("serverNow")) {
                json.optLong("serverNow", -1L)
            } else {
                -1L
            }
            if (serverNow > 0) {
                clockOffsetMs = serverNow - System.currentTimeMillis()
                calibratedFromServer = true
            } else if (!calibratedFromServer) {
                // The HTTP Date header is seconds precision. It is only a first-resort
                // fallback and must never overwrite a millisecond serverNow calibration.
                res.header("Date")?.let { calibrateFromHttpDate(it) }
            }
            if (!res.isSuccessful) {
                val code = if (json.has("error")) json.optString("error", "http_${res.code}") else "http_${res.code}"
                throw ApiException(res.code, code, "请求失败（$code）")
            }
            if (text.isNotBlank() && json.length() == 0) {
                throw ApiException(res.code, "invalid_response", "站点返回了无法解析的响应")
            }
            return json
        }
    }

    private fun calibrateFromHttpDate(header: String) {
        try {
            val format = SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss zzz", Locale.US)
            format.timeZone = TimeZone.getTimeZone("GMT")
            val parsed = format.parse(header) ?: return
            clockOffsetMs = parsed.time - System.currentTimeMillis()
        } catch (_: Exception) {
            // Date header is only a fallback calibration source.
        }
    }

    private fun parseAdminList(json: JSONObject): AdminListData {
        val pending = ArrayList<PendingRequest>()
        val pendingArray = json.optJSONArray("pending") ?: JSONArray()
        for (i in 0 until pendingArray.length()) {
            val obj = pendingArray.optJSONObject(i) ?: continue
            pending.add(
                PendingRequest(
                    deviceId = obj.optString("device_id", ""),
                    fingerprint = obj.optString("fingerprint", ""),
                    remark = obj.optString("remark", ""),
                    clientIp = obj.optString("client_ip", ""),
                    createdAt = obj.optLong("created_at", 0L),
                    updatedAt = obj.optLong("updated_at", 0L),
                ),
            )
        }
        val grants = ArrayList<GrantInfo>()
        val grantArray = json.optJSONArray("grants") ?: JSONArray()
        for (i in 0 until grantArray.length()) {
            val obj = grantArray.optJSONObject(i) ?: continue
            grants.add(
                GrantInfo(
                    deviceId = obj.optString("device_id", ""),
                    fingerprint = obj.optString("fingerprint", ""),
                    remark = obj.optString("remark", ""),
                    status = obj.optString("status", "revoked"),
                    grantVersion = obj.optInt("grant_version", 0),
                    expiresAt = if (!obj.has("expires_at") || obj.isNull("expires_at")) null else obj.optLong("expires_at"),
                    grantedByKid = obj.optString("granted_by_kid", ""),
                    createdAt = obj.optLong("created_at", 0L),
                    updatedAt = obj.optLong("updated_at", 0L),
                ),
            )
        }
        val audits = parseAuditEvents(json.optJSONArray("audit"))
        return AdminListData(
            pending = pending,
            grants = grants,
            audit = audits,
            pendingCount = json.optInt("pending_count", pending.size),
            serverNow = json.optLong("serverNow", 0L),
            siteName = json.optString("site_name", ""),
        )
    }

    private fun parseAuditEvents(array: JSONArray?): List<AuditEvent> {
        val out = ArrayList<AuditEvent>()
        val arr = array ?: return out
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            out.add(
                AuditEvent(
                    id = obj.optLong("id", 0L),
                    eventType = obj.optString("event_type", ""),
                    actorId = obj.optString("actor_id", ""),
                    targetId = obj.optString("target_id", ""),
                    detail = obj.optJSONObject("detail")?.toString() ?: "{}",
                    clientIp = obj.optString("client_ip", ""),
                    createdAt = obj.optLong("created_at", 0L),
                ),
            )
        }
        return out
    }

    private fun parseAuditPage(json: JSONObject): AuditPage {
        val next = if (!json.has("next_before_id") || json.isNull("next_before_id")) {
            null
        } else {
            json.optLong("next_before_id")
        }
        return AuditPage(
            items = parseAuditEvents(json.optJSONArray("items")),
            hasMore = json.optBoolean("has_more", false),
            nextBeforeId = next,
        )
    }
}
