package com.scanlatch.app.data

import com.scanlatch.app.crypto.CryptoCodec
import com.scanlatch.app.crypto.PayloadSigner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.ResponseBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/** Largest accepted JSON response body from a site (1 MB). */
private const val MAX_RESPONSE_BYTES = 1024 * 1024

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

    /** One site's clock calibration: offset to add to the local wall clock. */
    private data class ClockCalibration(val offsetMs: Long, val fromServer: Boolean)

    // Calibration is per origin: a skewed site (or a wrong serverNow from one
    // origin) must never shift the signed timestamps of every other site.
    private val clocks = ConcurrentHashMap<String, ClockCalibration>()

    @Volatile
    private var lastClockOrigin: String? = null

    private fun offsetFor(origin: String): Long = clocks[origin]?.offsetMs ?: 0L

    /** Calibrated clock for the most recently contacted origin (UI countdowns). */
    fun calibratedNow(): Long = System.currentTimeMillis() + offsetFor(lastClockOrigin ?: "")

    /** Calibrated clock for one specific site. */
    fun calibratedNow(origin: String): Long = System.currentTimeMillis() + offsetFor(origin)

    fun probe(origin: String, sid: String, devicePubkey: String?, adminKid: String?): ProbeInfo {
        val body = JSONObject().put("sid", sid)
        if (devicePubkey != null) body.put("device_pubkey", devicePubkey)
        if (adminKid != null) body.put("admin_kid", adminKid)
        val json = executeJson(origin, "$origin/__scanlatch/probe", body.toString(), null)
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

    /** Hardware-signed, read-only member state for the current origin. */
    suspend fun memberStatus(
        origin: String,
        signer: PayloadSigner,
        deviceId: String,
        devicePubkey: String,
    ): MemberStatusInfo {
        val json = postSigned(
            origin = origin,
            apiPath = "/__scanlatch/member/status",
            action = "member_status",
            actorId = deviceId,
            signer = signer,
            extra = linkedMapOf("device_pubkey" to devicePubkey),
        )
        return MemberStatusInfo(
            status = json.optString("status", "unknown"),
            siteName = json.optString("site_name", ""),
            mode = json.optString("mode", ""),
            policyId = if (!json.has("policy_id") || json.isNull("policy_id")) null else json.optString("policy_id"),
            policyName = if (!json.has("policy_name") || json.isNull("policy_name")) null else json.optString("policy_name"),
            expiresAt = if (!json.has("expires_at") || json.isNull("expires_at")) null else json.optLong("expires_at"),
            serverNow = json.optLong("serverNow", 0L),
        )
    }

    /**
     * Hardware-signed member-initiated leave: revokes an active grant + its
     * sessions, or withdraws a still-pending application (same 15-line envelope).
     */
    suspend fun memberLeave(
        origin: String,
        signer: PayloadSigner,
        deviceId: String,
        devicePubkey: String,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/member/leave",
        action = "member_leave",
        actorId = deviceId,
        signer = signer,
        extra = linkedMapOf("device_pubkey" to devicePubkey),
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

    /**
     * Approve/reject/block a pending request.
     *
     * [policyProvided] mirrors the v2 wire contract: when false the JSON body
     * OMITS `policy_id` entirely, so the server keeps the grant's current
     * template untouched (v1.0.0 compatible). When true, `policyId == null`
     * is sent as an explicit JSON null (clear the template).
     */
    suspend fun adminDecide(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        targetDeviceId: String,
        decision: String,
        grantExpMs: Long?,
        policyId: String? = null,
        policyProvided: Boolean = false,
    ): JSONObject {
        val extra = linkedMapOf<String, Any?>(
            "target_device_id" to targetDeviceId,
            "decision" to decision,
        )
        if (grantExpMs != null) extra["grant_exp_ms"] = grantExpMs
        if (policyProvided) extra["policy_id"] = if (policyId == null) JSONObject.NULL else policyId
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

    /* ---------------------- v2: permission templates ---------------------- */

    suspend fun adminPolicyList(origin: String, signer: PayloadSigner, kid: String): List<PolicyTemplate> {
        val json = postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/policy/list",
            action = "admin_policy_list",
            actorId = kid,
            signer = signer,
            extra = emptyMap(),
        )
        return parsePolicies(json)
    }

    suspend fun adminPolicyUpsert(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        policyId: String,
        name: String,
        description: String,
        allowPaths: List<String>,
        denyPaths: List<String>,
        methods: List<String>,
    ): JSONObject {
        val allow = JSONArray()
        allowPaths.forEach { allow.put(it) }
        val deny = JSONArray()
        denyPaths.forEach { deny.put(it) }
        val methodArray = JSONArray()
        methods.forEach { methodArray.put(it) }
        return postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/policy/upsert",
            action = "admin_policy_upsert",
            actorId = kid,
            signer = signer,
            extra = linkedMapOf(
                "policy_id" to policyId,
                "name" to name,
                "description" to description,
                "allow_paths" to allow,
                "deny_paths" to deny,
                "methods" to methodArray,
            ),
            targetDeviceId = policyId,
        )
    }

    suspend fun adminPolicyDelete(origin: String, signer: PayloadSigner, kid: String, policyId: String): JSONObject =
        postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/policy/delete",
            action = "admin_policy_delete",
            actorId = kid,
            signer = signer,
            extra = linkedMapOf("policy_id" to policyId),
            targetDeviceId = policyId,
        )

    /** Switch an existing active grant's template (null = clear to v1 compatible). */
    suspend fun adminGrantPolicy(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        targetDeviceId: String,
        policyId: String?,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/admin/grant/policy",
        action = "admin_grant_policy",
        actorId = kid,
        signer = signer,
        extra = linkedMapOf(
            "target_device_id" to targetDeviceId,
            "policy_id" to if (policyId == null) JSONObject.NULL else policyId,
        ),
        targetDeviceId = targetDeviceId,
        decision = "policy",
    )

    /** Admin edit of a granted member's remark ("" clears it). */
    suspend fun adminGrantRemark(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        targetDeviceId: String,
        remark: String,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/admin/grant/remark",
        action = "admin_grant_remark",
        actorId = kid,
        signer = signer,
        extra = linkedMapOf("target_device_id" to targetDeviceId, "remark" to remark),
        targetDeviceId = targetDeviceId,
        decision = "remark",
    )

    /** Admin delete of one REVOKED grant record (active/blocked are 409 refusals). */
    suspend fun adminGrantDelete(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        targetDeviceId: String,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/admin/grant/delete",
        action = "admin_grant_delete",
        actorId = kid,
        signer = signer,
        extra = linkedMapOf("target_device_id" to targetDeviceId),
        targetDeviceId = targetDeviceId,
        decision = "delete",
    )

    /* ------------------------ v2: online sessions ------------------------- */

    suspend fun adminSessionList(origin: String, signer: PayloadSigner, kid: String): List<OnlineSession> {
        val json = postSigned(
            origin = origin,
            apiPath = "/__scanlatch/admin/session/list",
            action = "admin_session_list",
            actorId = kid,
            signer = signer,
            extra = emptyMap(),
        )
        return parseSessions(json)
    }

    suspend fun adminSessionRevokeByHandle(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        sessionHandle: String,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/admin/session/revoke",
        action = "admin_session_revoke",
        actorId = kid,
        signer = signer,
        extra = linkedMapOf("session_handle" to sessionHandle),
        targetDeviceId = sessionHandle,
        decision = "session",
    )

    /** Kick every live session of one member/admin (the body field is target_actor_id). */
    suspend fun adminSessionRevokeByActor(
        origin: String,
        signer: PayloadSigner,
        kid: String,
        targetActorId: String,
    ): JSONObject = postSigned(
        origin = origin,
        apiPath = "/__scanlatch/admin/session/revoke",
        action = "admin_session_revoke",
        actorId = kid,
        signer = signer,
        extra = linkedMapOf("target_actor_id" to targetActorId),
        targetDeviceId = targetActorId,
        decision = "actor",
    )

    private fun parsePolicies(json: JSONObject): List<PolicyTemplate> {
        val out = ArrayList<PolicyTemplate>()
        val array = json.optJSONArray("policies") ?: return out
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            out.add(
                PolicyTemplate(
                    policyId = obj.optString("policy_id", ""),
                    name = obj.optString("name", ""),
                    description = obj.optString("description", ""),
                    allowPaths = stringList(obj.optJSONArray("allow_paths")),
                    denyPaths = stringList(obj.optJSONArray("deny_paths")),
                    methods = stringList(obj.optJSONArray("methods")),
                    activeGrants = obj.optInt("active_grants", 0),
                    createdAt = obj.optLong("created_at", 0L),
                    updatedAt = obj.optLong("updated_at", 0L),
                ),
            )
        }
        return out
    }

    private fun parseSessions(json: JSONObject): List<OnlineSession> {
        val out = ArrayList<OnlineSession>()
        val array = json.optJSONArray("sessions") ?: return out
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            out.add(
                OnlineSession(
                    sessionHandle = obj.optString("session_handle", ""),
                    role = obj.optString("role", ""),
                    actorId = obj.optString("actor_id", ""),
                    policyId = if (!obj.has("policy_id") || obj.isNull("policy_id")) null else obj.optString("policy_id"),
                    uaHint = obj.optString("ua_hint", ""),
                    createdAt = obj.optLong("created_at", 0L),
                    lastSeenAt = if (!obj.has("last_seen_at") || obj.isNull("last_seen_at")) null else obj.optLong("last_seen_at"),
                    expiresAt = obj.optLong("expires_at", 0L),
                ),
            )
        }
        return out
    }

    private fun stringList(array: JSONArray?): List<String> {
        val out = ArrayList<String>()
        array ?: return out
        for (i in 0 until array.length()) {
            val value = array.optString(i, "")
            if (value.isNotEmpty()) out.add(value)
        }
        return out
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
            val expMs = calibratedNow(origin) + 55_000L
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
                return executeJson(origin, "$origin$apiPath", bodyString, signature)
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

    private fun executeJson(origin: String, url: String, bodyString: String, signature: String?): JSONObject {
        val builder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .header("User-Agent", "ScanLatch-Android/2.0")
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
            val text = readBoundedBody(res.body)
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
                clocks[origin] = ClockCalibration(serverNow - System.currentTimeMillis(), true)
                lastClockOrigin = origin
            } else {
                val existing = clocks[origin]
                // A 401 invalid_signature without serverNow is proof that the current
                // offset is wrong: allow the HTTP Date header to re-calibrate (so the
                // single retry in postSigned uses a fresh clock).
                val signatureRejected = res.code == 401 && json.optString("error", "") == "invalid_signature"
                if (existing == null || !existing.fromServer || signatureRejected) {
                    // The HTTP Date header is seconds precision: first-resort fallback,
                    // and forced re-calibration only on a rejected signature.
                    res.header("Date")?.let { calibrateFromHttpDate(origin, it) }
                }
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

    /** Hard cap on a JSON response body; a runaway response can never OOM the app. */
    private fun readBoundedBody(body: ResponseBody?): String {
        if (body == null) return ""
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8 * 1024)
        body.byteStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read == -1) break
                if (out.size() + read > MAX_RESPONSE_BYTES) {
                    throw ApiException(413, "response_too_large", "站点响应过大")
                }
                out.write(buffer, 0, read)
            }
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    private fun calibrateFromHttpDate(origin: String, header: String) {
        try {
            val format = SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss zzz", Locale.US)
            format.timeZone = TimeZone.getTimeZone("GMT")
            val parsed = format.parse(header) ?: return
            clocks[origin] = ClockCalibration(parsed.time - System.currentTimeMillis(), false)
            lastClockOrigin = origin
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
                    policyId = if (!obj.has("policy_id") || obj.isNull("policy_id")) null else obj.optString("policy_id"),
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
                    policyId = if (!obj.has("policy_id") || obj.isNull("policy_id")) null else obj.optString("policy_id"),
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
            mode = json.optString("mode", "multi"),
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
