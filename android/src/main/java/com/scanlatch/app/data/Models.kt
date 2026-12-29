package com.scanlatch.app.data

enum class SiteRole { ADMIN, MEMBER }

data class SiteRecord(
    val origin: String,
    val role: SiteRole,
    val kid: String?,
    val deviceId: String,
    val fingerprint: String,
    val spkiB64: String,
    val pending: Boolean = false,
    val pendingCount: Int = 0,
    val addedAt: Long = System.currentTimeMillis(),
    /** User-defined name, or the server's SCANLATCH_SITE_NAME when [isCustomName] is false. */
    val displayName: String = "",
    /** True only when the user renamed this site locally (wins over server name). */
    val isCustomName: Boolean = false,
    /** Locally pinned on the home screen (pinned sites sort above the rest). */
    val pinned: Boolean = false,
    /** Last server-reported SCANLATCH_MODE ("single" / "multi"), cached to avoid tab flash. */
    val mode: String = "",
    /**
     * Last server-reported member status: active | pending | rejected | revoked |
     * blocked | unknown. Empty until the first member/status sync.
     */
    val memberStatus: String = "",
    val memberPolicyId: String = "",
    val memberPolicyName: String = "",
    val memberExpiresAt: Long? = null,
)

/** One-time material shown after generating/resetting an admin key; the secret is never persisted. */
data class AdminSetup(
    val origin: String,
    val kid: String,
    val fingerprint: String,
    val adminKeysLine: String,
    val sessionSecret: String,
)

data class QrPayload(
    val version: Int,
    val origin: String,
    val sid: String,
    val code: String,
    val exp: Long,
)

data class ProbeInfo(
    val origin: String,
    val sid: String,
    val verifyCode: String,
    val clientIp: String,
    val clientGeo: String,
    val clientUa: String,
    val mode: String,
    val status: String,
    val deviceId: String,
    val fingerprint: String,
    val challengeStatus: String,
    val expiresAt: Long,
    val serverNow: Long,
    val siteName: String = "",
)

/** Signed response of POST /__scanlatch/member/status (read-only member state). */
data class MemberStatusInfo(
    val status: String,
    val siteName: String,
    val mode: String,
    val policyId: String?,
    val policyName: String?,
    val expiresAt: Long?,
    val serverNow: Long,
)

data class PendingRequest(
    val deviceId: String,
    val fingerprint: String,
    val remark: String,
    val clientIp: String,
    val createdAt: Long,
    val updatedAt: Long,
    val policyId: String? = null,
)

data class GrantInfo(
    val deviceId: String,
    val fingerprint: String,
    val remark: String,
    val status: String,
    val grantVersion: Int,
    val expiresAt: Long?,
    val grantedByKid: String,
    val createdAt: Long,
    val updatedAt: Long,
    val policyId: String? = null,
)

/** v2 permission template (`__scanlatch_policies`). */
data class PolicyTemplate(
    val policyId: String,
    val name: String,
    val description: String,
    val allowPaths: List<String>,
    val denyPaths: List<String>,
    val methods: List<String>,
    val activeGrants: Int,
    val createdAt: Long,
    val updatedAt: Long,
)

/** v2 online session row — the server only exposes the one-way session_handle. */
data class OnlineSession(
    val sessionHandle: String,
    val role: String,
    val actorId: String,
    val policyId: String?,
    val uaHint: String,
    val createdAt: Long,
    val lastSeenAt: Long?,
    val expiresAt: Long,
)

data class AuditEvent(
    val id: Long,
    val eventType: String,
    val actorId: String,
    val targetId: String,
    val detail: String,
    val clientIp: String,
    val createdAt: Long,
)

/** One cursor page of audit logs from POST /__scanlatch/admin/audit. */
data class AuditPage(
    val items: List<AuditEvent>,
    val hasMore: Boolean,
    val nextBeforeId: Long?,
)

data class AdminListData(
    val pending: List<PendingRequest>,
    val grants: List<GrantInfo>,
    val audit: List<AuditEvent>,
    val pendingCount: Int,
    val serverNow: Long,
    val siteName: String = "",
    /** SCANLATCH_MODE of the site: "single" hides member/policy management. */
    val mode: String = "multi",
)

class ApiException(
    val statusCode: Int,
    val code: String,
    message: String = code,
) : Exception(message)
