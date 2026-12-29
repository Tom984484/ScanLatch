package com.scanlatch.app.ui

import com.scanlatch.app.data.SiteRecord

/** Pinned sites first, then newest-added first (order never changes otherwise). */
fun sortSitesByAddedAtDesc(sites: List<SiteRecord>): List<SiteRecord> =
    sites.sortedWith(compareByDescending<SiteRecord> { it.pinned }.thenByDescending { it.addedAt })

/**
 * Home search: an empty query matches everything, otherwise a case-insensitive
 * substring match against the resolved site name (custom / server / host), the
 * raw displayName, the full origin and the short fingerprint.
 */
fun siteMatchesQuery(site: SiteRecord, rawQuery: String): Boolean {
    val query = rawQuery.trim()
    if (query.isEmpty()) return true
    val name = resolveSiteName(site.origin, site)
    return name.contains(query, ignoreCase = true) ||
        site.displayName.contains(query, ignoreCase = true) ||
        site.origin.contains(query, ignoreCase = true) ||
        site.fingerprint.contains(query, ignoreCase = true)
}

/** Keeps the given order when the query is blank. */
fun filterSites(sites: List<SiteRecord>, rawQuery: String): List<SiteRecord> =
    if (rawQuery.trim().isEmpty()) sites else sites.filter { siteMatchesQuery(it, rawQuery) }

/** Chinese label for a server-reported member status (never a raw English key). */
fun memberStatusLabel(status: String): String = when (status) {
    "active" -> "已授权"
    "pending" -> "待审批"
    "rejected" -> "已拒绝"
    "revoked" -> "已撤销"
    "blocked" -> "已拉黑"
    "unknown" -> "状态未知"
    else -> "未同步"
}

/** One-line explanation shown in the member detail dialog. */
fun memberStatusHint(status: String): String = when (status) {
    "active" -> "已获授权，可直接扫码登录站点。"
    "pending" -> "申请正在等待管理员审批；批准后会自动变为「已授权」。"
    "rejected" -> "管理员已拒绝该申请，可重新扫码再次申请。"
    "revoked" -> "授权已失效或被撤销；可重新扫码申请，或移除本机记录。"
    "blocked" -> "该设备已被管理员拉黑，无法再次申请。"
    "unknown" -> "站点尚无该设备的授权或申请记录。"
    else -> "尚未同步站点状态，可点击下方按钮刷新。"
}
