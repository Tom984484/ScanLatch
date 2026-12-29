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
