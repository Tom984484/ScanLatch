package com.scanlatch.app.ui

import com.scanlatch.app.data.SiteRecord

/** Max characters accepted for a site label (mirrors SCANLATCH_SITE_NAME = 40). */
const val SITE_NAME_MAX = 40

/** Max characters shown in a BiometricPrompt subtitle before eliding with an ellipsis. */
private const val SUBTITLE_NAME_MAX = 22

/** Trim, drop control characters, collapse whitespace and cap at [SITE_NAME_MAX]. */
fun sanitizeSiteNameInput(raw: String): String {
    val cleaned = raw
        .replace(Regex("[\\u0000-\\u001F\\u007F-\\u009F]"), " ")
        .replace(Regex("\\s+"), " ")
        .trim()
    return if (cleaned.length > SITE_NAME_MAX) cleaned.take(SITE_NAME_MAX) else cleaned
}

/**
 * Live text-field filter for the add-site / rename inputs: drops control
 * characters and newlines and caps the length, but never trims. Trimming here
 * would swallow a space the moment it is typed. Final trimming / whitespace
 * collapsing stays in [sanitizeSiteNameInput] at save time.
 */
fun filterSiteNameInput(raw: String): String {
    val cleaned = raw.replace(Regex("[\\u0000-\\u001F\\u007F-\\u009F]"), "")
    return if (cleaned.length > SITE_NAME_MAX) cleaned.take(SITE_NAME_MAX) else cleaned
}

/** Bare host name of an origin (fallback label when neither custom nor server name exists). */
fun originHost(origin: String): String =
    origin.removePrefix("https://").removePrefix("http://").trimEnd('/')

/**
 * Display-name priority: user custom name > server `site_name` > bare host.
 */
fun resolveSiteName(origin: String, site: SiteRecord?, serverName: String = ""): String {
    if (site != null && site.isCustomName && site.displayName.isNotBlank()) return site.displayName
    if (serverName.isNotBlank()) return serverName
    if (site != null && site.displayName.isNotBlank()) return site.displayName
    return originHost(origin)
}

/** Truncate a site name for biometric subtitles (> 22 chars -> prefix + "…"). */
fun truncateSiteName(name: String): String =
    if (name.length > SUBTITLE_NAME_MAX) name.take(SUBTITLE_NAME_MAX) + "…" else name

/** Uniform biometric subtitle format: "<动作> · <站点名>". */
fun biometricSubtitle(action: String, siteName: String): String =
    "$action · ${truncateSiteName(siteName)}"
