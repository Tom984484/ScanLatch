package com.scanlatch.app.data

import java.net.URLDecoder
import java.util.Locale

/**
 * Client-side mirror of edge/src/path-policy.js validation for permission
 * templates. Keeping the same rules here avoids sending fields the Worker
 * would reject with 400 invalid_path / invalid_method.
 */
object PolicyPathRules {
    private val VALID_METHODS = setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
    private val ENCODING_TRAPS = listOf("%2e", "%2f", "%5c", "%00", "%3f", "%23", "%25")

    /** Returns normalized (trailing slash stripped, de-duplicated) paths, or null if any is invalid. */
    fun normalizePaths(rawPaths: List<String>): List<String>? {
        val out = ArrayList<String>(rawPaths.size)
        for (raw in rawPaths) {
            val value = raw.trim()
            if (!isValidPath(value)) return null
            val stripped = if (value.length > 1) value.trimEnd('/') else value
            val prefix = if (stripped.isEmpty()) "/" else stripped
            if (prefix != "/" && !isValidPath(prefix)) return null
            if (prefix !in out) out.add(prefix)
        }
        return out
    }

    /** Returns ["*"] or a de-duplicated uppercase method list, or null when invalid. */
    fun normalizeMethods(rawMethods: List<String>): List<String>? {
        if (rawMethods.isEmpty()) return null
        val normalized = rawMethods
            .map { it.trim().uppercase(Locale.ROOT) }
            .filter { it.isNotEmpty() }
            .distinct()
        if (normalized.isEmpty()) return null
        if (normalized.size == 1 && normalized[0] == "*") return listOf("*")
        if ("*" in normalized) return null
        if (normalized.any { it !in VALID_METHODS }) return null
        return normalized
    }

    private fun isValidPath(value: String): Boolean {
        if (value.isEmpty() || value.length > 2048) return false
        if (!value.startsWith("/")) return false
        if (value.contains("//") || value.contains("\\") || value.contains(":")) return false
        if (value.contains("?") || value.contains("#") || value.contains("..")) return false
        if (value.any { it.code <= 0x1f || it.code == 0x7f }) return false
        val lower = value.lowercase(Locale.ROOT)
        if (ENCODING_TRAPS.any { lower.contains(it) }) return false
        val decoded = try {
            // Like decodeURIComponent(), '+' must stay a literal plus, not become a space.
            URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")
        } catch (_: Exception) {
            return false
        }
        if (decoded.contains("\\") || decoded.contains('\u0000')) return false
        if (decoded.any { it.code <= 0x1f || it.code == 0x7f }) return false
        if (decoded.split('/').any { it == "." || it == ".." }) return false
        return true
    }
}
