package com.scanlatch.app.data

import com.scanlatch.app.crypto.CryptoCodec

/** One SCANLATCH_ADMIN_KEYS entry: public SPKI only, never private material. */
data class AdminKeyEntry(val kid: String, val spkiB64: String)

sealed interface AdminKeysMergeResult {
    data class Ok(val value: String, val entries: List<AdminKeyEntry>, val added: Int) : AdminKeysMergeResult
    data class Error(val message: String) : AdminKeysMergeResult
}

/**
 * Pure, unit-testable logic for the backup-admin pairing helper.
 *
 * It only ever handles PUBLIC SPKI keys (`kid:spki_b64url`) — exactly the wire
 * format of the Cloudflare `SCANLATCH_ADMIN_KEYS` variable (max 5 keys). No
 * private key, Keystore handle or signature is ever accepted or produced here.
 */
object AdminKeysMerge {
    const val MAX_KEYS = 5
    const val MAX_VALUE_LENGTH = 4096
    private val KID_RE = Regex("^[a-zA-Z0-9_-]{4,24}$")

    fun format(entries: List<AdminKeyEntry>): String =
        entries.joinToString(",") { "${it.kid}:${it.spkiB64}" }

    /** True when [kid] matches the server-side KID_RE. */
    fun validKid(kid: String): Boolean = KID_RE.matches(kid)

    /**
     * Validate one entry. Returns null when valid, otherwise a short Chinese
     * error message. [CryptoCodec.parseSpkiPublicKey] proves the SPKI parses as
     * an EC P-256 public key.
     */
    fun validateEntry(kid: String, spkiB64: String): String? {
        if (!validKid(kid)) return "kid 非法：仅允许 4-24 位字母、数字、下划线和连字符"
        if (spkiB64.isBlank()) return "公钥为空"
        if (spkiB64.length > 512) return "公钥过长"
        return try {
            CryptoCodec.parseSpkiPublicKey(spkiB64)
            null
        } catch (_: Exception) {
            "公钥不是合法的 P-256 SPKI"
        }
    }

    /** Parse `kid:spki,kid:spki` into entries. Returns (entries, errorMessage). */
    fun parseList(raw: String): Pair<List<AdminKeyEntry>, String?> {
        val text = raw.trim()
        if (text.isEmpty()) return emptyList<AdminKeyEntry>() to null
        if (text.length > MAX_VALUE_LENGTH) return emptyList<AdminKeyEntry>() to "内容过长"
        val entries = ArrayList<AdminKeyEntry>()
        val seenKids = HashSet<String>()
        for (part in text.split(",")) {
            val item = part.trim()
            if (item.isEmpty()) return emptyList<AdminKeyEntry>() to "存在空条目（多余的逗号）"
            val colon = item.indexOf(':')
            if (colon <= 0 || colon != item.lastIndexOf(':')) {
                return emptyList<AdminKeyEntry>() to "条目必须为 kid:spki 格式"
            }
            val kid = item.substring(0, colon)
            val spki = item.substring(colon + 1)
            validateEntry(kid, spki)?.let { return emptyList<AdminKeyEntry>() to it }
            if (!seenKids.add(kid)) return emptyList<AdminKeyEntry>() to "kid 重复：$kid"
            entries.add(AdminKeyEntry(kid, spki))
        }
        return entries to null
    }

    /**
     * Merge the existing `SCANLATCH_ADMIN_KEYS` value with one or more new
     * public keys. Rejects kid conflicts, de-duplicates identical keys and
     * enforces the 5-key ceiling.
     */
    fun merge(existingRaw: String, additions: List<AdminKeyEntry>): AdminKeysMergeResult {
        val (existing, parseError) = parseList(existingRaw)
        if (parseError != null) return AdminKeysMergeResult.Error("现有 SCANLATCH_ADMIN_KEYS $parseError")

        val entries = ArrayList<AdminKeyEntry>(existing)
        val byKid = HashMap<String, String>()
        val bySpki = HashSet<String>()
        for (entry in entries) {
            byKid[entry.kid] = entry.spkiB64
            bySpki.add(entry.spkiB64)
        }
        var added = 0
        for (addition in additions) {
            val kid = addition.kid.trim()
            val spki = addition.spkiB64.trim()
            validateEntry(kid, spki)?.let { return AdminKeysMergeResult.Error(it) }
            val existingSpki = byKid[kid]
            if (existingSpki != null) {
                if (existingSpki == spki) continue // identical entry: dedupe
                return AdminKeysMergeResult.Error("kid 冲突：$kid 已绑定另一把公钥")
            }
            if (!bySpki.add(spki)) continue // same public key under another kid: dedupe
            entries.add(AdminKeyEntry(kid, spki))
            byKid[kid] = spki
            added += 1
        }
        if (entries.size > MAX_KEYS) {
            return AdminKeysMergeResult.Error("SCANLATCH_ADMIN_KEYS 最多 ${MAX_KEYS} 把公钥，当前合并后为 ${entries.size} 把")
        }
        return AdminKeysMergeResult.Ok(format(entries), entries, added)
    }
}
