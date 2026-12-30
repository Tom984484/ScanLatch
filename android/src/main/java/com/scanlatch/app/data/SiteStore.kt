package com.scanlatch.app.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypted local site store. The JSON metadata (origins, role labels, admin
 * kids, public SPKI and fingerprints) is AES-256-GCM encrypted with a key that
 * lives in Android Keystore. No private key and no SCANLATCH_SESSION_SECRET is
 * ever written here.
 */
data class SiteLoadResult(
    val sites: List<SiteRecord>,
    /** Non-null when persisted data exists but could not be decrypted/parsed. */
    val error: String? = null,
)

class SiteStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /**
     * Decryption failures are surfaced instead of silently returning an empty
     * list, so the UI can explain that the Keystore key changed or was cleared.
     */
    fun loadSites(): SiteLoadResult {
        val stored = prefs.getString(KEY_SITES, null) ?: return SiteLoadResult(emptyList(), null)
        return try {
            val plain = decrypt(stored)
            val array = JSONArray(plain)
            val result = ArrayList<SiteRecord>(array.length())
            for (i in 0 until array.length()) {
                val obj = array.getJSONObject(i)
                val role = try {
                    SiteRole.valueOf(obj.optString("role", "MEMBER"))
                } catch (_: IllegalArgumentException) {
                    SiteRole.MEMBER
                }
                result.add(
                    SiteRecord(
                        origin = obj.getString("origin"),
                        role = role,
                        kid = if (obj.isNull("kid")) null else obj.optString("kid"),
                        deviceId = obj.getString("deviceId"),
                        fingerprint = obj.getString("fingerprint"),
                        spkiB64 = obj.getString("spkiB64"),
                        pending = obj.optBoolean("pending", false),
                        pendingCount = obj.optInt("pendingCount", 0),
                        addedAt = obj.optLong("addedAt", System.currentTimeMillis()),
                        displayName = obj.optString("displayName", ""),
                        isCustomName = obj.optBoolean("isCustomName", false),
                        pinned = obj.optBoolean("pinned", false),
                        mode = obj.optString("mode", ""),
                        memberStatus = obj.optString("memberStatus", ""),
                        memberPolicyId = obj.optString("memberPolicyId", ""),
                        memberPolicyName = obj.optString("memberPolicyName", ""),
                        memberExpiresAt = if (obj.has("memberExpiresAt") && !obj.isNull("memberExpiresAt")) {
                            obj.optLong("memberExpiresAt")
                        } else {
                            null
                        },
                    ),
                )
            }
            SiteLoadResult(result, null)
        } catch (_: Exception) {
            SiteLoadResult(
                sites = emptyList(),
                error = "本机加密站点列表解密失败：Keystore 密钥可能已变更或被系统清除。请重新添加站点或重新扫码提交申请。",
            )
        }
    }

    fun saveSites(sites: List<SiteRecord>) {
        val array = JSONArray()
        for (site in sites) {
            val obj = JSONObject()
                .put("origin", site.origin)
                .put("role", site.role.name)
                .put("kid", site.kid ?: JSONObject.NULL)
                .put("deviceId", site.deviceId)
                .put("fingerprint", site.fingerprint)
                .put("spkiB64", site.spkiB64)
                .put("pending", site.pending)
                .put("pendingCount", site.pendingCount)
                .put("addedAt", site.addedAt)
                .put("displayName", site.displayName)
                .put("isCustomName", site.isCustomName)
                .put("pinned", site.pinned)
                .put("mode", site.mode)
                .put("memberStatus", site.memberStatus)
                .put("memberPolicyId", site.memberPolicyId)
                .put("memberPolicyName", site.memberPolicyName)
                .put("memberExpiresAt", site.memberExpiresAt ?: JSONObject.NULL)
            array.put(obj)
        }
        val encrypted = encrypt(array.toString())
        prefs.edit().putString(KEY_SITES, encrypted).apply()
    }

    private fun getOrCreateStoreKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = keyStore.getKey(STORE_KEY_ALIAS, null)
        if (existing is SecretKey) return existing
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            STORE_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateStoreKey())
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(iv.size + ciphertext.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(ciphertext, 0, combined, iv.size, ciphertext.size)
        return Base64.getEncoder().encodeToString(combined)
    }

    private fun decrypt(stored: String): String {
        val combined = Base64.getDecoder().decode(stored)
        require(combined.size > 12) { "corrupt site store" }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val key = keyStore.getKey(STORE_KEY_ALIAS, null) as? SecretKey
            ?: throw IllegalStateException("site store key missing")
        val iv = combined.copyOfRange(0, 12)
        val ciphertext = combined.copyOfRange(12, combined.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
    }

    private companion object {
        const val PREFS_NAME = "scanlatch_sites"
        const val KEY_SITES = "sites_v1"
        const val STORE_KEY_ALIAS = "scanlatch_store_key_v1"
    }
}
