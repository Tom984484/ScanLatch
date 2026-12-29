package com.scanlatch.app

import com.scanlatch.app.crypto.CryptoCodec
import com.scanlatch.app.data.AdminKeyEntry
import com.scanlatch.app.data.AdminKeysMerge
import com.scanlatch.app.data.AdminKeysMergeResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/** JVM unit tests for the backup-admin pairing merge logic (public keys only). */
class AdminKeysMergeTest {
    private fun spki(): String {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        return CryptoCodec.encodeBase64Url(generator.generateKeyPair().public.encoded)
    }

    @Test
    fun mergeAddsNewKeyAndFormatsKidColonSpki() {
        val a = spki()
        val b = spki()
        val result = AdminKeysMerge.merge("kidA:$a", listOf(AdminKeyEntry("kidB", b)))
        assertTrue(result is AdminKeysMergeResult.Ok)
        val ok = result as AdminKeysMergeResult.Ok
        assertEquals(1, ok.added)
        assertEquals("kidA:$a,kidB:$b", ok.value)
        assertEquals(2, ok.entries.size)
    }

    @Test
    fun duplicateEntriesAreDeduplicated() {
        val a = spki()
        val same = AdminKeysMerge.merge("kidA:$a", listOf(AdminKeyEntry("kidA", a)))
        assertTrue(same is AdminKeysMergeResult.Ok)
        assertEquals(0, (same as AdminKeysMergeResult.Ok).added)
        val sameSpkiOtherKid = AdminKeysMerge.merge("kidA:$a", listOf(AdminKeyEntry("kidB", a)))
        assertEquals(0, (sameSpkiOtherKid as AdminKeysMergeResult.Ok).added)
    }

    @Test
    fun kidConflictWithDifferentKeyIsRejected() {
        val a = spki()
        val b = spki()
        val result = AdminKeysMerge.merge("kidA:$a", listOf(AdminKeyEntry("kidA", b)))
        assertTrue(result is AdminKeysMergeResult.Error)
        assertTrue((result as AdminKeysMergeResult.Error).message.contains("kid 冲突"))
    }

    @Test
    fun moreThanFiveKeysIsRejected() {
        val entries = (1..5).map { AdminKeyEntry("kid$it", spki()) }
        val existing = entries.joinToString(",") { "${it.kid}:${it.spkiB64}" }
        val result = AdminKeysMerge.merge(existing, listOf(AdminKeyEntry("kid6", spki())))
        assertTrue(result is AdminKeysMergeResult.Error)
        assertTrue((result as AdminKeysMergeResult.Error).message.contains("最多"))
    }

    @Test
    fun invalidKidAndInvalidSpkiAreRejected() {
        val a = spki()
        assertNotNull(AdminKeysMerge.validateEntry("ab", a))
        assertNotNull(AdminKeysMerge.validateEntry("has space", a))
        assertNotNull(AdminKeysMerge.validateEntry("kidA", "not-base64url!!"))
        assertNotNull(AdminKeysMerge.validateEntry("kidA", CryptoCodec.encodeBase64Url(ByteArray(10))))
        assertEquals(null, AdminKeysMerge.validateEntry("kidA", a))
    }

    @Test
    fun parseListRejectsGarbage() {
        val (entries, error) = AdminKeysMerge.parseList("not-a-key")
        assertTrue(entries.isEmpty())
        assertNotNull(error)
        val (empty, emptyError) = AdminKeysMerge.parseList("   ")
        assertTrue(empty.isEmpty())
        assertEquals(null, emptyError)
    }
}
