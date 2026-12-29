package com.scanlatch.app

import com.scanlatch.app.data.SiteRecord
import com.scanlatch.app.data.SiteRole
import com.scanlatch.app.ui.filterSites
import com.scanlatch.app.ui.siteMatchesQuery
import com.scanlatch.app.ui.sortSitesByAddedAtDesc
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests for the home site list: newest-added-first ordering and the
 * case-insensitive site search (name / origin / fingerprint).
 */
class SiteListTest {
    private fun site(
        origin: String,
        addedAt: Long,
        name: String = "",
        custom: Boolean = false,
        fingerprint: String = "AAAA-BBBB",
    ) = SiteRecord(
        origin = origin,
        role = SiteRole.ADMIN,
        kid = "kid1",
        deviceId = "device0000000000000000",
        fingerprint = fingerprint,
        spkiB64 = "spki",
        addedAt = addedAt,
        displayName = name,
        isCustomName = custom,
    )

    private val oldest = site("https://old.example.com", 1_000L, name = "旧站点", custom = true, fingerprint = "1111-2222")
    private val middle = site("https://mid.example.com", 2_000L, name = "Server Name", custom = false, fingerprint = "3333-4444")
    private val newest = site("https://new.example.com", 3_000L, name = "最新站点", custom = true, fingerprint = "5555-6666")

    @Test
    fun sitesAreSortedByAddedAtDescending() {
        val sorted = sortSitesByAddedAtDesc(listOf(oldest, middle, newest))
        assertEquals(listOf(newest.origin, middle.origin, oldest.origin), sorted.map { it.origin })
        // A newly appended site (largest addedAt) always lands on top.
        val appended = sortSitesByAddedAtDesc(listOf(oldest, middle, newest) + site("https://newest.example.com", 4_000L))
        assertEquals("https://newest.example.com", appended.first().origin)
    }

    @Test
    fun blankQueryReturnsEverythingInOrder() {
        val list = sortSitesByAddedAtDesc(listOf(oldest, middle, newest))
        assertEquals(list.map { it.origin }, filterSites(list, "   ").map { it.origin })
        assertTrue(siteMatchesQuery(newest, ""))
    }

    @Test
    fun searchMatchesNameOriginAndFingerprintIgnoringCase() {
        // Resolved custom name.
        assertEquals(listOf(newest.origin), filterSites(listOf(oldest, middle, newest), "最新").map { it.origin })
        // Server/host fallback name (displayName without custom flag resolves as-is).
        assertEquals(listOf(middle.origin), filterSites(listOf(oldest, middle, newest), "server name").map { it.origin })
        assertEquals(listOf(middle.origin), filterSites(listOf(oldest, middle, newest), "SERVER NAME").map { it.origin })
        // Full origin, case-insensitive.
        assertEquals(listOf(oldest.origin), filterSites(listOf(oldest, middle, newest), "HTTPS://OLD.EXAMPLE.COM").map { it.origin })
        // Short fingerprint.
        assertEquals(listOf(newest.origin), filterSites(listOf(oldest, middle, newest), "5555-6666").map { it.origin })
        // Substring that matches nothing.
        assertTrue(filterSites(listOf(oldest, middle, newest), "does-not-exist").isEmpty())
        assertFalse(siteMatchesQuery(oldest, "5555"))
    }

    @Test
    fun pinnedSitesSortAboveUnpinnedRegardlessOfAddedAt() {
        val pinnedOld = oldest.copy(pinned = true)
        val order = sortSitesByAddedAtDesc(listOf(newest, middle, pinnedOld))
        assertEquals(pinnedOld.origin, order.first().origin, "pinned site is on top")
        assertEquals(listOf(newest.origin, middle.origin), order.drop(1).map { it.origin })
    }

    @Test
    fun stateUpdatesKeepAddedAtSoOrderNeverChanges() {
        val renamed = middle.copy(displayName = "重命名", isCustomName = true)
        val refreshed = middle.copy(pendingCount = 4)
        val pendingChanged = middle.copy(pending = true)
        assertEquals(middle.addedAt, renamed.addedAt)
        assertEquals(middle.addedAt, refreshed.addedAt)
        assertEquals(middle.addedAt, pendingChanged.addedAt)
        val order = sortSitesByAddedAtDesc(listOf(oldest, renamed, refreshed, pendingChanged, newest))
        assertEquals(listOf(newest.origin, middle.origin, oldest.origin), order.map { it.origin }.distinct())
    }
}
