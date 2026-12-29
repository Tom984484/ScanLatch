package com.scanlatch.app

import com.scanlatch.app.data.PolicyPathRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** JVM unit tests for the permission-template path/method validator. */
class PolicyPathRulesTest {
    @Test
    fun normalizePathsMirrorsEdgeNormalization() {
        assertEquals(
            listOf("/app", "/docs/%E4%B8%AD%E6%96%87", "/"),
            PolicyPathRules.normalizePaths(listOf("/app/", "/docs/%E4%B8%AD%E6%96%87", "/app", "/")),
        )
        assertEquals(emptyList<String>(), PolicyPathRules.normalizePaths(emptyList()))
    }

    @Test
    fun invalidPathsAreRejectedLikeTheWorker() {
        for (bad in listOf(
            "relative",
            "/a?b=1",
            "/a#b",
            "/a\\b",
            "/a:b",
            "/a/../b",
            "/a//b",
            "/%2e%2e/x",
            "/%2Fadmin",
            "/%25admin",
            "/a%00b",
            "/a%3fb",
            "/a%23b",
            "/a%ZZb",
            "/%FF",
            "/%C3%28",
            "/%４１",
            "/a\nb",
            "/" + "a".repeat(2048),
        )) {
            assertNull("expected invalid: $bad", PolicyPathRules.normalizePaths(listOf(bad)))
        }
    }

    @Test
    fun methodsAreUpperCasedDedupedAndValidated() {
        assertEquals(listOf("GET", "POST"), PolicyPathRules.normalizeMethods(listOf("get", "POST", "GET")))
        assertEquals(listOf("*"), PolicyPathRules.normalizeMethods(listOf("*")))
        assertNull(PolicyPathRules.normalizeMethods(emptyList()))
        assertNull(PolicyPathRules.normalizeMethods(listOf("*", "GET")))
        assertNull(PolicyPathRules.normalizeMethods(listOf("FETCH")))
    }

    @Test
    fun validEncodedUtf8AndLiteralPlusStillWork() {
        assertEquals(
            listOf("/docs/%E4%B8%AD%E6%96%87", "/a+b"),
            PolicyPathRules.normalizePaths(listOf("/docs/%E4%B8%AD%E6%96%87", "/a+b")),
        )
    }
}
