package com.scanlatch.app.data

import java.net.IDN
import java.net.URI
import java.util.Locale

/**
 * SPEC §3.2 origin canonicalization, kept byte-for-byte aligned with
 * edge/src/origin.js and vectors/SCANLATCH_TEST_VECTORS.json.
 */
object OriginNormalizer {
    private val HOST_LABEL = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private val IPV6_LITERAL = Regex("^\\[[0-9a-fA-F:.]+]$")
    private val PORT_TEXT = Regex("^[0-9]{1,5}$")

    fun normalize(input: String): String? {
        val raw = input.trim()
        if (raw.isEmpty() || raw.length > 512) return null
        if (raw.any { it.code <= 0x20 || it.code == 0x7f }) return null
        if (raw.contains('\\')) return null

        val schemeEnd = raw.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = raw.substring(0, schemeEnd).lowercase(Locale.ROOT)
        if (scheme != "https" && scheme != "http") return null

        val afterScheme = raw.substring(schemeEnd + 3)
        var authorityEnd = afterScheme.length
        for (mark in charArrayOf('/', '?', '#')) {
            val index = afterScheme.indexOf(mark)
            if (index in 0 until authorityEnd) authorityEnd = index
        }
        val authority = afterScheme.substring(0, authorityEnd)
        if (authority.isEmpty() || authority.contains('@') || authority.endsWith('.')) return null

        var host: String
        var portText = ""
        if (authority.startsWith("[")) {
            val close = authority.indexOf(']')
            if (close < 0) return null
            host = authority.substring(0, close + 1)
            val tail = authority.substring(close + 1)
            if (tail.isNotEmpty()) {
                if (!tail.startsWith(":") || !PORT_TEXT.matches(tail.substring(1))) return null
                portText = tail.substring(1)
            }
        } else {
            val firstColon = authority.indexOf(':')
            val lastColon = authority.lastIndexOf(':')
            if (firstColon != lastColon) return null
            if (lastColon >= 0) {
                host = authority.substring(0, lastColon)
                portText = authority.substring(lastColon + 1)
                if (!PORT_TEXT.matches(portText)) return null
            } else {
                host = authority
            }
        }
        if (host.isEmpty() || host.contains('%') || host.endsWith('.')) return null

        val asciiHost: String
        if (host.startsWith("[")) {
            if (!IPV6_LITERAL.matches(host)) return null
            val parsedHost = try {
                URI("$scheme://$host/").host
            } catch (_: Exception) {
                null
            } ?: return null
            if (!parsedHost.startsWith("[") || !parsedHost.endsWith("]")) return null
            asciiHost = parsedHost.lowercase(Locale.ROOT)
            if (scheme == "http") return null
        } else {
            if (host.contains(':')) return null
            val ascii = try {
                IDN.toASCII(host.lowercase(Locale.ROOT), IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
            } catch (_: Exception) {
                return null
            }
            if (ascii.isEmpty() || ascii.length > 253 || ascii.endsWith('.')) return null
            val labels = ascii.split('.')
            if (labels.isEmpty()) return null
            for (label in labels) {
                if (!HOST_LABEL.matches(label)) return null
            }
            asciiHost = ascii
        }

        if (scheme == "http" && asciiHost != "127.0.0.1" && asciiHost != "localhost") return null

        var port: Int? = if (portText.isEmpty()) null else (portText.toIntOrNull() ?: return null)
        if (port != null && (port < 1 || port > 65535)) return null
        if ((scheme == "https" && port == 443) || (scheme == "http" && port == 80)) port = null

        return buildString {
            append(scheme)
            append("://")
            append(asciiHost)
            if (port != null) {
                append(':')
                append(port)
            }
        }
    }
}
