package io.github.cysin.sslsockspro.network

import java.net.InetAddress
import java.util.Locale

/** Pure-Kotlin IPv4 and IPv6 literal parser and destination classifier.
 * Never calls [InetAddress.getByName], so malformed strings, colon-bearing
 * names, or non-canonical numeric hostnames can never trigger an OS DNS
 * lookup or block a non-blocking reactor thread. */
object IpLiterals {
    private val NON_GLOBAL_DOMAINS = listOf(
        "localhost", "local", "home.arpa", "resolver.arpa", "ipv4only.arpa",
        "in-addr.arpa", "ip6.arpa", "onion", "lan", "home", "internal",
        "localdomain", "intranet", "corp", "private", "invalid",
    )

    /** Strict canonical IPv4 (4 decimal octets 0..255, no leading zeros) or
     * RFC 4291 IPv6 literal bytes (4 or 16 bytes), or null if not a literal. */
    fun parse(raw: String): ByteArray? {
        if (raw.isEmpty()) return null
        return if (':' in raw) parseIpv6(raw) else parseIpv4(raw)
    }

    fun toInetAddress(raw: String): InetAddress? = parse(raw)?.let(InetAddress::getByAddress)

    fun canonical(raw: String): String? = toInetAddress(raw)?.hostAddress

    fun parseIpv4(raw: String): ByteArray? {
        if (raw.length !in 7..15) return null
        val out = ByteArray(4)
        var part = 0
        var value = 0
        var digits = 0
        var leadingZero = false
        for (i in raw.indices) {
            val ch = raw[i]
            if (ch == '.') {
                if (digits == 0 || part >= 3) return null
                out[part++] = value.toByte()
                value = 0; digits = 0; leadingZero = false
            } else if (ch in '0'..'9') {
                if (leadingZero) return null // Reject octal/ambiguous leading zeros like 0177.0.0.1
                val d = ch - '0'
                if (digits == 0 && d == 0) leadingZero = true
                value = value * 10 + d
                if (value > 255) return null
                digits++
            } else return null
        }
        if (digits == 0 || part != 3) return null
        out[3] = value.toByte()
        return out
    }

    fun parseIpv6(raw: String): ByteArray? {
        if (raw.length !in 2..45) return null
        if (raw.any { it.isWhitespace() || it == '%' || it == '[' || it == ']' || it == '/' }) return null
        val doubleColon = raw.indexOf("::")
        if (doubleColon >= 0 && raw.indexOf("::", doubleColon + 2) >= 0) return null
        val headText = if (doubleColon >= 0) raw.substring(0, doubleColon) else raw
        val tailText = if (doubleColon >= 0) raw.substring(doubleColon + 2) else ""
        if (doubleColon < 0 && (raw.startsWith(':') || raw.endsWith(':'))) return null
        if (doubleColon >= 0 && ((headText.startsWith(':')) || (tailText.endsWith(':')))) return null

        val headGroups = if (headText.isEmpty()) emptyList() else parseGroups(headText, allowTrailingIpv4 = doubleColon < 0 && tailText.isEmpty()) ?: return null
        val tailGroups = if (tailText.isEmpty()) emptyList() else parseGroups(tailText, allowTrailingIpv4 = true) ?: return null
        val total = headGroups.size + tailGroups.size
        if (doubleColon >= 0) {
            if (total > 7) return null
        } else {
            if (total != 8) return null
        }
        val out = ByteArray(16)
        var pos = 0
        for (g in headGroups) {
            out[pos++] = (g ushr 8).toByte()
            out[pos++] = (g and 0xff).toByte()
        }
        if (doubleColon >= 0) {
            pos += (8 - total) * 2
        }
        for (g in tailGroups) {
            out[pos++] = (g ushr 8).toByte()
            out[pos++] = (g and 0xff).toByte()
        }
        return out
    }

    private fun parseGroups(segment: String, allowTrailingIpv4: Boolean): List<Int>? {
        val tokens = segment.split(':')
        if (tokens.isEmpty()) return null
        val result = ArrayList<Int>(8)
        for (i in tokens.indices) {
            val token = tokens[i]
            if (token.isEmpty()) return null
            if (allowTrailingIpv4 && i == tokens.lastIndex && '.' in token) {
                val v4 = parseIpv4(token) ?: return null
                result += ((v4[0].toInt() and 0xff) shl 8) or (v4[1].toInt() and 0xff)
                result += ((v4[2].toInt() and 0xff) shl 8) or (v4[3].toInt() and 0xff)
                continue
            }
            if (token.length > 4) return null
            var value = 0
            for (ch in token) {
                val hex = when (ch) {
                    in '0'..'9' -> ch - '0'
                    in 'a'..'f' -> ch - 'a' + 10
                    in 'A'..'F' -> ch - 'A' + 10
                    else -> return null
                }
                value = (value shl 4) or hex
            }
            result += value
        }
        return result
    }

    fun isBlockedIpBytes(bytes: ByteArray): Boolean = when (bytes.size) {
        4 -> isBlockedIpv4Bytes(bytes)
        16 -> isBlockedIpv6Bytes(bytes)
        else -> true
    }

    fun isBlockedIpv4Bytes(b: ByteArray): Boolean {
        val a = b[0].toInt() and 255
        val c = b[1].toInt() and 255
        val d = b[2].toInt() and 255
        return when {
            a == 0 || a == 10 || a == 127 || a >= 224 -> true
            a == 100 && c in 64..127 -> true // CGNAT 100.64.0.0/10
            a == 169 && c == 254 -> true // link-local & cloud metadata 169.254.169.254
            a == 172 && c in 16..31 -> true // RFC1918
            a == 192 && c == 168 -> true // RFC1918
            a == 192 && c == 0 && d == 0 -> true // IETF protocol assignments
            a == 198 && c in 18..19 -> true // unmapped RFC2544 / TUN / FakeDns range
            else -> false
        }
    }

    fun isBlockedIpv6Bytes(b: ByteArray): Boolean {
        if (b.all { it == 0.toByte() }) return true // ::
        if (b.take(15).all { it == 0.toByte() } && b[15] == 1.toByte()) return true // ::1
        val b0 = b[0].toInt() and 255
        val b1 = b[1].toInt() and 255
        if (b0 == 0xff) return true // multicast ff00::/8
        if ((b0 and 0xfe) == 0xfc) return true // ULA fc00::/7 (incl. fd00:5353::)
        if (b0 == 0xfe && (b1 and 0xc0) == 0x80) return true // link-local fe80::/10
        if (b0 == 0xfe && (b1 and 0xc0) == 0xc0) return true // deprecated site-local fec0::/10
        // IPv4-mapped ::ffff:a.b.c.d
        if (b.take(10).all { it == 0.toByte() } && b[10] == 0xff.toByte() && b[11] == 0xff.toByte()) {
            return isBlockedIpv4Bytes(b.copyOfRange(12, 16))
        }
        // SIIT IPv4-translated ::ffff:0:a.b.c.d
        if (b.take(8).all { it == 0.toByte() } && b[8] == 0xff.toByte() && b[9] == 0xff.toByte() && b[10] == 0.toByte() && b[11] == 0.toByte()) {
            return isBlockedIpv4Bytes(b.copyOfRange(12, 16))
        }
        // IPv4-compatible ::a.b.c.d
        if (b.take(12).all { it == 0.toByte() }) {
            return isBlockedIpv4Bytes(b.copyOfRange(12, 16))
        }
        // NAT64 Well-Known Prefix 64:ff9b::/96 and Local-Use 64:ff9b:1::/48
        if (b0 == 0x00 && b1 == 0x64 && (b[2].toInt() and 255) == 0xff && (b[3].toInt() and 255) == 0x9b) {
            val wkp = (4..11).all { b[it] == 0.toByte() }
            val localNat64 = b[4] == 0.toByte() && b[5] == 1.toByte()
            if (wkp || localNat64) return isBlockedIpv4Bytes(b.copyOfRange(12, 16))
        }
        // 6to4 2002::/16 embeds IPv4 in bytes 2..5
        if (b0 == 0x20 && b1 == 0x02) {
            return isBlockedIpv4Bytes(b.copyOfRange(2, 6))
        }
        return false
    }

    /** Proxy-local TCP DNS (`tcp://ip[:53]`) is intended for a local DNS
     * resolver on the proxy host or its private LAN, never cleartext DNS across
     * the public internet and never link-local cloud metadata (169.254.169.254). */
    fun isProxyLocalTcpAllowed(b: ByteArray): Boolean = when (b.size) {
        4 -> {
            val a = b[0].toInt() and 255
            val c = b[1].toInt() and 255
            a == 127 || a == 10 || (a == 172 && c in 16..31) || (a == 192 && c == 168) || (a == 100 && c in 64..127)
        }
        16 -> {
            val loopback = b.take(15).all { it == 0.toByte() } && b[15] == 1.toByte()
            val ula = ((b[0].toInt() and 255) and 0xfe) == 0xfc && !isVirtualTunnelUla(b)
            loopback || ula
        }
        else -> false
    }

    private fun isVirtualTunnelUla(b: ByteArray): Boolean =
        b.size == 16 && (b[0].toInt() and 255) == 0xfd && b[1] == 0.toByte() &&
            (b[2].toInt() and 255) == 0x53 && (b[3].toInt() and 255) == 0x53

    fun isBlockedDomainName(rawName: String): Boolean {
        val name = rawName.trimEnd('.').lowercase(Locale.ROOT)
        if (name.isEmpty() || !name.contains('.')) return true
        // RFC 1123 / IANA TLDs cannot start with an ASCII digit; rejecting
        // digit-initial final labels blocks shorthand/octal/hex/decimal IPv4
        // strings (127.1, 0177.0.0.1, 0x7f.0.0.1, 2130706433, 999.999.999.999).
        val tld = name.substringAfterLast('.')
        if (tld.isEmpty() || tld[0] in '0'..'9') return true
        return NON_GLOBAL_DOMAINS.any { domain -> name == domain || name.endsWith(".$domain") }
    }

    /** True for non-global IPv4/IPv6 literals, malformed colon strings,
     * non-canonical numeric IPv4 aliases, and local/private/metadata names. */
    fun isNonGlobalDestination(host: String): Boolean {
        val trimmed = host.trim()
        if (trimmed.isEmpty()) return true
        val parsed = parse(trimmed)
        if (parsed != null) return isBlockedIpBytes(parsed)
        if (':' in trimmed) return true
        return isBlockedDomainName(trimmed)
    }
}
