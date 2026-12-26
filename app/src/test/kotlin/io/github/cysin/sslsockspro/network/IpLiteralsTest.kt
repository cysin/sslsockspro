package io.github.cysin.sslsockspro.network

import io.github.cysin.sslsockspro.data.Gateways
import org.junit.Assert.*
import org.junit.Test

class IpLiteralsTest {
    @Test fun parsesCanonicalIpv4AndIpv6WithoutDnsLookups() {
        assertArrayEquals(byteArrayOf(192.toByte(), 0, 2, 10), IpLiterals.parse("192.0.2.10"))
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), IpLiterals.parse("0.0.0.0"))
        assertArrayEquals(ByteArray(16).also { it[15] = 1 }, IpLiterals.parse("::1"))
        assertEquals(IpLiterals.canonical("2001:db8::1"), IpLiterals.canonical("2001:0db8:0000:0000:0000:0000:0000:0001"))
        assertNotNull(IpLiterals.parse("::ffff:192.0.2.1"))
        assertNotNull(IpLiterals.parse("64:ff9b::1.1.1.1"))

        // Malformed, octal, hex, shorthand, or colon-bearing non-IP strings must return null.
        for (invalid in listOf(
            "", "999.999.999.999", "256.0.0.1", "0177.0.0.1", "127.1", "2130706433",
            "0x7f.0.0.1", "evil.example:80", "[::1]", "fe80::1%wlan0", "2001:db8:::1",
        )) {
            assertNull("Expected null literal for $invalid", IpLiterals.parse(invalid))
            assertFalse("Gateways.isAddressLiteral must reject $invalid", Gateways.isAddressLiteral(invalid))
        }
    }

    @Test fun blocksPrivateMetadataNat64AndNonCanonicalTargets() {
        val blocked = listOf(
            "0.0.0.0", "127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254",
            "172.16.0.1", "192.168.1.1", "198.18.0.1", "198.18.128.5", "224.0.0.251",
            "::", "::1", "fe80::1", "fd00:5353::1", "fc00::1", "ff02::fb",
            "::ffff:169.254.169.254", "::ffff:0:127.0.0.1", "::192.168.1.1",
            "64:ff9b::169.254.169.254", "64:ff9b::192.168.1.1", "64:ff9b:1::10.0.0.1",
            "2002:c0a8:0101::1", "2002:a9fe:a9fe::1",
            "localhost", "sub.localhost", "router", "printer.local", "nas.lan",
            "metadata.google.internal", "_dns.resolver.arpa", "ipv4only.arpa", "hidden.onion",
            "127.1", "0177.0.0.1", "0x7f.0.0.1", "2130706433", "999.999.999.999", "evil.example:80",
        )
        for (target in blocked) {
            assertTrue("Expected blocked non-global destination: $target", IpLiterals.isNonGlobalDestination(target))
        }

        val allowed = listOf(
            "1.1.1.1", "8.8.8.8", "192.0.2.10", "203.0.113.5",
            "2606:4700:4700::1111", "2001:db8::1", "64:ff9b::1.1.1.1",
            "api.anthropic.com", "1dot1dot1dot1.cloudflare-dns.com", "example.test",
        )
        for (target in allowed) {
            assertFalse("Expected global destination allowed: $target", IpLiterals.isNonGlobalDestination(target))
        }
    }
}
