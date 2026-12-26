package io.github.cysin.sslsockspro.network

import org.xbill.DNS.AAAARecord
import org.xbill.DNS.ARecord
import org.xbill.DNS.DClass
import org.xbill.DNS.ExtendedFlags
import org.xbill.DNS.Flags
import org.xbill.DNS.Message
import org.xbill.DNS.Opcode
import org.xbill.DNS.Rcode
import org.xbill.DNS.Record
import org.xbill.DNS.SOARecord
import org.xbill.DNS.Section
import org.xbill.DNS.Type
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.TimeUnit

/** DNS for routed apps. Answers what needs no network locally (AAAA when
 * IPv6 is blocked, local/private/special names and reverse lookups, cached
 * answers, synthetic addresses) and sends the rest through the tunnel when an
 * [upstream] is configured. When [upstream] is null (strict proxy-side DNS
 * mode), zero queries ever leave to a third-party DNS server. */
class DnsService(
    private val upstream: ((ByteArray, (ByteArray) -> Unit) -> Unit)?,
    private val cache: DnsCache,
    private val synthetic: FakeDns?,
    private val ipv6: Boolean,
    private val filterRebinding: Boolean = true,
) : DnsHandler {
    override fun resolve(query: ByteArray, reply: (ByteArray) -> Unit) {
        val message = runCatching { Message(query) }.getOrNull()
        val question = message?.question
        if (message == null || question == null || message.header.opcode != Opcode.QUERY || message.header.getFlag(Flags.QR.toInt())) {
            reply(TunneledDns.failure(query)); return
        }
        if (question.dClass != DClass.IN) {
            if (upstream == null) { reply(TunneledDns.response(message, Rcode.NOERROR).toWire()); return }
        } else {
            val name = question.name.toString(true).lowercase(Locale.ROOT)
            if (name == "localhost" || name.endsWith(".localhost")) {
                reply(localhostAnswer(message, question.type, ipv6)); return
            }
            if (isLocalOrPrivateQuery(name)) {
                reply(TunneledDns.response(message, Rcode.NXDOMAIN).toWire()); return
            }
            // Android blocks IPv6 in this VPN; asking upstream would only add a round trip.
            if (question.type == Type.AAAA && !ipv6) { reply(TunneledDns.response(message, Rcode.NOERROR).toWire()); return }
            synthetic?.let { names ->
                when (question.type) {
                    Type.A, Type.AAAA -> {
                        val synthesized = names.answer(message)
                        if (synthesized != null) { reply(synthesized); return }
                        if (upstream == null) { reply(TunneledDns.response(message, Rcode.NXDOMAIN).toWire()); return }
                    }
                    // Service bindings would carry real address hints.
                    Type.HTTPS, Type.SVCB -> { reply(TunneledDns.response(message, Rcode.NOERROR).toWire()); return }
                    else -> if (upstream == null) {
                        // Strict proxy-side DNS mode: never leak non-address record types
                        // (MX, TXT, SRV, PTR, CAA, etc.) to a third-party DoH server.
                        reply(TunneledDns.response(message, Rcode.NOERROR).toWire()); return
                    }
                }
            }
        }
        val forward = upstream ?: run { reply(TunneledDns.response(message, Rcode.NOERROR).toWire()); return }
        cache.lookup(message)?.let { reply(it); return }
        forward(query) { response ->
            if (filterRebinding && containsRebindingAddress(response)) {
                reply(TunneledDns.response(message, Rcode.REFUSED).toWire())
                return@forward
            }
            cache.store(message, response)
            reply(response)
        }
    }

    companion object {
        private val LOCAL_DOMAINS = listOf(
            "local", "home.arpa", "resolver.arpa", "ipv4only.arpa", "onion",
            "lan", "home", "internal", "localdomain", "intranet", "corp",
            "private", "invalid",
        )

        private fun localhostAnswer(message: Message, type: Int, ipv6: Boolean): ByteArray {
            val response = TunneledDns.response(message, Rcode.NOERROR)
            when (type) {
                Type.A -> response.addRecord(ARecord(message.question.name, DClass.IN, 60L, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))), Section.ANSWER)
                Type.AAAA -> if (ipv6) response.addRecord(AAAARecord(message.question.name, DClass.IN, 60L, InetAddress.getByAddress(ByteArray(16).also { it[15] = 1 })), Section.ANSWER)
            }
            return response.toWire()
        }

        /** Rejects upstream A/AAAA records pointing to loopback, RFC1918 LAN,
         * link-local / cloud metadata, ULA, multicast, or virtual TUN ranges so
         * external domains cannot DNS-rebind onto the phone's localhost/LAN. */
        internal fun containsRebindingAddress(wire: ByteArray): Boolean {
            val parsed = runCatching { Message(wire) }.getOrNull() ?: return false
            for (section in listOf(Section.ANSWER, Section.ADDITIONAL)) {
                for (record in parsed.getSection(section)) {
                    val bytes = when (record) {
                        is ARecord -> record.address.address
                        is AAAARecord -> record.address.address
                        else -> null
                    }
                    if (bytes != null && IpLiterals.isBlockedIpBytes(bytes)) return true
                }
            }
            return false
        }

        /** True for single-label hostnames, RFC 6761/6762/7050/7686/9462 local
         * or special-use names (including `_dns.resolver.arpa`, `ipv4only.arpa`,
         * `.onion`), and reverse-DNS lookups for non-global IPv4/IPv6 ranges. */
        internal fun isLocalOrPrivateQuery(rawName: String): Boolean {
            val name = rawName.trimEnd('.').lowercase(Locale.ROOT)
            if (name.isEmpty() || !name.contains('.')) return true
            if (LOCAL_DOMAINS.any { domain -> name == domain || name.endsWith(".$domain") }) return true
            if (name == "in-addr.arpa" || name == "ip6.arpa") return true
            if (name.endsWith(".in-addr.arpa")) return isPrivateIpv4Reverse(name.removeSuffix(".in-addr.arpa"))
            if (name.endsWith(".ip6.arpa")) return isPrivateIpv6Reverse(name.removeSuffix(".ip6.arpa"))
            return false
        }

        private fun isPrivateIpv4Reverse(prefix: String): Boolean {
            val labels = prefix.split('.').reversed()
            if (labels.isEmpty() || labels.size > 4) return true
            val octets = labels.map { it.toIntOrNull()?.takeIf { v -> v in 0..255 } ?: return true }
            return isPrivateIpv4Octets(octets[0], octets.getOrNull(1), octets.getOrNull(2))
        }

        private fun isPrivateIpv4Octets(a: Int, b: Int?, c: Int?): Boolean = when {
            a == 0 || a == 10 || a == 127 || a >= 224 -> true
            a == 100 && (b == null || b in 64..127) -> true
            a == 169 && (b == null || b == 254) -> true
            a == 172 && (b == null || b in 16..31) -> true
            a == 192 && (b == null || b == 168 || (b == 0 && (c == null || c == 0))) -> true
            a == 198 && (b == null || b in 18..19) -> true
            else -> false
        }

        private fun isPrivateIpv6Reverse(prefix: String): Boolean {
            val nibbles = prefix.split('.').reversed()
            if (nibbles.isEmpty() || nibbles.size > 32) return true
            if (nibbles.any { it.length != 1 || it[0] !in "0123456789abcdef" }) return true
            val hex = nibbles.joinToString("")
            return when {
                hex.startsWith("ff") -> true // multicast
                hex.startsWith("fc") || hex.startsWith("fd") -> true // ULA (incl. fd00:5353::)
                hex.startsWith("fe8") || hex.startsWith("fe9") || hex.startsWith("fea") || hex.startsWith("feb") -> true // link-local
                hex.startsWith("fec") || hex.startsWith("fed") || hex.startsWith("fee") || hex.startsWith("fef") -> true // deprecated site-local
                // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
                hex.startsWith("0064ff9b") -> checkEmbeddedIpv4Hex(hex, 24)
                // IPv4-mapped ::ffff:a.b.c.d
                hex.startsWith("00000000000000000000ffff") -> checkEmbeddedIpv4Hex(hex, 24)
                // SIIT ::ffff:0:a.b.c.d
                hex.startsWith("0000000000000000ffff0000") -> checkEmbeddedIpv4Hex(hex, 24)
                // 6to4 2002::/16 embeds IPv4 at nibbles 4..11
                hex.startsWith("2002") -> checkEmbeddedIpv4Hex(hex, 4)
                // Partial or full ::, ::1, and IPv4-compatible ::a.b.c.d
                hex.take(minOf(hex.length, 24)).all { it == '0' } -> {
                    if (hex.length <= 24) true
                    else if (hex.take(31).all { it == '0' } && (hex.length == 31 || hex[31] in "01")) true
                    else checkEmbeddedIpv4Hex(hex, 24)
                }
                else -> false
            }
        }

        private fun checkEmbeddedIpv4Hex(hex: String, offset: Int): Boolean {
            if (hex.length <= offset + 1) return true
            val slice = hex.substring(offset, minOf(hex.length, offset + 8))
            val a = slice.take(2).takeIf { it.length == 2 }?.toInt(16) ?: return true
            val b = slice.drop(2).take(2).takeIf { it.length == 2 }?.toInt(16)
            val c = slice.drop(4).take(2).takeIf { it.length == 2 }?.toInt(16)
            return isPrivateIpv4Octets(a, b, c)
        }
    }
}

/** Positive answers live for their TTL (at most an hour); negative answers
 * for at most 30 seconds. Served answers carry the remaining TTL, and recent
 * IP->domain answers are indexed for optional reverse domain recovery. */
class DnsCache(private val capacity: Int = 4096, private val clock: () -> Long = System::nanoTime) {
    private data class Key(val name: String, val type: Int, val dclass: Int, val dnssec: Boolean, val checking: Boolean)
    private class Entry(val answer: ByteArray, val stored: Long, val expires: Long)
    private class ReverseEntry(var domain: String, var expires: Long, var ambiguous: Boolean)

    private val entries = object : LinkedHashMap<Key, Entry>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Key, Entry>?) = size > capacity
    }
    private val reverse = object : LinkedHashMap<String, ReverseEntry>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, ReverseEntry>?) = size > capacity * 2
    }

    private fun key(query: Message): Key? {
        val question = query.question ?: return null
        return Key(question.name.toString().lowercase(Locale.ROOT), question.type, question.dClass,
            (query.opt?.flags ?: 0) and ExtendedFlags.DO != 0, query.header.getFlag(Flags.CD.toInt()))
    }

    @Synchronized fun lookup(query: Message): ByteArray? {
        val key = key(query) ?: return null
        val entry = entries[key] ?: return null
        val now = clock()
        if (now >= entry.expires) { entries.remove(key); return null }
        val elapsed = TimeUnit.NANOSECONDS.toSeconds(now - entry.stored)
        val answer = Message(entry.answer)
        answer.header.id = query.header.id
        if (query.header.getFlag(Flags.RD.toInt())) answer.header.setFlag(Flags.RD.toInt()) else answer.header.unsetFlag(Flags.RD.toInt())
        for (section in listOf(Section.ANSWER, Section.AUTHORITY, Section.ADDITIONAL)) {
            val records = answer.getSection(section)
            answer.removeAllRecords(section)
            records.forEach { answer.addRecord(Record.newRecord(it.name, it.type, it.dClass, maxOf(0, it.ttl - elapsed), it.rdataToWireCanonical()), section) }
        }
        return answer.toWire()
    }

    @Synchronized fun store(query: Message, response: ByteArray) {
        val key = key(query) ?: return
        val answer = runCatching { Message(response) }.getOrNull() ?: return
        if (answer.header.getFlag(Flags.TC.toInt()) || answer.question != query.question) return
        val ttl = when (answer.rcode) {
            Rcode.NOERROR -> answer.getSection(Section.ANSWER).minOfOrNull { it.ttl } ?: negative(answer)
            Rcode.NXDOMAIN -> negative(answer)
            else -> return
        }.coerceAtMost(MAX_TTL)
        if (ttl <= 0) return
        val now = clock()
        val expires = now + TimeUnit.SECONDS.toNanos(ttl)
        entries[key] = Entry(response, now, expires)
        if (answer.rcode == Rcode.NOERROR) {
            val qname = query.question.name.toString(true).lowercase(Locale.ROOT)
            if (qname.contains('.') && !IpLiterals.isBlockedDomainName(qname)) {
                for (record in answer.getSection(Section.ANSWER)) {
                    val ip = when (record) {
                        is ARecord -> record.address.hostAddress
                        is AAAARecord -> record.address.hostAddress
                        else -> null
                    } ?: continue
                    val current = reverse[ip]
                    if (current != null && now < current.expires && current.domain != qname) {
                        current.ambiguous = true
                        current.expires = maxOf(current.expires, expires)
                    } else {
                        reverse[ip] = ReverseEntry(qname, expires, ambiguous = false)
                    }
                }
            }
        }
    }

    /** Returns the queried domain for [ip] when a single unambiguous domain
     * resolved to [ip] within its active TTL, or null if shared/expired. */
    @Synchronized fun unambiguousDomain(ip: String): String? {
        val canonical = IpLiterals.canonical(ip) ?: return null
        val entry = reverse[canonical] ?: return null
        if (clock() >= entry.expires) { reverse.remove(canonical); return null }
        return if (entry.ambiguous) null else entry.domain
    }

    private fun negative(answer: Message): Long =
        (answer.getSection(Section.AUTHORITY).filterIsInstance<SOARecord>().firstOrNull()?.let { minOf(it.ttl, it.minimum) } ?: NEGATIVE_TTL)
            .coerceAtMost(NEGATIVE_TTL)

    @Synchronized fun clear() { entries.clear(); reverse.clear() }

    companion object {
        private const val MAX_TTL = 3600L
        private const val NEGATIVE_TTL = 30L
    }
}

/** Proxy-side name resolution. Address queries get synthetic addresses
 * (198.18.128.0/17 and fd00:5353:1::/64) and the relay sends the original
 * name to the proxy, so no third-party resolver sees the user's lookups.
 * Mappings survive reconnects of the same profile and age out least
 * recently used when the range is exhausted. */
class FakeDns(
    private val capacity: Int = 32766,
    private val clock: () -> Long = System::nanoTime,
    startCursor: Int = 0,
) {
    private class Mapping(val name: String, var used: Long)
    private val indexes = HashMap<String, Int>()
    private val mappings = HashMap<Int, Mapping>()
    private var cursor = ((startCursor % capacity) + capacity) % capacity

    /** Null when the name should not be synthesized. */
    @Synchronized fun answer(query: Message): ByteArray? {
        val question = query.question
        val name = question.name.toString(true).lowercase(Locale.ROOT)
        if (!eligible(name)) return null
        val index = index(name)
        val record = if (question.type == Type.A) ARecord(question.name, DClass.IN, TTL, InetAddress.getByAddress(ipv4(index)))
            else AAAARecord(question.name, DClass.IN, TTL, InetAddress.getByAddress(ipv6(index)))
        return TunneledDns.response(query, Rcode.NOERROR).apply { addRecord(record, Section.ANSWER) }.toWire()
    }

    /** The name to request upstream for [address]; other addresses pass
     * through. An address in the synthetic range with no mapping fails. */
    @Synchronized fun target(address: String): String {
        val index = indexOf(address) ?: return address
        val mapping = mappings[index] ?: throw IllegalArgumentException("Unknown synthetic address")
        mapping.used = clock()
        return mapping.name
    }

    @Synchronized fun clear() { indexes.clear(); mappings.clear(); cursor = 0 }

    private fun eligible(name: String): Boolean {
        val trimmed = name.trimEnd('.')
        return trimmed.length <= 253 && trimmed.contains('.') && NAME.matches(trimmed) &&
            trimmed != "localhost" && listOf(".localhost", ".local", ".arpa", ".onion", ".invalid").none { trimmed.endsWith(it) }
    }

    private fun index(name: String): Int {
        indexes[name]?.let { index -> mappings.getValue(index).used = clock(); return index }
        val index = if (mappings.size < capacity) {
            while (cursor in mappings) cursor = (cursor + 1) % capacity
            cursor.also { cursor = (cursor + 1) % capacity }
        } else mappings.minByOrNull { it.value.used }!!.key.also { indexes.remove(mappings.getValue(it).name) }
        indexes[name] = index
        mappings[index] = Mapping(name, clock())
        return index
    }

    private fun ipv4(index: Int): ByteArray {
        val value = V4_BASE + index + 1
        return byteArrayOf((value shr 24).toByte(), (value shr 16).toByte(), (value shr 8).toByte(), value.toByte())
    }

    private fun ipv6(index: Int): ByteArray = V6_PREFIX.copyOf(16).also { bytes ->
        val value = index + 1
        bytes[12] = (value shr 24).toByte(); bytes[13] = (value shr 16).toByte(); bytes[14] = (value shr 8).toByte(); bytes[15] = value.toByte()
    }

    private fun indexOf(address: String): Int? {
        val bytes = IpLiterals.parse(address) ?: return null
        return when (bytes.size) {
            4 -> {
                val value = ((bytes[0].toInt() and 255) shl 24) or ((bytes[1].toInt() and 255) shl 16) or ((bytes[2].toInt() and 255) shl 8) or (bytes[3].toInt() and 255)
                if (value and V4_MASK != V4_BASE) null else (value - V4_BASE - 1).takeIf { it in 0 until capacity } ?: -1
            }
            16 -> if (!bytes.copyOf(8).contentEquals(V6_PREFIX.copyOf(8))) null else {
                val value = ((bytes[12].toInt() and 255) shl 24) or ((bytes[13].toInt() and 255) shl 16) or ((bytes[14].toInt() and 255) shl 8) or (bytes[15].toInt() and 255)
                (value - 1).takeIf { it in 0 until capacity } ?: -1
            }
            else -> null
        }
    }

    companion object {
        private const val TTL = 10L
        private const val V4_BASE = (198 shl 24) or (18 shl 16) or (128 shl 8)
        private const val V4_MASK = -0x8000 // 198.18.128.0/17
        private val V6_PREFIX = byteArrayOf(0xfd.toByte(), 0, 0x53, 0x53, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        private val NAME = Regex("[a-z0-9_-]{1,63}(\\.[a-z0-9_-]{1,63})+")
    }
}
