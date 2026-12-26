package io.github.cysin.sslsockspro.data

import io.github.cysin.sslsockspro.config.Endpoint
import io.github.cysin.sslsockspro.config.StunnelDocument
import io.github.cysin.sslsockspro.model.ConnectionMode
import io.github.cysin.sslsockspro.model.TunnelProfile
import io.github.cysin.sslsockspro.network.IpLiterals

/** The servers a profile connects to directly over the physical network. */
object Gateways {
    fun endpoints(profile: TunnelProfile): List<Endpoint> = buildList {
        if (profile.mode != ConnectionMode.OPENVPN || profile.openVpnViaStunnel) {
            val document = StunnelDocument.parse(profile.config)
            if (profile.mode == ConnectionMode.LOCAL_PROXY) {
                document.sections.forEach { addAll(document.remotes(it)) }
            } else if (document.sections.isNotEmpty()) {
                val selected = profile.selectedSection.takeIf { it in document.sections } ?: document.sections.first()
                addAll(document.remotes(selected))
            }
        }
        if (profile.mode == ConnectionMode.OPENVPN && !profile.openVpnViaStunnel) addAll(OpenVpnDocument.remotes(profile.openVpnConfig))
    }

    /** Strict canonical IPv4 or IPv6 literal syntax only; never resolves a name. */
    fun isAddressLiteral(host: String): Boolean = IpLiterals.parse(host) != null

    /** Names resolved on the current network before connecting, which reveals
     * them to that network's resolver. Numeric addresses avoid the lookup. */
    fun lookedUpNames(profile: TunnelProfile): List<String> =
        runCatching { endpoints(profile) }.getOrDefault(emptyList()).map { it.host }.filterNot(::isAddressLiteral).distinct()
}
