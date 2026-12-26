package io.github.cysin.sslsockspro.engine

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.Process
import io.github.cysin.sslsockspro.TunnelApplication
import io.github.cysin.sslsockspro.config.ConfigException
import io.github.cysin.sslsockspro.config.Endpoint
import io.github.cysin.sslsockspro.config.GatewayPlan
import io.github.cysin.sslsockspro.config.StunnelDocument
import io.github.cysin.sslsockspro.data.Credentials
import io.github.cysin.sslsockspro.data.KeystoreKeys
import io.github.cysin.sslsockspro.data.OpenVpnDocument
import io.github.cysin.sslsockspro.model.ConnectionMode
import io.github.cysin.sslsockspro.model.DnsMode
import io.github.cysin.sslsockspro.model.ProxyKind
import io.github.cysin.sslsockspro.model.TunnelProfile
import io.github.cysin.sslsockspro.network.BackendProbe
import io.github.cysin.sslsockspro.network.DnsCache
import io.github.cysin.sslsockspro.network.DnsService
import io.github.cysin.sslsockspro.network.FakeDns
import io.github.cysin.sslsockspro.network.SocksRelay
import io.github.cysin.sslsockspro.network.TunneledDns
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.xbill.DNS.DClass
import org.xbill.DNS.Message
import org.xbill.DNS.Name
import org.xbill.DNS.Type
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Bound foreground-owner worker. A FIFO command executor serializes start,
 * stop and profile switches; IPC requests never block the Android UI thread.
 */
class EngineService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    @Volatile private var active: Runtime? = null
    private val control = Any()
    @Volatile private var requestedSession: String? = null
    @Volatile private var statsInterval = 1000L
    private val binder = object : IEngineService.Stub() {
        override fun start(profileId: String, sessionId: String, resolvedGateways: String, callback: IEngineCallback) {
            check(Binder.getCallingUid() == Process.myUid())
            synchronized(control) {
                requestedSession = sessionId
                active?.requestStop()
                scope.launch {
                    active?.close(); active = null
                    val runtime = Runtime(sessionId, callback)
                    synchronized(control) {
                        if (requestedSession != sessionId) return@launch
                        active = runtime
                    }
                    try {
                        val profile = (application as TunnelApplication).profiles.read().profiles.firstOrNull { it.id == profileId }
                            ?: throw ConfigException("Profile was removed")
                        runtime.start(profile, GatewayPlan.decode(resolvedGateways))
                    } catch (failure: Exception) {
                        val cancelled = requestedSession != sessionId || !runtime.isRunning
                        runtime.close()
                        if (active === runtime) active = null
                        // Only true static configuration errors are permanent; transient
                        // network, probe, or port errors emit START_FAILED and retry cleanly.
                        if (!cancelled) runCatching {
                            callback.event(if (failure is ConfigException) EngineEvent.CONFIG_ERROR else EngineEvent.START_FAILED,
                                failure.message.orEmpty(), sessionId)
                        }
                    }
                }
            }
        }
        override fun stop(sessionId: String) {
            check(Binder.getCallingUid() == Process.myUid())
            synchronized(control) {
                if (requestedSession == sessionId) requestedSession = null
                active?.takeIf { it.id == sessionId }?.requestStop()
                scope.launch { if (active?.id == sessionId) { active?.close(); active = null } }
            }
        }
        override fun stopAndWait(sessionId: String): Boolean {
            check(Binder.getCallingUid() == Process.myUid())
            stop(sessionId)
            // An explicit disconnect forgets cached DNS answers and backend probes.
            dnsStates.clear()
            detectedBackends.clear()
            // The owner calls this on an IO thread and stays bound until all
            // earlier cleanup has released the worker's TUN duplicates.
            return runCatching {
                executor.submit { }.get(10, TimeUnit.SECONDS)
                true
            }.getOrDefault(false)
        }
        override fun networkChanged(sessionId: String, sameNetwork: Boolean) {
            check(Binder.getCallingUid() == Process.myUid())
            active?.takeIf { it.id == sessionId }?.networkChanged(sameNetwork)
        }
        override fun setStatsInterval(sessionId: String, milliseconds: Long) {
            check(Binder.getCallingUid() == Process.myUid())
            // May arrive before the session's runtime exists; it starts from this value.
            statsInterval = milliseconds.coerceIn(0, 60_000)
            active?.takeIf { it.id == sessionId }?.updateStatsInterval(statsInterval)
        }
        override fun testConnection(sessionId: String): Long {
            check(Binder.getCallingUid() == Process.myUid())
            return active?.takeIf { it.id == sessionId }?.test() ?: -1
        }
        override fun answerChallenge(sessionId: String, response: String) {
            check(Binder.getCallingUid() == Process.myUid())
            active?.takeIf { it.id == sessionId }?.answerChallenge(response)
        }
        override fun versions(): String {
            check(Binder.getCallingUid() == Process.myUid())
            return assets.open("native-versions.json").bufferedReader().use { it.readText() }
        }
    }

    override fun onBind(intent: Intent): IBinder = binder
    override fun onCreate() {
        super.onCreate()
        // Only generated files live here; archive entries are never extracted.
        // Native children receive a parent-death signal when the worker dies.
        executor.execute { File(noBackupFilesDir, "runtime").deleteRecursively() }
    }
    override fun onUnbind(intent: Intent?): Boolean {
        requestedSession = null
        active?.requestStop()
        scope.launch { active?.close(); active = null }
        return false
    }
    override fun onDestroy() {
        requestedSession = null
        active?.requestStop()
        executor.execute { active?.close(); active = null }
        scope.cancel(); super.onDestroy()
    }

    private inner class Runtime(val id: String, private val callback: IEngineCallback) : AutoCloseable {
        private val directory = File(noBackupFilesDir, "runtime/$id")
        @Volatile private var runtimeProfile: TunnelProfile? = null
        @Volatile private var broker: ProtectionBroker? = null
        @Volatile private var stunnel: java.lang.Process? = null
        @Volatile private var openvpn: java.lang.Process? = null
        @Volatile private var management: OpenVpnManagement? = null
        private var hev: HevEngine? = null
        private var tun: ParcelFileDescriptor? = null
        private var relay: SocksRelay? = null
        @Volatile private var dns: TunneledDns? = null
        @Volatile private var resolver: DnsService? = null
        @Volatile private var activeProxyProbe: (() -> Unit)? = null
        @Volatile private var running = true
        @Volatile var statsIntervalMs = statsInterval
        private var lastTraffic = -1L to -1L
        private var lastDiagnostics = ""
        @Volatile private var startingThread: Thread? = null
        private val closed = AtomicBoolean()
        private var watchdog: Job? = null
        private val wakeup = Channel<Unit>(Channel.CONFLATED)
        @Volatile private var pendingHealthCheck = false
        private var managementPath: File? = null
        private val nativeLog = LogLimiter()
        private var healthFailures = 0
        val isRunning get() = running

        fun updateStatsInterval(milliseconds: Long) {
            statsIntervalMs = milliseconds
            applyOpenVpnStats()
            wakeup.trySend(Unit)
        }

        fun start(profile: TunnelProfile, gateways: GatewayPlan) {
            startingThread = Thread.currentThread()
            try { startEngines(profile, gateways) }
            finally { startingThread = null; Thread.interrupted() }
        }

        private fun checkRunning() { if (!running) throw InterruptedException("Connection was cancelled") }

        private fun startEngines(profile: TunnelProfile, gateways: GatewayPlan) {
            checkRunning()
            runtimeProfile = profile
            if (!id.matches(Regex("[a-fA-F0-9-]{36}"))) throw ConfigException("Invalid session identifier")
            try {
                Credentials.validate(profile)
            } catch (invalid: IllegalArgumentException) {
                throw ConfigException(invalid.message ?: "Invalid profile configuration")
            }
            directory.mkdirs()
            val credentialPath = try {
                Credentials.materialize(profile, directory)
            } catch (invalid: IllegalArgumentException) {
                throw ConfigException(invalid.message ?: "Missing credential file")
            }
            val hosts = gateways.hosts
            val allowed = gateways.allowed.joinToString(",")
            // In VPN modes the selected tunnel is internal: a per-session port
            // that only this app may use, reached only through the relay.
            // Fail closed if Android cannot verify loopback client UID ownership.
            val internal = profile.mode == ConnectionMode.PROXY_VPN || (profile.mode == ConnectionMode.OPENVPN && profile.openVpnViaStunnel)
            val owner = LoopbackOwner(this@EngineService)
            if (internal) {
                check(owner.available()) { "Android could not verify internal loopback socket ownership; traffic remains blocked" }
            }
            val ownerCheck: (InetSocketAddress, InetSocketAddress) -> Boolean =
                if (internal) owner::owned else { _, _ -> true }
            broker = ProtectionBroker(callback, id, ownerCheck)
            checkRunning()
            var upstream: Endpoint? = null
            if (profile.mode != ConnectionMode.OPENVPN || profile.openVpnViaStunnel) {
                val document = StunnelDocument.parse(profile.config)
                val selected = section(profile, document)
                upstream = startStunnel(document, selected, internal, credentialPath, hosts, allowed)
            }
            when (profile.mode) {
                ConnectionMode.LOCAL_PROXY -> {
                    // Generic TCP backends need not speak HTTP or SOCKS. A
                    // listener is ready; remote mTLS is verified on first use.
                    callback.event(EngineEvent.LISTENING, "", id)
                }
                ConnectionMode.PROXY_VPN -> {
                    check(owner.udpAvailable()) { "Android could not verify internal UDP socket ownership; traffic remains blocked" }
                    val stateKey = DnsStateKey(
                        profileId = profile.id,
                        mode = profile.dnsMode,
                        endpoint = if (profile.dnsMode == DnsMode.DOH) profile.dnsEndpoint else "",
                        suppressBindings = profile.suppressServiceBindings,
                    )
                    val state = dnsStates.compute(profile.id) { _, existing ->
                        existing?.takeIf { it.key == stateKey } ?: DnsState(
                            stateKey,
                            DnsCache(),
                            if (profile.dnsMode == DnsMode.PROXY) FakeDns(startCursor = SecureRandom().nextInt(32766)) else null,
                        )
                    }!!
                    val resolvedBackend = backend(profile, upstream!!)
                    val allowedDnsTarget = if (profile.dnsMode == DnsMode.DOH) TunneledDns.targetEndpoint(profile.dnsEndpoint) else null
                    val targetMapper: (String) -> String = when {
                        state.synthetic != null -> state.synthetic::target
                        profile.recoverDomainsInDoh -> { addr -> state.cache.unambiguousDomain(addr) ?: addr }
                        else -> { addr -> addr }
                    }
                    relay = SocksRelay(
                        upstream = upstream,
                        kind = resolvedBackend,
                        ownerCheck = ownerCheck,
                        upstreamCredentials = profile.backendCredentials(),
                        target = targetMapper,
                        keepWarm = { power.isInteractive },
                        udpOwnerCheck = owner::ownedUdp,
                        allowIpv6 = profile.proxyIpv6,
                        allowSocks = true,
                        allowHttpTarget = { host, port ->
                            allowedDnsTarget != null && host.equals(allowedDnsTarget.host, ignoreCase = true) && port == allowedDnsTarget.port
                        },
                        recoverDomainFromSni = profile.dnsMode == DnsMode.DOH && profile.recoverDomainsInDoh,
                    ) { query, reply -> resolver!!.resolve(query, reply) }
                    relay!!.onUpstreamFailure {
                        pendingHealthCheck = true
                        wakeup.trySend(Unit)
                    }
                    if (profile.dnsMode == DnsMode.DOH) {
                        val relayEndpoint = Endpoint("127.0.0.1", relay!!.port)
                        dns = TunneledDns(profile.dnsEndpoint, relayEndpoint, ProxyKind.HTTP_CONNECT, profile.suppressServiceBindings,
                            relay!!.username to relay!!.password)
                        resolver = DnsService(dns!!::resolveAsync, state.cache, null, profile.proxyIpv6)
                        activeProxyProbe = { probe(dns!!) }
                    } else {
                        // Strict proxy-side DNS mode: zero third-party DoH client is created
                        // and zero fallback DNS queries ever leave to external resolvers.
                        dns = null
                        resolver = DnsService(null, state.cache, state.synthetic, profile.proxyIpv6)
                        activeProxyProbe = { probeProxyBackend(upstream, resolvedBackend, profile.backendCredentials()) }
                    }
                    activeProxyProbe!!.invoke()
                    checkRunning()
                    tun = callback.acquireTun("{}", id) ?: error("VPN interface is unavailable")
                    val config = File(directory, "hev.yml")
                    val ipv6Line = if (profile.proxyIpv6) "  ipv6: 'fd00:5353::1'\n" else ""
                    config.writeText(
                        "tunnel:\n" +
                            "  mtu: $PROXY_MTU\n" +
                            "  ipv4: 198.18.0.1\n" +
                            ipv6Line +
                            "  icmp: 'off'\n" +
                            "socks5:\n" +
                            "  address: 127.0.0.1\n" +
                            "  port: ${relay!!.port}\n" +
                            "  username: '${relay!!.username}'\n" +
                            "  password: '${relay!!.password}'\n" +
                            "  udp: 'udp'\n" +
                            "  pipeline: true\n" +
                            "misc:\n" +
                            "  max-session-count: 1024\n" +
                            "  connect-timeout: 15000\n" +
                            "  tcp-read-write-timeout: 1800000\n" +
                            "  log-level: warn\n"
                    )
                    hev = HevEngine()
                    // HEV borrows an externally supplied TUN descriptor; it
                    // only closes interfaces it opens itself. Keep ownership
                    // here and close it after the packet engine has stopped.
                    if (!hev!!.TProxyStartService(config.absolutePath, tun!!.fd)) {
                        error("Could not start the VPN packet engine")
                    }
                    callback.event(EngineEvent.CONNECTED, "", id)
                }
                ConnectionMode.OPENVPN -> {
                    val managementSocket = File(cacheDir, "ovpn-$id.sock")
                    managementPath = managementSocket
                    managementSocket.delete()
                    val allowedRemotes = OpenVpnDocument.remotes(profile.openVpnConfig)
                    val proxy = if (profile.openVpnViaStunnel) {
                        relay = SocksRelay(
                            upstream = upstream!!,
                            kind = backend(profile, upstream),
                            ownerCheck = ownerCheck,
                            upstreamCredentials = profile.backendCredentials(),
                            allowSocks = false,
                            allowHttpTarget = { host, port ->
                                allowedRemotes.any { it.host.equals(host, ignoreCase = true) && it.port == port }
                            },
                        ) { _, _ ->
                            error("OpenVPN resolves DNS inside its tunnel")
                        }
                        val authentication = File(directory, "relay-auth")
                        authentication.writeText(relay!!.username + "\n" + relay!!.password + "\n")
                        authentication.setReadable(false, false); authentication.setReadable(true, true)
                        OpenVpnDocument.HttpProxyRoute(Endpoint("127.0.0.1", relay!!.port), authentication.absolutePath)
                    } else null
                    val externalKey = profile.openVpnKeyAlias.isNotEmpty()
                    if (externalKey && !KeystoreKeys.present(profile.openVpnKeyAlias)) {
                        throw ConfigException("The OpenVPN client key is held only by the phone where this profile was imported. Import the client package again on this phone.")
                    }
                    val config = File(directory, "openvpn.conf")
                    val text = OpenVpnDocument.runtime(profile.openVpnConfig, credentialPath, managementSocket.absolutePath, proxy, hosts, externalKey)
                    config.writeText(text)
                    openvpn = process("libopenvpn_exec.so", config, allowed)
                    checkRunning()
                    management = OpenVpnManagement(managementSocket, profile, callback, id)
                    management!!.start()
                    applyOpenVpnStats()
                }
            }
            checkRunning()
            // Child exits arrive as events; the loop sleeps indefinitely while idle.
            for (child in listOfNotNull(stunnel, openvpn)) Thread({
                runCatching { child.waitFor() }
                if (running) runCatching { callback.event(EngineEvent.ENGINE_STOPPED, "", id) }
            }, "native-exit-watch").apply { isDaemon = true; start() }
            watchdog = scope.launch(Dispatchers.IO) {
                while (running) {
                    val uiPollMs = statsIntervalMs
                    val retryDelayMs = if (healthFailures > 0) 5_000L else 0L
                    val waitMs = when {
                        pendingHealthCheck -> 0L
                        uiPollMs > 0 && retryDelayMs > 0 -> minOf(uiPollMs, retryDelayMs)
                        uiPollMs > 0 -> uiPollMs
                        retryDelayMs > 0 -> retryDelayMs
                        else -> -1L
                    }
                    if (waitMs < 0L) {
                        // Zero CPU and zero radio wakeups when the UI is hidden and traffic is healthy.
                        wakeup.receiveCatching()
                    } else if (waitMs > 0L) {
                        withTimeoutOrNull(waitMs) { wakeup.receiveCatching() }
                    }
                    if (!running) break
                    if (hev != null && !hev!!.TProxyIsRunning()) {
                        runCatching { callback.event(EngineEvent.ENGINE_STOPPED, "", id) }
                        break
                    }
                    relay?.takeIf { profile.mode == ConnectionMode.PROXY_VPN }?.let { activeRelay ->
                        if (statsIntervalMs > 0) {
                            val traffic = activeRelay.received.get() to activeRelay.sent.get()
                            if (traffic != lastTraffic) {
                                lastTraffic = traffic
                                runCatching { callback.traffic(traffic.first, traffic.second, id) }
                            }
                            val diag = activeRelay.diagnostics()
                            if (diag != lastDiagnostics && power.isInteractive) {
                                lastDiagnostics = diag
                                log(diag)
                            }
                        }
                    }
                    if (profile.mode == ConnectionMode.PROXY_VPN && (pendingHealthCheck || healthFailures > 0)) {
                        pendingHealthCheck = false
                        try {
                            activeProxyProbe?.invoke()
                            healthFailures = 0
                            relay?.consecutiveUpstreamFailures?.set(0)
                        } catch (_: Exception) {
                            if (++healthFailures >= HEALTH_FAILURES) {
                                if (running) runCatching { callback.event(EngineEvent.HEALTH_FAILED, "", id) }
                                break
                            }
                            log("Tunnel health check failed ($healthFailures/$HEALTH_FAILURES); checking again shortly")
                        }
                    }
                }
            }
        }

        private fun startStunnel(
            document: StunnelDocument,
            selected: String,
            internal: Boolean,
            credentialPath: (String) -> String,
            hosts: Map<String, List<String>>,
            allowed: String,
        ): Endpoint? {
            val attempts = if (internal) 2 else 1
            var lastError: Exception? = null
            for (attempt in 0 until attempts) {
                val candidate = if (internal) Endpoint("127.0.0.1", freeLoopbackPort()) else null
                val listeners = candidate?.let { mapOf(selected to it) }.orEmpty()
                val config = File(directory, "stunnel.conf")
                config.writeText(document.renderRuntime(directory.absolutePath, credentialPath, hosts, listeners,
                    onlySection = if (internal) selected else null))
                val child = process("libstunnel_exec.so", config, allowed, guardedPorts = if (internal) listOf(candidate!!.port) else emptyList())
                stunnel = child
                try {
                    checkRunning()
                    val sectionsToAwait = if (internal) listOf(selected) else document.sections
                    for (section in sectionsToAwait) {
                        val listener = listeners[section] ?: document.listener(section)
                        awaitListener(listener.host, listener.port, child)
                    }
                    return candidate
                } catch (failure: Exception) {
                    lastError = failure
                    runCatching { child.destroyForcibly() }
                    stunnel = null
                    if (failure is InterruptedException) throw failure
                }
            }
            throw lastError ?: IOException("Local stunnel listener did not start")
        }

        /** The configured backend unless the server identifies itself
         * otherwise; positive identifications are remembered per profile version. */
        private fun backend(profile: TunnelProfile, upstream: Endpoint): ProxyKind {
            val cacheKey = "${profile.id}:${profile.modifiedAt}"
            val detected = detectedBackends[cacheKey] ?: BackendProbe.detect(upstream)?.also { detectedBackends[cacheKey] = it }
            if (detected != null && detected != profile.proxyKind) runCatching { callback.event(EngineEvent.NOTICE,
                "The server answered as ${if (detected == ProxyKind.SOCKS5) "SOCKS5" else "HTTP CONNECT"}; using it for this connection. Update the profile's backend type.", id) }
            return detected ?: profile.proxyKind
        }

        /** OpenVPN reports its own counters; zero disables them. */
        private fun applyOpenVpnStats() {
            val interval = statsIntervalMs
            management?.byteCount(if (interval <= 0) 0 else maxOf(1, (interval / 1000).toInt()))
        }

        private fun section(profile: TunnelProfile, document: StunnelDocument): String =
            profile.selectedSection.takeIf { it in document.sections } ?: document.sections.first()

        private fun probe(dns: TunneledDns) {
            // Query RFC 2606 example.com. (globally resolvable, never blocked by
            // enterprise / NextDNS / Pi-hole "block DoH canary" filters).
            val query = Message.newQuery(org.xbill.DNS.Record.newRecord(Name.fromString("example.com."), Type.A, DClass.IN))
            val answer = Message(dns.resolve(query.toWire()))
            if (answer.header.rcode != 0 || answer.header.getCount(org.xbill.DNS.Section.ANSWER) <= 0) {
                throw IOException("Tunnel DNS health check failed (rcode=${answer.header.rcode})")
            }
        }

        /** Verifies end-to-end TLS 1.3 stunnel + remote proxy responsiveness
         * without sending any query to a third-party DNS-over-HTTPS provider. */
        private fun probeProxyBackend(endpoint: Endpoint, kind: ProxyKind, credentials: Pair<String, String>?) {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), endpoint.port), 6000)
                socket.soTimeout = 6000
                val out = socket.getOutputStream()
                val input = DataInputStream(socket.getInputStream())
                when (kind) {
                    ProxyKind.SOCKS5 -> {
                        val method = if (credentials != null) 2 else 0
                        out.write(byteArrayOf(5, 1, method.toByte())); out.flush()
                        val ver = input.readUnsignedByte()
                        val chosen = input.readUnsignedByte()
                        if (ver != 5 || chosen != method) throw IOException("Remote SOCKS5 proxy health check failed")
                        if (credentials != null) {
                            val u = credentials.first.toByteArray()
                            val p = credentials.second.toByteArray()
                            val buf = ByteArrayOutputStream()
                            buf.write(1); buf.write(u.size); buf.write(u); buf.write(p.size); buf.write(p)
                            out.write(buf.toByteArray()); out.flush()
                            if (input.readUnsignedByte() != 1 || input.readUnsignedByte() != 0) {
                                throw ConfigException("Remote SOCKS5 proxy rejected credentials")
                            }
                        }
                    }
                    ProxyKind.HTTP_CONNECT -> {
                        val auth = credentials?.let {
                            "Proxy-Authorization: Basic " + Base64.getEncoder().encodeToString("${it.first}:${it.second}".toByteArray()) + "\r\n"
                        }.orEmpty()
                        out.write("CONNECT 0.0.0.0:1 HTTP/1.1\r\nHost: 0.0.0.0:1\r\n$auth\r\n".toByteArray(Charsets.US_ASCII))
                        out.flush()
                        val line = StringBuilder()
                        while (line.length < 128) {
                            val b = input.read()
                            if (b < 0 || b == '\n'.code) break
                            line.append(b.toChar())
                        }
                        val status = line.toString().trim()
                        if (!status.startsWith("HTTP/1.")) throw IOException("Remote HTTP proxy health check failed")
                        if (status.startsWith("HTTP/1.1 407") || status.startsWith("HTTP/1.0 407")) {
                            throw ConfigException("Remote HTTP proxy rejected credentials")
                        }
                    }
                }
            }
        }

        private fun freeLoopbackPort(): Int = ServerSocket(0, 1, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))).use { it.localPort }

        private fun process(binary: String, configuration: File, allowed: String, guardedPorts: List<Int> = emptyList()): java.lang.Process {
            val executable = File(applicationInfo.nativeLibraryDir, binary)
            check(executable.canExecute()) { "Native component is missing or not executable: $binary" }
            val builder = ProcessBuilder(executable.absolutePath, if (binary.contains("openvpn")) "--config" else configuration.absolutePath)
            if (binary.contains("openvpn")) builder.command().add(configuration.absolutePath)
            builder.directory(directory).redirectErrorStream(true)
            builder.environment()["SSP_PROTECT_SOCKET"] = broker!!.name
            builder.environment()["SSP_ALLOWED_PEERS"] = allowed
            if (guardedPorts.isNotEmpty()) builder.environment()["SSP_GUARDED_PORTS"] = guardedPorts.joinToString(",")
            builder.environment()["SSP_PARENT_PID"] = Process.myPid().toString()
            builder.environment()["OPENSSL_CONF"] = "/dev/null"
            val child = builder.start()
            scope.launch(Dispatchers.IO) {
                try { child.inputStream.bufferedReader().use { reader ->
                    val line = StringBuilder()
                    while (running) {
                        val character = reader.read()
                        if (character < 0) break
                        if (character == '\n'.code) {
                            nativeLine(line.toString())
                            line.clear()
                        } else if (line.length < 2048) line.append(character.toChar())
                    }
                    if (line.isNotEmpty()) nativeLine(line.toString())
                } } catch (_: IOException) {
                    // Android closes process pipes during destroy(). A blocked
                    // diagnostic read must not crash the worker on disconnect.
                    if (running) runCatching { callback.event(EngineEvent.DIAGNOSTICS_FAILED, "Native diagnostic stream stopped", id) }
                }
            }
            return child
        }

        private fun awaitListener(host: String, port: Int, child: java.lang.Process) {
            val address = InetSocketAddress(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port)
            for (attempt in 0 until 100) {
                checkRunning()
                if (!child.isAlive) throw IOException("stunnel exited before opening its local listener ($host:$port). See the connection log.")
                try { Socket().use { it.connect(address, 100) }; return }
                catch (_: Exception) { Thread.sleep(50) }
            }
            throw IOException("Local stunnel listener did not start")
        }

        private fun nativeLine(line: String) {
            if (line.isNotBlank()) nativeLog.admit(line).forEach(::log)
        }

        private fun log(message: String) {
            if (!message.contains("PRIVATE KEY") && !message.contains("password", true))
                runCatching { callback.event(EngineEvent.LOG, message.take(1024), id) }
        }

        fun answerChallenge(response: String) { management?.answerChallenge(response) }

        /** Times one health check through the whole tunnel. */
        fun test(): Long {
            val runner = activeProxyProbe ?: return -1
            val started = System.nanoTime()
            return runCatching { runner(); TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) }.getOrDefault(-1)
        }

        /** Sockets bound to the previous network fail; pooled DoH connections
         * must not be reused for later queries. */
        fun networkChanged(sameNetwork: Boolean) {
            if (!running) return
            dns?.evictConnections()
            relay?.networkChanged()
            val prof = runtimeProfile
            // When OpenVPN runs over stunnel, its local 127.0.0.1 leg did not
            // change on a same-network LinkProperties refresh; skipping
            // samenetwork avoids OpenVPN passing its loopback fd to PROTECTFD.
            if (!(prof?.mode == ConnectionMode.OPENVPN && prof.openVpnViaStunnel && sameNetwork)) {
                management?.networkChange(sameNetwork)
            }
            // Confirm the tunnel once on network change without periodic idle polling.
            healthFailures = 0
            pendingHealthCheck = true
            wakeup.trySend(Unit)
            log(if (sameNetwork) "Network addresses changed" else "Physical network changed")
        }

        /** Nonblocking interruption from Binder/UI threads. Resource disposal
         * stays on the command executor, after startup leaves its critical path. */
        fun requestStop() {
            running = false
            wakeup.trySend(Unit)
            dns?.cancelPending()
            management?.requestStop()
            stunnel?.destroy(); openvpn?.destroy()
            startingThread?.takeUnless { it === Thread.currentThread() }?.interrupt()
        }

        override fun close() {
            if (!closed.compareAndSet(false, true)) return
            requestStop()
            Thread.interrupted()
            watchdog?.cancel()
            wakeup.close()
            runCatching { management?.close() }
            runCatching { hev?.TProxyStopService() }
            runCatching { relay?.close() }; runCatching { dns?.close() }
            for (child in listOfNotNull(openvpn, stunnel)) {
                runCatching { child.destroy(); if (!child.waitFor(2, TimeUnit.SECONDS)) child.destroyForcibly() }
                if (child.isAlive) runCatching { child.destroyForcibly() }
            }
            runCatching { broker?.close() }; runCatching { tun?.close() }
            directory.deleteRecursively()
            managementPath?.delete()
        }
    }

    private val power by lazy { getSystemService(PowerManager::class.java) }

    private data class DnsStateKey(
        val profileId: String,
        val mode: DnsMode,
        val endpoint: String,
        val suppressBindings: Boolean,
    )

    /** Cached and synthetic DNS answers outlive reconnects of the exact same profile DNS config. */
    private class DnsState(val key: DnsStateKey, val cache: DnsCache, val synthetic: FakeDns?)

    companion object {
        /** Standard 1500 MTU matches physical interfaces and avoids large-frame
         * stalls; must equal the owner's TUN MTU for proxy VPN mode. */
        const val PROXY_MTU = 1500
        private const val HEALTH_FAILURES = 3
        private val dnsStates = java.util.concurrent.ConcurrentHashMap<String, DnsState>()
        private val detectedBackends = java.util.concurrent.ConcurrentHashMap<String, ProxyKind>()
        // Android may recreate a bound service before its previous async
        // cleanup finishes. All instances serialize native startup/cleanup on
        // one process executor, including the global packet-engine JNI state.
        private val executor = Executors.newSingleThreadExecutor { task ->
            Thread(task, "native-engine-commands").apply { isDaemon = true }
        }
        private val dispatcher = executor.asCoroutineDispatcher()
    }
}
