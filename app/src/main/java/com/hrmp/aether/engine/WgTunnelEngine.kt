package com.tirexnet.app.engine

import android.content.Context
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import com.wgtunnel.backend.Tunnel
import com.wgtunnel.backend.TunnelBackend
import com.wgtunnel.backend.model.BackendMode
import com.wgtunnel.parser.AmneziaConfigNormalizer
import com.wgtunnel.parser.Config
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * WireGuard / AmneziaWG engine (wgtunnel).
 *
 * IMPORTANT — do NOT call Context.stopService() on
 * com.wgtunnel.backend.service.VpnService. Android then runs onDestroy →
 * stopHevSocks5Bridge → TProxyStopService() JNI. If the hev native lib is
 * not loaded on that path, the main thread throws UnsatisfiedLinkError and
 * the whole process dies. Teardown must go only through TunnelBackend.stop().
 *
 * Reconnect strategy:
 * - stop(): backend.stop(tunnel) + drop the TunnelBackend reference
 * - start(): always create a fresh TunnelBackend; retry on "acquire service"
 *   with delays (no stopService)
 */
object WgTunnelEngine {

    private const val TUNNEL_ID = 1
    private const val HANDSHAKE_TIMEOUT_MS = 75_000L   // weak networks need several handshake retries
    private const val STOP_CONFIRM_MS = 3_000L
    private const val POST_STOP_SETTLE_MS = 1500L
    private const val PRE_START_SETTLE_MS = 900L
    private const val RETRY_SETTLE_MS = 1200L
    private const val MAX_START_ATTEMPTS = 4

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val operationMutex = Mutex()

    @Volatile private var backend: TunnelBackend? = null
    @Volatile private var monitor: AndroidNetworkMonitor? = null
    @Volatile private var appContext: Context? = null

    @Volatile
    var isActive: Boolean = false
        private set

    @Volatile
    var lastError: String = ""
        private set

    private fun describeFailure(e: Throwable): String {
        val root = generateSequence(e) { it.cause }.last()
        val head = e.javaClass.simpleName + ": " +
            ConfigSanitizer.redact(e.message.orEmpty()).take(120)
        return if (root !== e) {
            head + " <- " + root.javaClass.simpleName + ": " +
                ConfigSanitizer.redact(root.message.orEmpty()).take(120)
        } else head
    }

    private fun isAcquireServiceFailure(e: Throwable): Boolean {
        return generateSequence(e) { it.cause }.any { t ->
            val msg = t.message.orEmpty()
            msg.contains("Failed to acquire service", ignoreCase = true) ||
                msg.contains("acquire service", ignoreCase = true) ||
                msg.contains("Unable to start", ignoreCase = true) ||
                (msg.contains("service", ignoreCase = true) &&
                    msg.contains("timeout", ignoreCase = true))
        }
    }

    private fun isNativeLinkFailure(e: Throwable): Boolean {
        return generateSequence(e) { it.cause }.any {
            it is UnsatisfiedLinkError ||
                it.message.orEmpty().contains("No implementation found", ignoreCase = true) ||
                it.message.orEmpty().contains("TProxyStopService", ignoreCase = true)
        }
    }

    /** Official tunnel stop only. Never Context.stopService on VpnService. */
    private suspend fun stopTunnelQuietly() {
        val current = backend ?: return
        runCatching { current.stop(TUNNEL_ID).getOrThrow() }
            .onFailure { t ->
                lastError = "stop: " + describeFailure(t)
            }
        // Switching profiles: wait until the old tunnel has really gone before a new backend binds the VPN service
        // (a fixed short sleep was not enough on slow devices, which made the second connect fail).
        runCatching {
            withTimeoutOrNull(STOP_CONFIRM_MS) {
                current.status.first { st ->
                    val s = st.activeTunnels[TUNNEL_ID]?.transportState
                    s == null || s is Tunnel.State.Down
                }
            }
        }
    }

    private fun dropBackend() {
        backend = null
        isActive = false
    }

    private fun ensureBackend(app: Context): TunnelBackend {
        backend?.let { return it }
        val networkMonitor = monitor ?: AndroidNetworkMonitor(app).also { monitor = it }
        return TunnelBackend(
            scope,
            TirexApplicationProvider(app),
            networkMonitor
        ).also { backend = it }
    }

    private fun newTunnel(): Tunnel = object : Tunnel {
        override val id: Int = TUNNEL_ID
        override val name: String = "TIREXNET"
        override val isMetered: Boolean = false
        override val scriptsEnabled: Boolean = false
        override val ipStrategy: Tunnel.IpStrategy =
            Tunnel.IpStrategy.PreferIpv6(recoveryEnabled = true)
        override val features: Set<Tunnel.Feature> = emptySet()
        override fun updateState(state: Tunnel.State) = Unit
    }

    private suspend fun startOnce(
        app: Context,
        parsed: Config,
        amnezia: Boolean
    ): Pair<Boolean, String> {
        // Drop any previous backend instance so RuntimeManager is recreated.
        stopTunnelQuietly()
        dropBackend()
        delay(PRE_START_SETTLE_MS)

        val currentBackend = ensureBackend(app)
        isActive = false

        currentBackend.start(
            tunnel = newTunnel(),
            mode = BackendMode.Vpn(parsed)
        ).getOrThrow()

        // Like the official WireGuard app: the moment the tunnel interface is Up we report connected. The handshake then
        // completes (or keeps retrying) in the background, so a slow / weak network no longer makes the connect fail.
        val finalStatus = withTimeoutOrNull(HANDSHAKE_TIMEOUT_MS) {
            currentBackend.status.first { status ->
                val state = status.activeTunnels[TUNNEL_ID]?.transportState
                state is Tunnel.State.Up || state is Tunnel.State.Down
            }
        }

        if (finalStatus == null) {
            stopTunnelQuietly()
            isActive = false
            return false to "WireGuard tunnel did not come up within 75 seconds. Check the endpoint address and your connection."
        }

        return when (val st = finalStatus.activeTunnels[TUNNEL_ID]?.transportState) {
            is Tunnel.State.Up -> {
                isActive = true
                val name = if (amnezia) "AmneziaWG" else "WireGuard"
                true to if (st is Tunnel.State.Up.HandshakeFailure) {
                    "$name tunnel is up. Waiting for the server handshake (weak connection?)."
                } else {
                    "$name connected."
                }
            }
            else -> {
                stopTunnelQuietly()
                isActive = false
                false to "WireGuard tunnel went down while connecting. Try again."
            }
        }
    }

    fun start(
        context: Context,
        raw: String,
        amnezia: Boolean,
        callback: (String, Boolean) -> Unit
    ) {
        val app = context.applicationContext
        appContext = app

        scope.launch {
            operationMutex.withLock {
                try {
                    val profileDns = ProfileSettingsStore(app).get(raw)
                    val selectedDns = (listOf(profileDns.selectedResolver) + profileDns.dnsResolvers)
                        .mapNotNull(::wireGuardDnsIp)
                        .distinct()
                    val configuredRaw =
                        if (selectedDns.isEmpty()) raw else applyProfileDns(raw, selectedDns)
                    val parsed = buildConfig(withKeepalive(pinEndpoints(app, WgConfigNormalizer.normalize(configuredRaw))), amnezia)

                    var result: Pair<Boolean, String>? = null
                    for (attempt in 1..MAX_START_ATTEMPTS) {
                        try {
                            result = startOnce(app, parsed, amnezia)
                            break
                        } catch (e: Throwable) {
                            lastError = describeFailure(e)
                            stopTunnelQuietly()
                            dropBackend()
                            // Wait longer when the VPN service binding is still settling.
                            delay(
                                when {
                                    isAcquireServiceFailure(e) -> RETRY_SETTLE_MS * attempt
                                    isNativeLinkFailure(e) -> RETRY_SETTLE_MS * attempt
                                    else -> POST_STOP_SETTLE_MS
                                }
                            )
                            if (attempt == MAX_START_ATTEMPTS) throw e
                        }
                    }

                    val (ok, message) = result
                        ?: (false to "WireGuard startup failed. Check the profile and try again.")
                    withContext(Dispatchers.Main) { callback(message, ok) }
                } catch (e: Throwable) {
                    lastError = describeFailure(e)
                    runCatching { stopTunnelQuietly() }
                    dropBackend()

                    val root = generateSequence(e) { it.cause }.last()
                    val message = when {
                        e is SecurityException ->
                            "Android VPN permission is required."
                        isNativeLinkFailure(e) || e is UnsatisfiedLinkError || root is UnsatisfiedLinkError ->
                            "WireGuard native library error. Force-stop the app once, then try again."
                        isAcquireServiceFailure(e) ->
                            "WireGuard service was busy. Try connecting again in a moment."
                        else ->
                            "WireGuard startup failed (${lastError.take(180)}). Check the profile and try again."
                    }
                    withContext(Dispatchers.Main) { callback(message, false) }
                }
            }
        }
    }

    /**
     * Disconnect. Must never kill the process.
     * Only TunnelBackend.stop — never Context.stopService(VpnService).
     */
    fun stop(callback: (String, Boolean) -> Unit) {
        TirexNotifier.stopUpdates()

        scope.launch {
            operationMutex.withLock {
                try {
                    stopTunnelQuietly()
                    delay(POST_STOP_SETTLE_MS)
                } catch (t: Throwable) {
                    lastError = "stop: " + describeFailure(t)
                } finally {
                    dropBackend()
                    withContext(Dispatchers.Main) {
                        callback("VPN disconnected.", false)
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------- instant connect helpers

    private val ipv4Regex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val endpointLine = Regex("(?im)^([ \\t]*Endpoint[ \\t]*=[ \\t]*)([^:\\s,\\[\\]]+):(\\d+)[ \\t]*$")

    /** A peer without a keepalive loses its NAT mapping on weak links; 25 s is what the official apps recommend. */
    private fun withKeepalive(raw: String): String {
        if (raw.contains("PersistentKeepalive", ignoreCase = true)) return raw
        return Regex("(?im)^[ \\t]*\\[Peer][ \\t]*$").replace(raw) { "[Peer]\nPersistentKeepalive = 25" }
    }

    /**
     * Turns the Endpoint host name into an IPv4 address BEFORE the tunnel starts (system DNS, then DoH over plain IPs,
     * then the last good answer), so a slow or filtered DNS cannot stall or break the connection.
     */
    private suspend fun pinEndpoints(app: Context, raw: String): String = withContext(Dispatchers.IO) {
        val prefs = app.getSharedPreferences("wg_dns_cache", Context.MODE_PRIVATE)
        var out = raw
        for (m in endpointLine.findAll(raw).toList()) {
            val host = m.groupValues[2]
            if (ipv4Regex.matches(host)) continue
            val ip = resolveHost(host, prefs) ?: continue
            out = out.replace(m.value, m.groupValues[1] + ip + ":" + m.groupValues[3])
        }
        out
    }

    private suspend fun resolveHost(host: String, prefs: android.content.SharedPreferences): String? {
        val key = "h_" + host.lowercase().hashCode()
        val fresh = withTimeoutOrNull(3_500L) {
            withContext(Dispatchers.IO) {
                runCatching {
                    InetAddress.getAllByName(host).filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress
                }.getOrNull()
            }
        } ?: withTimeoutOrNull(6_000L) {
            withContext(Dispatchers.IO) {
                listOf(
                    "https://1.1.1.1/dns-query?name=%s&type=A",
                    "https://8.8.8.8/resolve?name=%s&type=A"
                ).firstNotNullOfOrNull { tpl -> dohLookup(String.format(tpl, java.net.URLEncoder.encode(host, "UTF-8"))) }
            }
        }
        if (fresh != null) {
            prefs.edit().putString(key, fresh).apply()
            return fresh
        }
        return prefs.getString(key, null)
    }

    private fun dohLookup(url: String): String? = runCatching {
        val c = URL(url).openConnection() as HttpsURLConnection
        c.connectTimeout = 3_000
        c.readTimeout = 3_000
        c.setRequestProperty("accept", "application/dns-json")
        try {
            val body = c.inputStream.bufferedReader().use { it.readText() }
            val answers = JSONObject(body).optJSONArray("Answer") ?: return@runCatching null
            for (i in 0 until answers.length()) {
                val a = answers.getJSONObject(i)
                val data = a.optString("data")
                if (a.optInt("type") == 1 && ipv4Regex.matches(data)) return@runCatching data
            }
            null
        } finally {
            c.disconnect()
        }
    }.getOrNull()

    private fun wireGuardDnsIp(value: String): String? {
        val clean = value.trim()
        val host = when {
            clean.startsWith("[") ->
                clean.substringAfter("[").substringBefore("]")
            clean.count { it == ':' } == 1 &&
                clean.substringAfter(":").toIntOrNull() != null ->
                clean.substringBefore(":")
            else -> clean
        }
        val ipv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(host) &&
            host.split('.').all { it.toIntOrNull() in 0..255 }
        val ipv6 = host.contains(':') && Regex("^[0-9a-fA-F:]+$").matches(host)
        return if (ipv4 || ipv6) host else null
    }

    private fun applyProfileDns(raw: String, dns: List<String>): String {
        val line = "DNS = ${dns.joinToString(", ")}"
        val pattern = Regex("(?im)^\\s*DNS\\s*=.*$")
        if (pattern.containsMatchIn(raw)) return pattern.replaceFirst(raw, line)
        val header = Regex("(?im)^\\s*\\[Interface]\\s*$")
        return if (header.containsMatchIn(raw)) {
            header.replaceFirst(raw, "[Interface]\n$line")
        } else raw
    }

    private fun buildConfig(raw: String, amnezia: Boolean): Config {
        require(raw.isNotBlank()) { "Configuration is empty" }
        if (!amnezia) {
            return Config.parseQuickString(raw).also { runCatching { it.validate() } }
        }
        val clean = ConfigSanitizer.sanitizeAmnezia(raw).text
        return try {
            AmneziaConfigNormalizer
                .ensureAmneziaCompatibility(Config.parseQuickString(clean))
                .also { it.validate() }
        } catch (e: Throwable) {
            if (e.message.orEmpty().contains("INVALID_SIGNATURE_FORMAT", ignoreCase = true)) {
                Config.parseQuickString(clean).also { it.validate() }
            } else throw e
        }
    }
}
