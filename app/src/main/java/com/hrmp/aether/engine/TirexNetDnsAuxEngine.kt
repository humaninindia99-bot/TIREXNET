package com.tirexnet.app.engine

import android.content.Context
import tirexnet.dns.TirexNetDnsEngine

/**
 * Runs the built-in TIREXNET DNS engine (tirexnet:// configs) as a loopback
 * SOCKS5 proxy; Xray's TUN outbound bridges to it, exactly like CottenDNS.
 * The app package is excluded from its own VPN, so the engine's resolver
 * queries never loop back into the TUN interface.
 */
object TirexNetDnsAuxEngine {
    const val SOCKS_PORT: Int = 18081

    @Volatile private var engine: TirexNetDnsEngine? = null

    @Synchronized
    fun start(context: Context, rawProfile: String): String? {
        if (engine?.isConnected == true) return null
        stop()
        return try {
            val created = TirexNetDnsEngine(rawProfile.trim())
            created.startSocks(SOCKS_PORT)
            engine = created
            null
        } catch (e: IllegalArgumentException) {
            stop()
            "TIREXNET DNS config is invalid. Check the tirexnet:// link."
        } catch (_: Throwable) {
            stop()
            "TIREXNET DNS could not connect. Check the tunnel domain and resolvers."
        }
    }

    /** Truthful engine status for the settings/status UI, or null when idle. */
    fun status(): TirexNetDnsEngine.EngineStatus? = engine?.status()

    /** Hijack-aware resolver scan for a profile (does not connect). */
    fun scan(rawProfile: String): List<TirexNetDnsEngine.ScanResult> =
        TirexNetDnsEngine(rawProfile.trim()).use { it.scanResolvers() }

    @Synchronized
    fun stop() {
        val current = engine
        engine = null
        runCatching { current?.stop() }
    }
}
