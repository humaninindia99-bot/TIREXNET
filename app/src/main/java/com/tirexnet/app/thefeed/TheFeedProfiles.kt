package com.tirexnet.app.thefeed

import java.security.MessageDigest
import java.util.Base64

/**
 * Built-in starter profiles, mirroring upstream TheFeed's public default
 * configs (internal/web/defaultconfigs.go, MIT, Copyright (c) 2026 Sarto):
 * the same nicknames, domains/keys (kept base64-encoded like upstream so
 * plain values are not indexed by code search), pinned server keys and the
 * shared resolver preset. Each profile is read through its own preset
 * resolvers; the user's active config is never replaced by these.
 */
object TheFeedDefaultProfiles {

    private fun b64(s: String): String =
        runCatching { String(Base64.getDecoder().decode(s), Charsets.UTF_8) }.getOrDefault("")

    /** Shared resolver preset for the built-in profiles (upstream list). */
    val RESOLVERS: List<String> = listOf(
        "1.1.1.1:53", "185.109.61.27:53", "78.111.11.12:53", "217.66.203.211:53",
        "8.8.8.8:53", "78.111.11.11:53", "46.100.55.232:53", "178.252.178.205:53",
        "185.208.76.103:53", "85.185.1.10:53", "62.60.197.83:53", "80.191.202.15:53",
        "77.238.123.238:53", "193.186.32.32:53", "185.125.244.3:53", "5.22.203.102:53",
        "78.38.0.82:53", "78.157.41.60:53", "217.144.107.162:53", "185.208.76.106:53",
        "89.46.61.219:53", "81.91.139.18:53", "178.131.180.73:53", "109.125.136.149:53",
        "31.25.134.99:53", "78.38.26.132:53", "109.125.169.20:53", "185.137.25.210:53",
        "78.38.26.124:53", "78.38.26.135:53", "89.144.166.195:53", "217.219.34.66:53",
        "89.144.189.135:53", "10.104.204.79:53", "94.182.17.205:53", "93.118.128.38:53",
        "80.191.60.36:53", "10.104.204.183:53", "188.75.65.221:53", "185.42.225.197:53",
        "91.92.187.10:53", "37.255.206.180:53", "2.187.33.174:53", "80.210.58.59:53",
        "78.39.80.9:53", "81.16.121.93:53", "5.160.1.42:53", "5.190.8.113:53",
        "82.99.230.170:53", "2.181.234.140:53", "91.106.67.85:53", "93.118.125.5:53",
        "5.202.171.82:53", "94.182.192.170:53", "217.218.127.127:53", "93.118.164.193:53",
        "80.210.47.149:53", "94.183.127.163:53", "94.183.24.50:53", "93.118.148.214:53",
        "5.202.37.55:53", "109.125.140.186:53", "78.39.117.48:53", "2.180.6.146:53",
        "2.187.249.178:53", "78.38.26.130:53", "217.219.196.226:53", "46.100.49.96:53",
        "81.163.0.138:53", "92.246.144.205:53", "10.104.209.71:53", "109.230.72.243:53",
        "84.241.3.105:53", "81.16.112.6:53", "5.202.97.22:53", "2.186.118.255:53",
        "185.129.236.194:53", "194.147.167.221:53", "185.117.139.84:53", "94.183.28.24:53",
        "80.210.40.54:53", "109.230.78.13:53", "91.92.190.84:53", "2.182.253.245:53",
        "217.218.155.155:53", "10.104.204.55:53", "10.104.204.63:53", "10.104.204.247:53",
        "87.107.9.173:53", "10.104.204.207:53", "10.104.209.247:53", "77.104.115.239:53",
        "185.14.161.36:53", "185.255.89.57:53", "109.230.79.12:53", "109.95.61.243:53",
        "176.65.240.86:53", "2.186.117.93:53", "82.99.247.45:53", "185.112.36.134:53",
        "93.118.123.9:53", "185.208.148.211:53", "185.231.181.206:53", "185.24.255.148:53",
        "185.24.255.80:53", "188.121.96.94:53", "185.112.149.118:53", "217.219.66.8:53",
        "10.104.33.246:53", "80.210.54.182:53", "94.182.17.206:53", "89.46.219.198:53",
        "91.222.196.8:53", "109.230.223.75:53", "37.191.79.105:53", "5.202.78.2:53",
        "109.109.32.10:53", "80.210.44.187:53", "78.157.52.10:53", "80.210.53.97:53",
        "109.109.32.125:53", "109.109.32.102:53", "109.109.32.110:53", "109.109.32.21:53",
        "2.180.31.174:53", "89.46.219.84:53", "93.115.122.89:53", "93.118.131.12:53",
        "217.219.120.82:53", "81.16.124.73:53", "37.202.186.29:53", "46.209.48.5:53",
        "31.47.32.34:53", "46.100.90.168:53", "194.53.122.168:53", "93.118.115.240:53",
        "194.53.122.139:53", "2.189.44.68:53", "2.189.44.98:53", "51.38.215.195:53",
        "2.189.44.92:53", "2.189.44.91:53", "2.189.44.90:53", "2.189.44.93:53",
        "2.189.44.94:53", "2.189.44.85:53", "2.189.44.82:53", "2.189.44.83:53",
        "2.189.44.86:53", "2.189.44.84:53", "2.188.21.138:53", "2.189.44.14:53",
        "194.61.120.143:53", "151.232.36.4:53", "162.158.209.131:53", "193.178.200.3:53",
        "2.144.6.75:53", "46.100.14.49:53", "94.184.10.132:53", "89.40.78.92:53",
        "2.144.198.247:53", "94.184.10.135:53", "5.236.104.215:53", "85.185.163.4:53",
        "185.208.183.29:53", "87.107.9.233:53", "87.107.9.170:53", "94.74.128.185:53",
        "10.104.204.215:53", "178.252.129.108:53", "31.7.78.205:53", "185.121.129.66:53",
        "80.75.14.102:53", "193.186.32.141:53", "185.224.179.176:53", "2.189.101.0:53",
        "46.100.132.34:53", "217.218.249.240:53", "217.219.141.170:53", "84.241.53.153:53",
        "78.157.42.100:53", "46.245.76.162:53", "185.88.178.196:53", "91.92.214.110:53",
        "185.53.142.174:53", "217.219.162.200:53", "31.214.169.244:53", "2.188.21.58:53",
        "2.188.21.70:53", "10.224.254.58:53", "185.128.82.2:53", "2.188.21.46:53",
        "5.160.125.234:53", "108.162.192.0:53", "156.146.33.97:53", "79.127.211.213:53",
        "78.38.77.2:53", "172.64.32.0:53", "2.188.21.62:53", "74.63.24.211:53",
        "173.245.58.0:53", "5.160.140.16:53", "74.80.77.245:53", "217.219.29.66:53",
        "5.56.132.97:53", "178.252.143.130:53", "207.211.215.145:53", "162.159.38.0:53",
        "2.188.21.146:53", "185.236.90.12:53", "74.63.24.205:53", "77.238.123.179:53",
        "79.127.170.12:53", "79.127.170.15:53", "149.102.250.14:53", "94.184.10.131:53",
        "2.189.44.66:53",
    )

    private data class Seed(
        val nickname: String, val domainB64: String, val keyB64: String,
        val serverKey: String, val extraDomainsB64: List<String>
    )

    private val SEEDS = listOf(
        Seed("اخبار و تحلیل", "bndzLnRoZWZlZWQud2Vic2l0ZQ==", "c2FydG8=",
            "bsxz20Z9FWr1h24ATWHoo9cKwfphLpgLoJDhr-KT_f8",
            listOf("bndzLnRoZWZlZWQuYXNpYQ==", "d3MxLmZlZWR0aGVmZWVkLnN0b3Jl", "d3MxLnRoZWZlZWQuYXNpYQ==", "bndzLmZlZWR0aGVmZWVkLnN0b3Jl", "d3MxLnRoZWZlZWQud2Vic2l0ZQ==")),
        Seed("فیلترشکن", "Y2ZnLnRoZWZlZWQud2Vic2l0ZQ==", "c2FydG8=",
            "z9gH9ZobPhMZFhB7n3aAX3Xvp3J4FZSeHn54DWQPFhE",
            listOf("Y2YyLnRoZWZlZWQud2Vic2l0ZQ==", "Y2ZnLnRoZWZlZWQuYXNpYQ==", "Y2YyLnRoZWZlZWQuYXNpYQ==", "Y2ZnLmZlZWR0aGVmZWVkLnN0b3Jl", "Y2cyLmZlZWR0aGVmZWVkLnN0b3Jl")),
        Seed("توییتر", "dC5oYXBweWxldHMud2lu", "SXJhbmVBemFk",
            "P13ug6RkRVySwdPJY-ba3JYms7HoeWj49YkTLgANG8w",
            listOf()),
        Seed("پیامرسان | messenger", "Y2h0LnNhcnRvLnNicw==", "c2FydG8=",
            "nifmrv8q9YC5iKQl-dc2wnsymscLbqpykNaIdh2PGMI",
            listOf("Y2h0LnNhcnRvLndlYnNpdGU=")),
        Seed("پروکسی تلگرام | telegram proxy", "dGxnLmZlZWRwcnguc3BhY2U=", "c2FydG8=",
            "YDruZYhR_EtIhTmlUwXSVzWNhLNsOnOrtFaHkfoOjUo",
            listOf()),
    )

    /** The built-in profiles as configs, each carrying the preset resolvers. */
    fun configs(): List<TheFeedConfig> = SEEDS.mapNotNull { seed ->
        val domain = b64(seed.domainB64)
        val key = b64(seed.keyB64)
        if (domain.isBlank() || key.isBlank()) null else TheFeedConfig(
            scheme = "thefeed",
            domain = domain,
            key = key,
            nickname = seed.nickname,
            serverKey = seed.serverKey,
            extraDomains = seed.extraDomainsB64.map { b64(it) }.filter { it.isNotBlank() },
            resolvers = RESOLVERS
        )
    }
}

/**
 * One enabled profile's feed state: its own metadata, or its own error.
 * [isActive] marks the primary profile (chat/telegram/admin read it);
 * every profile in the feed is enabled — disabled/deleted profiles never
 * reach this list. Scan fields describe the resolver scan that ran
 * before this profile was read (-1 = not scanned in this pass).
 */
data class TfProfileFeed(
    val config: TheFeedConfig,
    val isActive: Boolean,
    val metadata: TfMetadata? = null,
    val error: String = "",
    val fromCacheAt: Long = 0L,
    val scanHealthy: Int = -1,
    val scanProbed: Int = -1,
    val scanTotal: Int = -1
) {
    val channelCount: Int get() = metadata?.channels?.size ?: 0
}

/** A channel plus the profile/config it must be opened through. */
data class TfMergedChannel(
    val config: TheFeedConfig,
    val isActive: Boolean,
    val info: TfChannelInfo
) {
    val originLabel: String get() = "${config.displayName} • ${config.domain}"
}

/**
 * Multi-profile feed merge over the ENABLED profiles only (see
 * [TheFeedProfileCatalog]): the primary config first, then the other
 * enabled profiles. A profile that fails to load keeps its own error and
 * never drops the others; duplicate channels (same name, any case) are
 * shown once, opened through the first profile that carries them.
 */
object TheFeedMerge {

    /** Active config first, then defaults that are not the same server. */
    fun profiles(
        active: TheFeedConfig?,
        defaults: List<TheFeedConfig>
    ): List<Pair<TheFeedConfig, Boolean>> {
        val out = ArrayList<Pair<TheFeedConfig, Boolean>>()
        val seen = HashSet<String>()
        if (active != null) {
            out.add(active to true)
            seen.add(identity(active))
        }
        for (cfg in defaults) {
            if (seen.add(identity(cfg))) out.add(cfg to false)
        }
        return out
    }

    private fun identity(cfg: TheFeedConfig): String =
        cfg.domain.lowercase() + "|" + cfg.key

    fun merge(feeds: List<TfProfileFeed>): List<TfMergedChannel> {
        val seen = HashSet<String>()
        val out = ArrayList<TfMergedChannel>()
        for (feed in feeds) {
            val meta = feed.metadata ?: continue
            for (ch in meta.channels) {
                if (seen.add(ch.name.lowercase())) {
                    out.add(TfMergedChannel(feed.config, feed.isActive, ch))
                }
            }
        }
        return out
    }

    /** Channels read across all profiles before de-duplication. */
    fun totalChannels(feeds: List<TfProfileFeed>): Int =
        feeds.sumOf { it.channelCount }
}

/**
 * Managed profile catalog: user-installed configs plus the built-in
 * defaults, each individually enabled/disabled and deletable.
 *
 * Rules (explicit product behaviour):
 * - Built-in defaults are DISABLED until the user enables them; they are
 *   never all connected by default, including for existing users after
 *   the update that introduced profile management.
 * - A config the user installs is enabled on install.
 * - Deleting any profile (default included) records a tombstone id, so
 *   it does not come back on restart. Explicitly re-installing the same
 *   config is the only way back, and that clears the tombstone.
 * - Only enabled profiles sync / bring channels.
 * Identity is a SHA-256 of domain+key, so tombstones and the enabled set
 * never store a config key in plain text.
 */
data class TfManagedProfile(
    val config: TheFeedConfig,
    val isDefault: Boolean,
    val enabled: Boolean,
    val isPrimary: Boolean
) {
    val id: String get() = TheFeedProfileCatalog.idOf(config)
}

object TheFeedProfileCatalog {

    fun idOf(cfg: TheFeedConfig): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("${cfg.domain.lowercase()}\u0000${cfg.key}".toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }

    /**
     * Installed profiles first (install order), then defaults that are
     * not the same server as an installed config. Deleted ids (either
     * kind) are excluded entirely; [enabledIds] alone decides enabled —
     * a default absent from it stays disabled.
     */
    fun build(
        installed: List<TheFeedConfig>,
        defaults: List<TheFeedConfig>,
        enabledIds: Set<String>,
        deletedIds: Set<String>,
        primaryId: String?
    ): List<TfManagedProfile> {
        val out = ArrayList<TfManagedProfile>()
        val seen = HashSet<String>()
        for (cfg in installed) {
            val id = idOf(cfg)
            if (id in deletedIds || !seen.add(id)) continue
            out.add(TfManagedProfile(cfg, isDefault = false,
                enabled = id in enabledIds, isPrimary = id == primaryId && id in enabledIds))
        }
        for (cfg in defaults) {
            val id = idOf(cfg)
            if (id in deletedIds || !seen.add(id)) continue
            out.add(TfManagedProfile(cfg, isDefault = true,
                enabled = id in enabledIds, isPrimary = id == primaryId && id in enabledIds))
        }
        return out
    }

    /** The only profiles allowed to sync / bring channels. */
    fun enabled(profiles: List<TfManagedProfile>): List<TfManagedProfile> =
        profiles.filter { it.enabled }
}

/** Last resolver scan of one profile, persisted so the result stays visible. */
data class TfPersistedScan(
    val healthy: List<String>,
    val probed: List<String>,
    val total: Int,
    val atMs: Long
) {
    val healthyCount: Int get() = healthy.size
    val probedCount: Int get() = probed.size
}

/** Resolvers of one config, grouped under that config's name. */
data class TfResolverGroup(
    val profile: TfManagedProfile,
    val resolvers: List<String>,
    /** true = the config's own r= list; false = the shared bank. */
    val fromConfig: Boolean
) {
    val title: String get() = profile.config.displayName
}

object TheFeedResolverGroups {

    /**
     * One group per managed profile (enabled or not, so the user sees
     * what each config carries), in catalog order. A config with its own
     * r= resolvers groups those; a config without groups the shared bank
     * it would actually use, labelled as such by [TfResolverGroup.fromConfig].
     */
    fun build(
        profiles: List<TfManagedProfile>,
        sharedBank: List<String>
    ): List<TfResolverGroup> = profiles.map { profile ->
        val own = profile.config.resolvers
        // Normalized (host:port) so rows line up with scan results/stats.
        if (own.isNotEmpty()) TfResolverGroup(
            profile, own.map { TheFeedDnsClient.normalizeResolver(it) }.distinct(), fromConfig = true)
        else TfResolverGroup(
            profile, sharedBank.map { TheFeedDnsClient.normalizeResolver(it) }.distinct(), fromConfig = false)
    }

    /**
     * Display order inside a group: healthy first (best score first),
     * then not-yet-tested, then scanned-and-dead. [scan] may be null
     * before the first scan; then everything is untested.
     */
    fun sortedForDisplay(
        resolvers: List<String>,
        scan: TfPersistedScan?,
        scoreOf: (String) -> Double
    ): List<String> {
        val healthy = scan?.healthy?.map { TheFeedDnsClient.normalizeResolver(it) }?.toSet().orEmpty()
        val probed = scan?.probed?.map { TheFeedDnsClient.normalizeResolver(it) }?.toSet().orEmpty()
        fun rank(addr: String): Int {
            val normalized = TheFeedDnsClient.normalizeResolver(addr)
            return when {
                normalized in healthy -> 0
                normalized !in probed -> 1
                else -> 2
            }
        }
        return resolvers.sortedWith(
            compareBy<String> { rank(it) }
                .thenByDescending { scoreOf(TheFeedDnsClient.normalizeResolver(it)) }
        )
    }
}

/**
 * Light resolver scan policy, sized for weak phones (Galaxy M10 class):
 * a small fixed pool, a short per-probe timeout, batch-by-batch probing
 * that stops once enough healthy resolvers are known, and a hard cap on
 * how many resolvers one automatic scan touches. Only resolvers proven
 * healthy by the scan are used afterwards; unscanned ones are not used
 * either. A full scan (every resolver) remains available on demand.
 */
object TfResolverScanPolicy {
    const val MAX_CONCURRENCY = 3
    const val BATCH_SIZE = 12
    const val TARGET_HEALTHY = 12
    const val MAX_PROBED = 96
    const val TIMEOUT_MS = 1800

    /** Effective probe timeout: never above the light cap. */
    fun timeoutMs(settingsTimeoutMs: Int): Int =
        settingsTimeoutMs.coerceIn(500, TIMEOUT_MS)

    /**
     * Probe order: resolvers that connected before first (best score
     * first), then never-tried ones in list order, then only-failed ones.
     * This finds healthy resolvers early so the scan can stop sooner.
     */
    fun order(
        candidates: List<String>,
        stats: Map<String, TfResolverStat>
    ): List<String> {
        fun rank(addr: String): Int {
            val stat = stats[addr] ?: return 1
            return when {
                stat.success > 0 -> 0
                stat.failure == 0L -> 1
                else -> 2
            }
        }
        return candidates.withIndex()
            .sortedWith(
                compareBy<IndexedValue<String>> { rank(it.value) }
                    .thenByDescending { stats[it.value]?.score() ?: 0.0 }
                    .thenBy { it.index }
            )
            .map { it.value }
    }

    /** Keep probing (automatic scan) while healthy are still needed. */
    fun shouldContinue(probed: Int, healthy: Int, total: Int, fullScan: Boolean): Boolean {
        if (probed >= total) return false
        if (fullScan) return true
        return healthy < TARGET_HEALTHY && probed < MAX_PROBED
    }
}
