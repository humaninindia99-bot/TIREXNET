package com.tirexnet.app.thefeed

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * TirexNet "Telegram" (TheFeed) core — original implementation.
 *
 * Experience inspired by TheFeed (https://github.com/sartoopjj/thefeed),
 * MIT License, Copyright (c) 2026 Sarto. No upstream code is copied; the
 * thefeed:// import-URI format is implemented from its public description
 * (thefeed://<domain>/<key>?n=&sk=&d=&r=, resolvers last) so configs from
 * TheFeed servers import here, and TirexNet's own tirexnet://feed/... form
 * additionally carries c= (chat domains), m= (MTProto domains) and api=
 * (HTTP API base). Unknown query parameters are preserved verbatim.
 *
 * A config feed is read over DNS TXT through the config's own resolvers
 * (TheFeedDnsClient) — never through a silent HTTP/t.me fallback. The
 * TirexNet Feed HTTP API remains only for the separately-labelled Mirror
 * (public HTTPS preview) and the existing encrypted chat mailbox.
 */
data class TheFeedConfig(
    val scheme: String,                 // "thefeed" or "tirexnet-feed"
    val domain: String,
    val key: String,
    val nickname: String,
    val serverKey: String = "",
    val extraDomains: List<String> = emptyList(),
    val chatDomains: List<String> = emptyList(),
    val mtprotoDomains: List<String> = emptyList(),
    val apiBase: String = "",
    val resolvers: List<String> = emptyList(),
    val extraParams: Map<String, String> = emptyMap()
) {
    val displayName: String get() = nickname.ifBlank { domain }
    /** "none" | "ok" (32-byte ed25519 key) | "invalid" */
    val serverKeyState: String
        get() {
            if (serverKey.isBlank()) return "none"
            return try {
                val raw = Base64.getUrlDecoder().decode(serverKey.padEnd((serverKey.length + 3) / 4 * 4, '='))
                if (raw.size == 32) "ok" else "invalid"
            } catch (_: Throwable) { "invalid" }
        }

    fun build(): String {
        val params = ArrayList<Pair<String, String>>()
        if (nickname.isNotBlank() && nickname != domain) params.add("n" to nickname.take(32))
        if (serverKey.isNotBlank()) params.add("sk" to serverKey)
        if (extraDomains.isNotEmpty()) params.add("d" to extraDomains.joinToString(","))
        if (chatDomains.isNotEmpty()) params.add("c" to chatDomains.joinToString(","))
        if (mtprotoDomains.isNotEmpty()) params.add("m" to mtprotoDomains.joinToString(","))
        if (apiBase.isNotBlank()) params.add("api" to apiBase)
        for ((k, v) in extraParams) params.add(k to v)
        // Resolvers last: a truncated URI only loses trailing resolvers.
        params.add("r" to resolvers.joinToString(",") { it.removeSuffix(":53") })
        val prefix = if (scheme == "tirexnet-feed") "tirexnet://feed/" else "thefeed://"
        val query = params.joinToString("&") { "${enc(it.first)}=${enc(it.second)}" }
        return prefix + enc(domain) + "/" + enc(key) + "?" + query
    }

    companion object {
        fun isTheFeed(raw: String): Boolean {
            val s = raw.trim().lowercase()
            return s.startsWith("thefeed://") || s.startsWith("tirexnet://feed/") ||
                s.startsWith("tirexnet-feed://")
        }

        fun parse(rawValue: String): TheFeedConfig? {
            val raw = rawValue.trim()
            val scheme: String
            val body: String
            when {
                raw.startsWith("thefeed://", true) -> { scheme = "thefeed"; body = raw.substring(10) }
                raw.startsWith("tirexnet://feed/", true) -> { scheme = "tirexnet-feed"; body = raw.substring(16) }
                raw.startsWith("tirexnet-feed://", true) -> { scheme = "tirexnet-feed"; body = raw.substring(16) }
                else -> return null
            }
            val noFragment = body.substringBefore('#')
            val path = noFragment.substringBefore('?')
            val query = noFragment.substringAfter('?', "")
            val parts = path.split("/")
            val domain = dec(parts.getOrNull(0).orEmpty()).trim().lowercase().trimEnd('.')
            val key = dec(parts.getOrNull(1).orEmpty())
            if (domain.isBlank() || !domain.contains('.') || key.isBlank()) return null
            val known = setOf("n", "sk", "d", "c", "m", "api", "r")
            val params = LinkedHashMap<String, String>()
            val extra = LinkedHashMap<String, String>()
            if (query.isNotBlank()) {
                for (pair in query.split("&")) {
                    if (pair.isBlank()) continue
                    val k = dec(pair.substringBefore('='))
                    val v = dec(pair.substringAfter('=', ""))
                    if (k in known) params[k] = v else extra[k] = v
                }
            }
            fun list(name: String): List<String> =
                params[name].orEmpty().split(",").map { it.trim() }.filter { it.isNotEmpty() }
            return TheFeedConfig(
                scheme = scheme,
                domain = domain,
                key = key,
                nickname = params["n"].orEmpty().take(32).ifBlank { domain },
                serverKey = params["sk"].orEmpty().trim(),
                extraDomains = list("d").map { it.lowercase() },
                chatDomains = list("c").map { it.lowercase() },
                mtprotoDomains = list("m").map { it.lowercase() },
                apiBase = params["api"].orEmpty().trim().trimEnd('/'),
                resolvers = list("r"),
                extraParams = extra
            )
        }

        private fun enc(s: String): String =
            URLEncoder.encode(s, "UTF-8").replace("+", "%20").replace("%7E", "~")
        private fun dec(s: String): String =
            try { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") } catch (_: Throwable) { s }
    }
}

/** Local persistence for the Telegram section (same prefs file as the app). */
object TheFeedStore {
    const val DEFAULT_API_BASE = "http://116.203.60.242:2088"
    val SEED_RESOLVERS = listOf(
        "8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.4.4",
        "1.0.0.1", "94.140.14.14", "208.67.222.222", "8.26.56.26"
    )
    val SEED_CHANNELS = listOf("networkti", "thefeedconfig")

    private fun prefs(ctx: Context) = ctx.getSharedPreferences("tirexnet", Context.MODE_PRIVATE)

    fun apiBase(ctx: Context): String =
        prefs(ctx).getString("thefeed_api_base", "")?.trim()?.trimEnd('/')?.ifBlank { DEFAULT_API_BASE }
            ?: DEFAULT_API_BASE

    fun setApiBase(ctx: Context, value: String) {
        prefs(ctx).edit().putString("thefeed_api_base", value.trim().trimEnd('/')).apply()
    }

    fun activeConfigRaw(ctx: Context): String = prefs(ctx).getString("thefeed_active_config", "") ?: ""
    fun activeConfig(ctx: Context): TheFeedConfig? = TheFeedConfig.parse(activeConfigRaw(ctx))

    /**
     * Install a config the user explicitly gave us (Settings import,
     * manual build, deep link, profile-list connect): it is stored in
     * the installed list, enabled, made primary, and any tombstone for
     * it is cleared. Config resolvers (r=) stay bound to the config:
     * they are NOT merged into the shared bank, so each config keeps
     * exactly its own resolver set like the upstream client.
     * Returns the parsed config, or null when [raw] is not a config.
     */
    fun installConfig(ctx: Context, raw: String): TheFeedConfig? {
        val cfg = TheFeedConfig.parse(raw) ?: return null
        migrateProfileManagement(ctx)
        val id = TheFeedProfileCatalog.idOf(cfg)
        val installed = installedRaws(ctx)
            .filter { TheFeedConfig.parse(it)?.let { c -> TheFeedProfileCatalog.idOf(c) } != id }
            .toMutableList()
        installed.add(raw.trim())
        val enabled = enabledIds(ctx).toMutableSet().apply { add(id) }
        val deleted = deletedIds(ctx).toMutableSet().apply { remove(id) }
        val e = prefs(ctx).edit()
            .putString("thefeed_installed_configs", JSONArray(installed).toString())
            .putString("thefeed_enabled_profiles", JSONArray(enabled.toList()).toString())
            .putString("thefeed_deleted_profiles", JSONArray(deleted.toList()).toString())
            .putString("thefeed_active_config", raw.trim())
        if (cfg.apiBase.isNotBlank()) e.putString("thefeed_api_base", cfg.apiBase)
        e.commit()
        return cfg
    }

    /** Legacy entry point: activating a config installs + enables it. */
    fun setActiveConfig(ctx: Context, raw: String) {
        if (installConfig(ctx, raw) == null) {
            // Not a parseable config: keep the old raw value behaviour so
            // nothing the user pasted is silently dropped.
            prefs(ctx).edit().putString("thefeed_active_config", raw.trim()).apply()
        }
    }

    // ---- profile management: installed + defaults, enable/disable/delete
    //
    // Migration (first run with management): the previously active
    // config — one the user explicitly installed — becomes an installed,
    // enabled profile. Built-in defaults start DISABLED even for
    // existing users: they must not all stay connected after the update;
    // the user enables the ones they want. Mutations commit() so an
    // enable/disable/delete survives an immediate restart/kill.

    private fun stringList(ctx: Context, key: String): List<String> {
        val saved = prefs(ctx).getString(key, null) ?: return emptyList()
        val out = ArrayList<String>()
        runCatching {
            val arr = JSONArray(saved)
            for (i in 0 until arr.length()) arr.optString(i).takeIf { it.isNotBlank() }
                ?.let { out.add(it) }
        }
        return out
    }

    private fun installedRaws(ctx: Context): List<String> =
        stringList(ctx, "thefeed_installed_configs")

    private fun enabledIds(ctx: Context): Set<String> =
        stringList(ctx, "thefeed_enabled_profiles").toSet()

    private fun deletedIds(ctx: Context): Set<String> =
        stringList(ctx, "thefeed_deleted_profiles").toSet()

    private fun migrateProfileManagement(ctx: Context) {
        val p = prefs(ctx)
        if (p.contains("thefeed_profile_mgmt_v1")) return
        val legacyRaw = p.getString("thefeed_active_config", "") ?: ""
        val legacy = TheFeedConfig.parse(legacyRaw)
        val installed = if (legacy != null) listOf(legacyRaw.trim()) else emptyList()
        val enabled = if (legacy != null)
            listOf(TheFeedProfileCatalog.idOf(legacy)) else emptyList()
        p.edit()
            .putBoolean("thefeed_profile_mgmt_v1", true)
            .putString("thefeed_installed_configs", JSONArray(installed).toString())
            .putString("thefeed_enabled_profiles", JSONArray(enabled).toString())
            .putString("thefeed_deleted_profiles", JSONArray(emptyList<String>()).toString())
            .commit()
    }

    /** Every managed profile: installed first, then surviving defaults. */
    fun profiles(ctx: Context): List<TfManagedProfile> {
        migrateProfileManagement(ctx)
        val installed = installedRaws(ctx).mapNotNull { TheFeedConfig.parse(it) }
        val primaryId = activeConfig(ctx)?.let { TheFeedProfileCatalog.idOf(it) }
        return TheFeedProfileCatalog.build(
            installed, TheFeedDefaultProfiles.configs(),
            enabledIds(ctx), deletedIds(ctx), primaryId
        )
    }

    /** Only these sync / bring channels. */
    fun enabledProfiles(ctx: Context): List<TfManagedProfile> =
        TheFeedProfileCatalog.enabled(profiles(ctx))

    /** Raw form of a profile (installed raw when kept, else rebuilt). */
    fun rawOf(ctx: Context, profile: TfManagedProfile): String {
        val kept = installedRaws(ctx).firstOrNull {
            TheFeedConfig.parse(it)?.let { c -> TheFeedProfileCatalog.idOf(c) } == profile.id
        }
        return kept ?: profile.config.build()
    }

    /**
     * Enable/disable one profile, persistently. Enabling when no enabled
     * primary exists makes it primary; disabling the primary promotes
     * the next enabled profile (or clears the primary when none remain),
     * so chat/telegram/admin never point at a disabled config.
     */
    fun setProfileEnabled(ctx: Context, profileId: String, enabled: Boolean) {
        migrateProfileManagement(ctx)
        val before = profiles(ctx)
        val target = before.firstOrNull { it.id == profileId } ?: return
        val ids = enabledIds(ctx).toMutableSet()
        if (enabled) ids.add(profileId) else ids.remove(profileId)
        val e = prefs(ctx).edit()
            .putString("thefeed_enabled_profiles", JSONArray(ids.toList()).toString())
        val primary = before.firstOrNull { it.isPrimary }
        when {
            enabled && (primary == null || primary.id !in ids) ->
                e.putString("thefeed_active_config", rawOf(ctx, target))
            !enabled && primary?.id == profileId -> {
                val next = before.firstOrNull { it.id != profileId && it.id in ids }
                if (next != null) e.putString("thefeed_active_config", rawOf(ctx, next))
                else e.remove("thefeed_active_config")
            }
        }
        e.commit()
    }

    /** Make an enabled profile the primary (chat/telegram/admin) one. */
    fun setPrimaryProfile(ctx: Context, profileId: String) {
        val target = profiles(ctx).firstOrNull { it.id == profileId && it.enabled } ?: return
        val e = prefs(ctx).edit().putString("thefeed_active_config", rawOf(ctx, target))
        if (target.config.apiBase.isNotBlank()) {
            e.putString("thefeed_api_base", target.config.apiBase)
        }
        e.commit()
    }

    /**
     * Delete a profile for real, defaults included: the installed copy
     * (if any) is removed and a tombstone id is stored, so it does not
     * return on restart. Only explicitly re-installing the same config
     * brings it back. Its persisted scan result goes with it.
     */
    fun deleteProfile(ctx: Context, profileId: String) {
        migrateProfileManagement(ctx)
        val before = profiles(ctx)
        val target = before.firstOrNull { it.id == profileId } ?: return
        val installed = installedRaws(ctx).filter {
            TheFeedConfig.parse(it)?.let { c -> TheFeedProfileCatalog.idOf(c) } != profileId
        }
        val enabled = enabledIds(ctx).toMutableSet().apply { remove(profileId) }
        val deleted = deletedIds(ctx).toMutableSet().apply { add(profileId) }
        val e = prefs(ctx).edit()
            .putString("thefeed_installed_configs", JSONArray(installed).toString())
            .putString("thefeed_enabled_profiles", JSONArray(enabled.toList()).toString())
            .putString("thefeed_deleted_profiles", JSONArray(deleted.toList()).toString())
        if (target.isPrimary) {
            val next = before.firstOrNull { it.id != profileId && it.id in enabled }
            if (next != null) e.putString("thefeed_active_config", rawOf(ctx, next))
            else e.remove("thefeed_active_config")
        }
        // Drop its scan result in the same commit.
        val scans = scanResultsJson(ctx).apply { remove(profileId) }
        e.putString("thefeed_scan_results", scans.toString())
        e.commit()
    }

    // ---- last resolver scan per profile (visible result, survives restart)
    private fun scanResultsJson(ctx: Context): JSONObject {
        val saved = prefs(ctx).getString("thefeed_scan_results", "{}") ?: "{}"
        return runCatching { JSONObject(saved) }.getOrElse { JSONObject() }
    }

    fun scanResult(ctx: Context, profileId: String): TfPersistedScan? {
        val o = scanResultsJson(ctx).optJSONObject(profileId) ?: return null
        fun list(name: String): List<String> {
            val arr = o.optJSONArray(name) ?: return emptyList()
            return (0 until arr.length()).map { arr.optString(it) }.filter { it.isNotBlank() }
        }
        return TfPersistedScan(list("healthy"), list("probed"),
            o.optInt("total"), o.optLong("at"))
    }

    fun setScanResult(ctx: Context, profileId: String, scan: TfPersistedScan) {
        val scans = scanResultsJson(ctx)
        scans.put(profileId, JSONObject()
            .put("healthy", JSONArray(scan.healthy))
            .put("probed", JSONArray(scan.probed))
            .put("total", scan.total)
            .put("at", scan.atMs))
        prefs(ctx).edit().putString("thefeed_scan_results", scans.toString()).commit()
    }

    /**
     * Resolvers a config feed must use: the config's own r= list when it
     * has one, otherwise the shared bank. Returns (list, fromConfig).
     * There is deliberately no silent public-resolver fallback.
     */
    fun effectiveResolvers(ctx: Context, cfg: TheFeedConfig?): Pair<List<String>, Boolean> {
        if (cfg != null && cfg.resolvers.isNotEmpty()) return cfg.resolvers to true
        return resolvers(ctx) to false
    }

    // ---- client settings (upstream Settings > Connection / Media / Cache)
    fun clientSettings(ctx: Context): TfClientSettings {
        val p = prefs(ctx)
        return TfClientSettings(
            queryMode = if (p.getString("thefeed_query_mode", "single") == "double")
                TfQueryMode.MULTI_LABEL else TfQueryMode.SINGLE_LABEL,
            scatter = p.getInt("thefeed_scatter", 4).coerceIn(1, 16),
            rateLimitQps = p.getFloat("thefeed_rate_qps", 0f).toDouble(),
            timeoutMs = p.getInt("thefeed_timeout_ms", 10000).coerceIn(1000, 60000),
            cacheShare = p.getBoolean("thefeed_cache_share", false),
            mediaDnsRelay = p.getBoolean("thefeed_media_dns", true),
            mediaGitHubRelay = p.getBoolean("thefeed_media_github", false),
            cacheCapMb = p.getInt("thefeed_cache_cap_mb", 64).coerceIn(8, 1024)
        )
    }

    fun setClientSettings(ctx: Context, settings: TfClientSettings) {
        prefs(ctx).edit()
            .putString("thefeed_query_mode",
                if (settings.queryMode == TfQueryMode.MULTI_LABEL) "double" else "single")
            .putInt("thefeed_scatter", settings.scatter)
            .putFloat("thefeed_rate_qps", settings.rateLimitQps.toFloat())
            .putInt("thefeed_timeout_ms", settings.timeoutMs)
            .putBoolean("thefeed_cache_share", settings.cacheShare)
            .putBoolean("thefeed_media_dns", settings.mediaDnsRelay)
            .putBoolean("thefeed_media_github", settings.mediaGitHubRelay)
            .putInt("thefeed_cache_cap_mb", settings.cacheCapMb)
            .apply()
    }

    // ---- resolver scoreboard persistence (success/failure/latency)
    fun resolverStats(ctx: Context): Map<String, TfResolverStat> {
        val saved = prefs(ctx).getString("thefeed_resolver_stats", "{}") ?: "{}"
        val out = HashMap<String, TfResolverStat>()
        runCatching {
            val json = JSONObject(saved)
            for (key in json.keys()) {
                val o = json.optJSONObject(key) ?: continue
                out[key] = TfResolverStat(
                    o.optLong("s"), o.optLong("f"), o.optLong("ms")
                )
            }
        }
        return out
    }

    fun setResolverStats(ctx: Context, stats: Map<String, TfResolverStat>) {
        val json = JSONObject()
        for ((addr, stat) in stats) {
            json.put(addr, JSONObject()
                .put("s", stat.success).put("f", stat.failure).put("ms", stat.totalMs))
        }
        prefs(ctx).edit().putString("thefeed_resolver_stats", json.toString()).apply()
    }

    fun clearResolverStats(ctx: Context) {
        prefs(ctx).edit().remove("thefeed_resolver_stats").apply()
    }

    // ---- named resolver lists (upstream: bank + named lists)
    fun resolverLists(ctx: Context): Map<String, List<String>> {
        val saved = prefs(ctx).getString("thefeed_resolver_lists", "{}") ?: "{}"
        val out = LinkedHashMap<String, List<String>>()
        runCatching {
            val json = JSONObject(saved)
            for (key in json.keys()) {
                val arr = json.optJSONArray(key) ?: continue
                out[key] = (0 until arr.length()).map { arr.optString(it) }
                    .filter { it.isNotBlank() }
            }
        }
        return out
    }

    fun setResolverList(ctx: Context, name: String, list: List<String>?) {
        val lists = resolverLists(ctx).toMutableMap()
        if (list == null) lists.remove(name) else lists[name] = list.distinct()
        val json = JSONObject()
        for ((key, value) in lists) json.put(key, JSONArray(value))
        prefs(ctx).edit().putString("thefeed_resolver_lists", json.toString()).apply()
    }

    // ---- unread tracking per config domain + channel
    fun lastSeenMsgId(ctx: Context, domain: String, channel: String): Long =
        prefs(ctx).getLong("thefeed_seen_${domain}_$channel", 0L)

    fun setLastSeenMsgId(ctx: Context, domain: String, channel: String, id: Long) {
        if (id > lastSeenMsgId(ctx, domain, channel)) {
            prefs(ctx).edit().putLong("thefeed_seen_${domain}_$channel", id).apply()
        }
    }

    fun relayRepo(ctx: Context, domain: String): String =
        prefs(ctx).getString("thefeed_relay_repo_$domain", "") ?: ""

    fun setRelayRepo(ctx: Context, domain: String, repo: String) {
        prefs(ctx).edit().putString("thefeed_relay_repo_$domain", repo).apply()
    }

    fun resolvers(ctx: Context): List<String> {
        val saved = prefs(ctx).getString("thefeed_resolvers", "") ?: ""
        val list = saved.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        return if (list.isEmpty()) SEED_RESOLVERS else list
    }

    fun setResolvers(ctx: Context, list: List<String>) {
        prefs(ctx).edit().putString("thefeed_resolvers", list.distinct().joinToString(",")).apply()
    }

    fun channels(ctx: Context): List<String> {
        val saved = prefs(ctx).getString("thefeed_channels", null)
        if (saved == null) return SEED_CHANNELS
        return saved.split(",").map { it.trim().removePrefix("@") }.filter { it.isNotEmpty() }
    }

    fun setChannels(ctx: Context, list: List<String>) {
        prefs(ctx).edit().putString(
            "thefeed_channels",
            list.map { it.trim().removePrefix("@") }.filter { it.isNotEmpty() }.distinct().joinToString(",")
        ).apply()
    }

    fun mirrorChannels(ctx: Context): List<String> {
        val saved = prefs(ctx).getString("thefeed_mirror_channels", null)
        if (saved == null) return SEED_CHANNELS
        return saved.split(",").map { it.trim().removePrefix("@") }.filter { it.isNotEmpty() }
    }

    fun setMirrorChannels(ctx: Context, list: List<String>) {
        prefs(ctx).edit().putString(
            "thefeed_mirror_channels",
            list.map { it.trim().removePrefix("@") }.filter { it.isNotEmpty() }.distinct().joinToString(",")
        ).apply()
    }

    // ---- chat identity: recovery seed -> X25519 keypair; address = public key
    fun chatSeed(ctx: Context): ByteArray {
        val saved = prefs(ctx).getString("thefeed_chat_seed", "") ?: ""
        if (saved.isNotBlank()) {
            runCatching { return Base64.getUrlDecoder().decode(saved) }
        }
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        prefs(ctx).edit().putString(
            "thefeed_chat_seed",
            Base64.getUrlEncoder().withoutPadding().encodeToString(seed)
        ).apply()
        return seed
    }

    fun setChatSeed(ctx: Context, recoveryCode: String): Boolean {
        val raw = try {
            Base64.getUrlDecoder().decode(recoveryCode.trim().padEnd((recoveryCode.trim().length + 3) / 4 * 4, '='))
        } catch (_: Throwable) { return false }
        if (raw.size != 32) return false
        prefs(ctx).edit().putString(
            "thefeed_chat_seed",
            Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        ).apply()
        return true
    }

    fun recoveryCode(ctx: Context): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(chatSeed(ctx))

    fun chatAddress(ctx: Context): String = TheFeedCrypto.addressOf(chatSeed(ctx))

    fun contacts(ctx: Context): List<Pair<String, String>> {
        val saved = prefs(ctx).getString("thefeed_chat_contacts", "[]") ?: "[]"
        val out = ArrayList<Pair<String, String>>()
        runCatching {
            val arr = JSONArray(saved)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val addr = o.optString("address")
                if (addr.isNotBlank()) out.add(o.optString("name").ifBlank { addr.take(12) } to addr)
            }
        }
        return out
    }

    fun setContacts(ctx: Context, list: List<Pair<String, String>>) {
        val arr = JSONArray()
        for ((name, addr) in list) arr.put(JSONObject().put("name", name).put("address", addr))
        prefs(ctx).edit().putString("thefeed_chat_contacts", arr.toString()).apply()
    }

    /** Local chat history per contact address (plaintext stays on this device). */
    fun chatHistory(ctx: Context, address: String): JSONArray {
        val saved = prefs(ctx).getString("thefeed_chat_hist_$address", "[]") ?: "[]"
        return runCatching { JSONArray(saved) }.getOrElse { JSONArray() }
    }

    fun appendChat(ctx: Context, address: String, mine: Boolean, text: String, ts: Long, id: String) {
        val arr = chatHistory(ctx, address)
        for (i in 0 until arr.length()) {
            if (arr.optJSONObject(i)?.optString("id") == id) return
        }
        arr.put(JSONObject().put("id", id).put("mine", mine).put("text", text).put("ts", ts))
        prefs(ctx).edit().putString("thefeed_chat_hist_$address", arr.toString()).apply()
    }

    fun chatSince(ctx: Context): Long = prefs(ctx).getLong("thefeed_chat_since", 0L)
    fun setChatSince(ctx: Context, v: Long) {
        if (v > chatSince(ctx)) prefs(ctx).edit().putLong("thefeed_chat_since", v).apply()
    }

    fun savedNotes(ctx: Context): String = prefs(ctx).getString("thefeed_saved_notes", "") ?: ""
    fun setSavedNotes(ctx: Context, v: String) {
        prefs(ctx).edit().putString("thefeed_saved_notes", v).apply()
    }
}

/** X25519 (RFC 7748) + AES-256-GCM for end-to-end chat. Server sees only blobs. */
object TheFeedCrypto {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)

    private fun decodeLittleEndian(b: ByteArray): BigInteger {
        val rev = ByteArray(b.size)
        for (i in b.indices) rev[i] = b[b.size - 1 - i]
        return BigInteger(1, rev)
    }

    private fun encodeLittleEndian(v: BigInteger): ByteArray {
        val be = v.toByteArray()
        val out = ByteArray(32)
        var i = 0
        while (i < 32 && i < be.size) {
            out[i] = be[be.size - 1 - i]
            i++
        }
        return out
    }

    private fun clamp(seed: ByteArray): BigInteger {
        val k = seed.copyOf(32)
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()
        return decodeLittleEndian(k)
    }

    /** RFC 7748 Montgomery ladder. */
    fun x25519(seed: ByteArray, uBytes: ByteArray): ByteArray {
        val scalar = clamp(seed)
        val uMasked = uBytes.copyOf(32)
        uMasked[31] = (uMasked[31].toInt() and 127).toByte()
        val x1 = decodeLittleEndian(uMasked).mod(P)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        for (t in 254 downTo 0) {
            val bit = if (scalar.testBit(t)) 1 else 0
            swap = swap xor bit
            if (swap == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = bit
            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)
            val daPlusCb = da.add(cb).mod(P)
            val daMinusCb = da.subtract(cb).mod(P)
            x3 = daPlusCb.multiply(daPlusCb).mod(P)
            z3 = x1.multiply(daMinusCb.multiply(daMinusCb).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P)
        }
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        val result = x2.multiply(z2.modPow(P.subtract(BigInteger.valueOf(2)), P)).mod(P)
        return encodeLittleEndian(result)
    }

    fun publicKey(seed: ByteArray): ByteArray {
        val base = ByteArray(32); base[0] = 9
        return x25519(seed, base)
    }

    fun addressOf(seed: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(publicKey(seed))

    private fun sharedKey(seed: ByteArray, peerAddress: String): ByteArray {
        val peerPub = Base64.getUrlDecoder().decode(
            peerAddress.trim().padEnd((peerAddress.trim().length + 3) / 4 * 4, '=')
        )
        require(peerPub.size == 32) { "bad chat address" }
        val shared = x25519(seed, peerPub)
        require(shared.any { it.toInt() != 0 }) { "bad chat address" }
        return MessageDigest.getInstance("SHA-256")
            .digest("tirexnet-feed-chat-v1".toByteArray(StandardCharsets.UTF_8) + shared)
    }

    /** Returns base64(nonce || AES-GCM ciphertext). */
    fun encrypt(seed: ByteArray, peerAddress: String, plaintext: String): String {
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sharedKey(seed, peerAddress), "AES"), GCMParameterSpec(128, nonce))
        val ct = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))
        return Base64.getEncoder().encodeToString(nonce + ct)
    }

    fun decrypt(seed: ByteArray, peerAddress: String, blobB64: String): String {
        val blob = Base64.getDecoder().decode(blobB64)
        require(blob.size > 12) { "short message" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(sharedKey(seed, peerAddress), "AES"),
            GCMParameterSpec(128, blob.copyOfRange(0, 12))
        )
        return String(cipher.doFinal(blob.copyOfRange(12, blob.size)), StandardCharsets.UTF_8)
    }

    /** Short fingerprint both sides can compare out of band. */
    fun fingerprint(seed: ByteArray, peerAddress: String): String {
        val mine = addressOf(seed)
        val pair = listOf(mine, peerAddress.trim()).sorted().joinToString(":")
        val hash = MessageDigest.getInstance("SHA-256").digest(pair.toByteArray(StandardCharsets.UTF_8))
        return (0 until 4).joinToString(" ") { i ->
            "%02X%02X".format(hash[i * 2].toInt() and 0xFF, hash[i * 2 + 1].toInt() and 0xFF)
        }
    }
}

data class FeedPost(
    val id: Long, val channel: String, val text: String,
    val date: String, val views: String, val link: String,
    val media: List<Pair<String, String>>
)

data class FeedChannel(
    val username: String, val title: String, val description: String,
    val avatarUrl: String, val kind: String, val posts: List<FeedPost>,
    val postCount: Int, val lastPostDate: String
)

class TheFeedApiException(message: String) : Exception(message)

/** HTTP JSON client for the TirexNet Feed server contract (/api/v1/...). */
class TheFeedApi(private val ctx: Context) {
    private fun base(): String = TheFeedStore.apiBase(ctx)
    private fun feedKey(): String = TheFeedStore.activeConfig(ctx)?.key.orEmpty()

    private fun request(method: String, path: String, body: JSONObject? = null, keyed: Boolean = true): JSONObject {
        val conn = URL(base() + path).openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = 12000
        conn.readTimeout = 20000
        conn.setRequestProperty("Accept", "application/json")
        if (keyed && feedKey().isNotBlank()) conn.setRequestProperty("X-Feed-Key", feedKey())
        if (body != null) {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8")
            conn.outputStream.use { it.write(body.toString().toByteArray(StandardCharsets.UTF_8)) }
        }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.let {
            BufferedReader(InputStreamReader(it, StandardCharsets.UTF_8)).readText()
        }.orEmpty()
        conn.disconnect()
        val json = runCatching { JSONObject(text) }.getOrElse {
            throw TheFeedApiException("Server returned HTTP $code (not JSON). Check the API base in Settings.")
        }
        if (code !in 200..299) {
            throw TheFeedApiException(json.optString("error").ifBlank { "HTTP $code" })
        }
        return json
    }

    fun meta(): JSONObject = request("GET", "/api/v1/meta", keyed = false)
    fun telegramStatus(): JSONObject = request("GET", "/api/v1/telegram/status", keyed = false)
    fun settingsDefaults(): JSONObject = request("GET", "/api/v1/settings/defaults", keyed = false)

    fun feedChannels(): List<FeedChannel> {
        val json = request("GET", "/api/v1/feed/channels")
        val arr = json.optJSONArray("channels") ?: JSONArray()
        val out = ArrayList<FeedChannel>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out.add(parseChannel(o, withPosts = false))
        }
        return out
    }

    fun channelPosts(username: String, mirror: Boolean, limit: Int = 15): FeedChannel {
        val kind = if (mirror) "mirror" else "feed"
        val json = request("GET", "/api/v1/$kind/channels/${username.removePrefix("@")}/posts?limit=$limit")
        return parseChannel(json, withPosts = true)
    }

    private fun parseChannel(o: JSONObject, withPosts: Boolean): FeedChannel {
        val posts = ArrayList<FeedPost>()
        if (withPosts) {
            val arr = o.optJSONArray("posts") ?: JSONArray()
            for (i in 0 until arr.length()) {
                val p = arr.optJSONObject(i) ?: continue
                val media = ArrayList<Pair<String, String>>()
                val marr = p.optJSONArray("media") ?: JSONArray()
                for (j in 0 until marr.length()) {
                    val m = marr.optJSONObject(j) ?: continue
                    val url = m.optString("url")
                    if (url.isNotBlank()) media.add(m.optString("type", "photo") to url)
                }
                posts.add(
                    FeedPost(
                        id = p.optLong("id"),
                        channel = p.optString("channel"),
                        text = p.optString("text"),
                        date = p.optString("date"),
                        views = p.optString("views"),
                        link = p.optString("link"),
                        media = media
                    )
                )
            }
        }
        return FeedChannel(
            username = o.optString("username"),
            title = o.optString("title").ifBlank { o.optString("username") },
            description = o.optString("description"),
            avatarUrl = o.optString("avatar_url"),
            kind = o.optString("kind", "telegram_public"),
            posts = posts,
            postCount = o.optInt("post_count", posts.size),
            lastPostDate = o.optString("last_post_date")
        )
    }

    fun serverResolvers(): List<String> {
        val json = request("GET", "/api/v1/resolvers", keyed = false)
        val arr = json.optJSONArray("resolvers") ?: JSONArray()
        return (0 until arr.length()).map { arr.optString(it) }.filter { it.isNotBlank() }
    }

    /** Server-side probe; returns (resolver, ok, latencyMs?) sorted best first. */
    fun checkResolvers(entries: List<String>): List<Triple<String, Boolean, Long?>> {
        val body = JSONObject().put("resolvers", JSONArray(entries.take(50)))
        val json = request("POST", "/api/v1/resolvers/check", body, keyed = false)
        val arr = json.optJSONArray("results") ?: JSONArray()
        val out = ArrayList<Triple<String, Boolean, Long?>>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out.add(Triple(o.optString("resolver"), o.optBoolean("ok"),
                if (o.has("latency_ms") && !o.isNull("latency_ms")) o.optLong("latency_ms") else null))
        }
        return out
    }

    fun chatSend(from: String, to: String, ciphertextB64: String, id: String): JSONObject =
        request("POST", "/api/v1/chat/send",
            JSONObject().put("from", from).put("to", to).put("ciphertext_b64", ciphertextB64).put("id", id))

    fun chatInbox(address: String, since: Long): JSONArray {
        val json = request("GET", "/api/v1/chat/inbox?address=${URLEncoder.encode(address, "UTF-8")}&since=$since")
        return json.optJSONArray("messages") ?: JSONArray()
    }

    fun chatAck(address: String, ids: List<String>) {
        if (ids.isEmpty()) return
        request("POST", "/api/v1/chat/ack", JSONObject().put("address", address).put("ids", JSONArray(ids)))
    }

    fun parseConfigOnServer(uri: String): JSONObject =
        request("POST", "/api/v1/config/parse", JSONObject().put("uri", uri), keyed = false)
}

/** Direct public-channel read (t.me/s/<channel>) — mirror fallback, real data. */
object TelegramPreview {
    /**
     * One page of a public channel: the newest [limit] posts, or the
     * [limit] posts older than [beforeId] (t.me/s ?before= pagination),
     * so a channel is never loaded whole.
     */
    fun fetchChannel(username: String, limit: Int = 20, beforeId: Long? = null): FeedChannel {
        val name = username.trim().removePrefix("@")
        require(name.matches(Regex("[A-Za-z0-9_]{3,64}"))) { "bad channel username" }
        val suffix = if (beforeId != null && beforeId > 0) "?before=$beforeId" else ""
        val conn = URL("https://t.me/s/$name$suffix").openConnection() as HttpURLConnection
        conn.connectTimeout = 12000
        conn.readTimeout = 20000
        conn.setRequestProperty("User-Agent", "Mozilla/5.0 (TirexNet)")
        val html = BufferedReader(InputStreamReader(conn.inputStream, StandardCharsets.UTF_8)).readText()
        conn.disconnect()
        val title = Regex("(?s)tgme_channel_info_header_title[^>]*>(.*?)</").find(html)
            ?.groupValues?.get(1)?.let { stripTags(it) }.orEmpty().ifBlank { name }
        val desc = Regex("(?s)tgme_channel_info_description[^>]*>(.*?)</div>").find(html)
            ?.groupValues?.get(1)?.let { stripTags(it) }.orEmpty()
        val avatar = Regex("tgme_page_photo_image[^>]*src=\"([^\"]+)\"").find(html)
            ?.groupValues?.get(1).orEmpty()
        val posts = ArrayList<FeedPost>()
        for (block in html.split(Regex("(?=<div class=\"tgme_widget_message_wrap)"))) {
            val m = Regex("data-post=\"([^\"]+)/(\\d+)\"").find(block) ?: continue
            val id = m.groupValues[2].toLongOrNull() ?: continue
            val text = Regex("(?s)tgme_widget_message_text[^>]*>(.*?)</div>").find(block)
                ?.groupValues?.get(1)?.let { stripTags(it) }.orEmpty()
            val date = Regex("<time[^>]*datetime=\"([^\"]+)\"").find(block)?.groupValues?.get(1).orEmpty()
            val views = Regex("tgme_widget_message_views\">([^<]+)<").find(block)?.groupValues?.get(1)?.trim().orEmpty()
            val media = ArrayList<Pair<String, String>>()
            for (u in Regex("background-image:url\\('([^']+)'\\)").findAll(block)) {
                media.add("photo" to unescape(u.groupValues[1]))
            }
            for (u in Regex("<video[^>]+src=\"([^\"]+)\"").findAll(block)) {
                media.add("video" to unescape(u.groupValues[1]))
            }
            posts.add(FeedPost(id, name, text, date, views, "https://t.me/$name/$id",
                media.distinctBy { it.second }.take(10)))
        }
        val sorted = posts.sortedBy { it.id }
            .filter { beforeId == null || it.id < beforeId }
            .takeLast(limit)
        return FeedChannel(name, title, desc, unescape(avatar), "telegram_public",
            sorted, sorted.size, sorted.lastOrNull()?.date.orEmpty())
    }

    private fun stripTags(fragment: String): String {
        var s = fragment.replace(Regex("(?i)<br\\s*/?>"), "\n")
        s = s.replace(Regex("(?s)<[^>]+>"), "")
        return unescape(s).trim()
    }

    private fun unescape(s: String): String = s
        .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
        .replace("&quot;", "\"").replace("&#39;", "'").replace("&nbsp;", " ")
}

/** Local UDP DNS probe (A query for example.com), like the server-side one. */
object ResolverProbe {
    fun probe(entry: String, timeoutMs: Int = 2500): Triple<String, Boolean, Long?> {
        val host = entry.substringBefore(':').trim()
        val port = entry.substringAfter(':', "53").toIntOrNull() ?: 53
        val qid = SecureRandom().nextInt(65536)
        val packet = ByteArray(29)
        packet[0] = (qid shr 8).toByte(); packet[1] = qid.toByte()
        packet[2] = 0x01; packet[5] = 1
        var off = 12
        for (label in listOf("example", "com")) {
            packet[off++] = label.length.toByte()
            for (ch in label) packet[off++] = ch.code.toByte()
        }
        packet[off++] = 0; packet[off++] = 0; packet[off++] = 1; packet[off++] = 0; packet[off] = 1
        val started = System.currentTimeMillis()
        return try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(packet, packet.size, InetAddress.getByName(host), port))
                val buf = ByteArray(2048)
                val resp = DatagramPacket(buf, buf.size)
                socket.receive(resp)
                val ok = resp.length >= 12 &&
                    ((buf[0].toInt() and 0xFF) shl 8 or (buf[1].toInt() and 0xFF)) == qid
                Triple(entry, ok, System.currentTimeMillis() - started)
            }
        } catch (_: Throwable) {
            Triple(entry, false, null)
        }
    }
}
