package com.tirexnet.app.engine

import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * SOCKS / HTTP(S) proxy share links, run by the real Xray core already in
 * the app (its native `socks` and `http` outbounds), so a proxy profile
 * connects through the same VPN TUN / local-proxy path as VLESS etc.
 *
 * Accepted links:
 *  - socks://[user:pass@]host[:port][?query][#name]   (port defaults 1080)
 *  - socks5://… / socks5h://…                          (same, scheme kept)
 *  - socks://base64(user:pass)@host:port               (v2rayN style)
 *  - http://[user:pass@]host:port[?query][#name]       (HTTP CONNECT proxy)
 *  - https://[user:pass@]host:port[?sni=&allowInsecure=&alpn=&fp=][#name]
 *    (TLS to the proxy itself; Xray http outbound + streamSettings.tls)
 *
 * A plain web URL is never swallowed as a proxy: http/https links need an
 * explicit port or userinfo. Unknown query parameters and a non-root path
 * are carried in [PreservedFields] by the decoder and written back exactly.
 */
object ProxyProfiles {

    val SCHEMES = setOf("socks", "socks5", "socks5h", "http", "https")

    /** Query keys the form/engine understand; everything else is preserved. */
    val KNOWN_QUERY_KEYS = listOf(
        "sni", "allowInsecure", "insecure", "alpn", "fp",
        "pcs", "pinnedPeerCertSha256", "vcn", "verifyPeerCertByName"
    )

    data class ProxyProfile(
        val scheme: String,
        val host: String,
        val port: Int,
        val username: String,
        val password: String,
        val name: String,
        /** All query pairs, in order, duplicates kept. */
        val query: List<Pair<String, String>>,
        val path: String
    ) {
        val isSocks: Boolean get() = scheme.startsWith("socks")
        val isTls: Boolean get() = scheme == "https"
        val label: String get() = when (scheme) {
            "https" -> "HTTPS proxy"
            "http" -> "HTTP proxy"
            else -> "SOCKS5 proxy"
        }
        fun queryValue(key: String): String =
            query.firstOrNull { it.first.equals(key, true) }?.second.orEmpty()
    }

    fun isProxyScheme(raw: String): Boolean =
        raw.trim().substringBefore("://", "").lowercase() in SCHEMES &&
            raw.trim().contains("://")

    fun parse(rawValue: String): ProxyProfile? {
        val raw = rawValue.trim()
        val schemeEnd = raw.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = raw.substring(0, schemeEnd).lowercase()
        if (scheme !in SCHEMES) return null
        var rest = raw.substring(schemeEnd + 3)
        if (rest.isEmpty() || rest.any { it.isWhitespace() }) return null

        val name = percent(rest.substringAfter('#', ""))
        rest = rest.substringBefore('#')
        val queryText = rest.substringAfter('?', "")
        rest = rest.substringBefore('?')
        val query = ArrayList<Pair<String, String>>()
        if (queryText.isNotEmpty()) {
            for (pair in queryText.split('&')) {
                if (pair.isEmpty()) continue
                query.add(percent(pair.substringBefore('=')) to percent(pair.substringAfter('=', "")))
            }
        }
        val slash = rest.indexOf('/')
        val authority = if (slash >= 0) rest.substring(0, slash) else rest
        val path = if (slash >= 0) rest.substring(slash) else ""
        if (authority.isEmpty()) return null

        val at = authority.lastIndexOf('@')
        val userInfo = if (at >= 0) authority.substring(0, at) else ""
        val hostPort = if (at >= 0) authority.substring(at + 1) else authority
        if (hostPort.isEmpty()) return null

        val host: String
        val portText: String
        if (hostPort.startsWith("[")) {
            val end = hostPort.indexOf(']')
            if (end <= 1) return null
            host = hostPort.substring(1, end)
            val tail = hostPort.substring(end + 1)
            if (tail.isNotEmpty() && !tail.startsWith(":")) return null
            portText = tail.removePrefix(":")
        } else {
            val colon = hostPort.lastIndexOf(':')
            if (colon >= 0) {
                host = hostPort.substring(0, colon)
                portText = hostPort.substring(colon + 1)
            } else {
                host = hostPort
                portText = ""
            }
        }
        if (!ManualProfile.isValidHost(host)) return null
        val explicitPort = portText.isNotEmpty()
        val port = if (explicitPort) portText.toIntOrNull() ?: return null
            else when (scheme) { "https" -> 443; "http" -> 80; else -> 1080 }
        if (port !in 1..65535) return null
        // http(s)://host/page is a web page, not a proxy. A proxy link
        // carries an explicit port and/or credentials.
        if ((scheme == "http" || scheme == "https") && !explicitPort && at < 0) return null

        var username = ""
        var password = ""
        if (userInfo.isNotEmpty()) {
            if (userInfo.contains(':')) {
                username = percent(userInfo.substringBefore(':'))
                password = percent(userInfo.substringAfter(':'))
            } else {
                val decoded = decodeBase64UserInfo(userInfo)
                if (decoded != null) {
                    username = decoded.substringBefore(':')
                    password = decoded.substringAfter(':')
                } else {
                    username = percent(userInfo)
                }
            }
        }
        return ProxyProfile(scheme, host, port, username, password, name, query, path)
    }

    /** base64(user:pass) userinfo (v2rayN socks links); null when not that shape. */
    private fun decodeBase64UserInfo(userInfo: String): String? {
        val token = percent(userInfo).trim()
        if (token.length < 4 || !token.matches(Regex("^[A-Za-z0-9+/_-]+={0,2}$"))) return null
        val padded = token + "=".repeat((4 - token.length % 4) % 4)
        for (decoder in listOf(Base64.getUrlDecoder(), Base64.getDecoder())) {
            val text = runCatching {
                String(decoder.decode(padded), StandardCharsets.UTF_8)
            }.getOrNull() ?: continue
            if (text.contains(':') && text.none { it.code < 0x20 || it.code == 0x7f }) return text
        }
        return null
    }

    /** Rebuild the share link from form values + preserved unknown fields. */
    fun buildUri(
        scheme: String,
        host: String,
        port: Int,
        username: String,
        password: String,
        name: String,
        knownQuery: List<Pair<String, String>>,
        values: Map<String, String>
    ): String {
        val userInfo = if (username.isEmpty() && password.isEmpty()) ""
            else "${enc(username)}:${enc(password)}@"
        val hostForUri = if (host.contains(':') && !host.startsWith("[")) "[$host]" else host
        val path = PreservedFields.parse(values)
            .firstOrNull { it.first == "uri.path" }?.second
            ?.takeIf { it.isNotEmpty() && it != "/" }
            ?.let { if (it.startsWith("/")) it else "/$it" } ?: ""
        val query = ArrayList<Pair<String, String>>()
        knownQuery.filter { it.second.isNotEmpty() }.forEach { query.add(it) }
        PreservedFields.parse(values).filter { it.first.startsWith("query.") }
            .forEach { query.add(it.first.removePrefix("query.") to it.second) }
        val qs = if (query.isEmpty()) ""
            else "?" + query.joinToString("&") { "${enc(it.first)}=${enc(it.second)}" }
        val fragment = if (name.isBlank()) "" else "#${enc(name)}"
        return "$scheme://$userInfo$hostForUri:$port$path$qs$fragment"
    }

    /**
     * The real Xray outbound for this proxy (socks / http protocol).
     * Flat settings (address/port/user/pass directly in "settings"): accepted
     * by the bundled core and by current Xray, which removed settings.servers.
     * Live-verified against Xray 26.3.27 (bundled) and 26.12.31 with real
     * SOCKS5/HTTP-CONNECT/TLS proxy servers, auth included.
     */
    fun outbound(profile: ProxyProfile): JSONObject {
        val settings = JSONObject()
            .put("address", profile.host)
            .put("port", profile.port)
        if (profile.username.isNotEmpty()) settings.put("user", profile.username)
        if (profile.password.isNotEmpty()) settings.put("pass", profile.password)
        val outbound = JSONObject()
            .put("tag", "proxy")
            .put("protocol", if (profile.isSocks) "socks" else "http")
            .put("settings", settings)
        if (profile.isTls) {
            val sni = profile.queryValue("sni").ifBlank {
                if (ManualProfile.isValidHost(profile.host) && !profile.host.contains(':') &&
                    !profile.host.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))
                ) profile.host else ""
            }
            // Xray removed allowInsecure (true makes the core reject the
            // whole config); self-signed proxies are trusted by pinning the
            // cert SHA-256 (pcs) or verifying by name (vcn) instead. The
            // legacy allowInsecure link flag is kept in the link/fields but
            // never emitted to the core.
            val tls = JSONObject()
            if (sni.isNotEmpty()) tls.put("serverName", sni)
            val pcs = profile.queryValue("pcs")
                .ifBlank { profile.queryValue("pinnedPeerCertSha256") }
            if (pcs.isNotEmpty()) tls.put("pinnedPeerCertSha256", pcs)
            val vcn = profile.queryValue("vcn")
                .ifBlank { profile.queryValue("verifyPeerCertByName") }
            if (vcn.isNotEmpty()) tls.put("verifyPeerCertByName", vcn)
            val alpn = profile.queryValue("alpn")
            if (alpn.isNotEmpty()) {
                tls.put("alpn", JSONArray().apply {
                    alpn.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { put(it) }
                })
            }
            val fp = profile.queryValue("fp")
            if (fp.isNotEmpty()) tls.put("fingerprint", fp)
            outbound.put("streamSettings", JSONObject()
                .put("network", "tcp")
                .put("security", "tls")
                .put("tlsSettings", tls))
        }
        return outbound
    }

    private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    private fun percent(value: String): String =
        runCatching { URLDecoder.decode(value.replace("+", "%2B"), "UTF-8") }.getOrDefault(value)
}
