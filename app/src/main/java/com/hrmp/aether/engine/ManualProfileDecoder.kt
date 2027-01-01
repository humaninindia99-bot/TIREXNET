package com.tirexnet.app.engine

import android.net.Uri
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Structured decoder for every profile format the app imports.
 *
 * Every known section becomes an editable form field. Anything the form does
 * not know — vendor query parameters, extra JSON keys, custom TOML lines,
 * extra WireGuard keys/peers, unknown SlipNet positional fields — is carried
 * in [PreservedFields] and shown in the Advanced / Preserved section, so a
 * decode -> edit -> rebuild round trip never drops or corrupts a field.
 * [Decoded.editableWithoutDroppingUnknownFields] is therefore always true
 * for a supported format; it stays in the API for call-site compatibility.
 */
object ManualProfileDecoder {
    data class Decoded(
        val protocol: ManualProtocol,
        val values: Map<String, String>,
        val editableWithoutDroppingUnknownFields: Boolean = true,
        val note: String = ""
    )

    fun decode(rawValue: String): Decoded? {
        val raw = rawValue.trim()
        if (raw.isEmpty()) return null
        // tirexnet://share/… is an encrypted import wrapper, not a DNS config.
        // It is unwrapped by the import flow; never decode it as TirexNet DNS.
        if (raw.startsWith("tirexnet://share/", true)) return null
        return runCatching {
            val isEnc = raw.startsWith("slipnet-enc://", true)
            val normalized = when {
                isEnc -> decryptAndUnlockSlipNetEnc(raw) ?: raw
                else -> raw
            }
            val decoded = when {
                normalized.startsWith("vless://", true) -> decodeUri(normalized, ManualProtocol.VLESS)
                normalized.startsWith("trojan://", true) -> decodeUri(normalized, ManualProtocol.TROJAN)
                normalized.startsWith("vmess://", true) -> decodeVmess(normalized)
                normalized.startsWith("ss://", true) -> decodeShadowsocks(normalized)
                ProxyProfiles.isProxyScheme(normalized) -> decodeProxy(normalized)
                com.tirexnet.app.thefeed.TheFeedConfig.isTheFeed(normalized) -> decodeTheFeed(normalized)
                normalized.startsWith("tirexnet://", true) -> decodeTirexNetDns(normalized)
                normalized.startsWith("masterdns://", true) -> decodeMasterDns(normalized)
                normalized.startsWith("stormdns://", true) -> decodeStormDns(normalized)
                normalized.startsWith("cottendns://", true) -> decodeCottenDns(normalized)
                normalized.startsWith("mhrv-rs://", true) -> decodeMhrv(normalized)
                normalized.startsWith("dnschanger://", true) -> decodeDnsChanger(normalized)
                normalized.startsWith("snispoof://", true) -> decodeSniSpoof(normalized)
                normalized.startsWith("slipnet://", true) -> decodeSlipNet(normalized)
                normalized.startsWith("soar://", true) -> decodeSoarLink(normalized)
                normalized.trimStart().startsWith("{") &&
                    normalized.contains("\"outbounds\"") -> decodeXrayJson(normalized)
                normalized.contains("[Interface]", true) &&
                    normalized.contains("[Peer]", true) -> decodeWireGuard(normalized)
                isOpenVpn(normalized) -> decodeOpenVpn(normalized)
                else -> null
            }
            if (isEnc && decoded != null && normalized != raw) {
                val header = SlipNetSegments.encHeader(raw)
                val headerNote = if (header != null)
                    " slipnet-enc header: version ${header.version}, nonce ${header.nonceBytes}B, " +
                        "ciphertext ${header.cipherBytes}B."
                else ""
                decoded.copy(note = (decoded.note +
                    " Decrypted slipnet-enc profile: every segment is shown, editable and " +
                    "unlocked (no lock concept in TIREXNET); saving writes a plain slipnet:// link." +
                    headerNote).trim())
            } else decoded
        }.getOrNull()
    }

    private fun isOpenVpn(raw: String): Boolean =
        Regex("(?im)^\\s*remote\\s+\\S+").containsMatchIn(raw) &&
            (Regex("(?im)^\\s*(client|dev\\s+tun\\d*|proto\\s+(udp|tcp))\\b").containsMatchIn(raw) ||
                raw.contains("<ca>", true))

    /** thefeed://<domain>/<key>?n=&sk=&d=&c=&m=&api=&r= — every section editable. */
    private fun decodeTheFeed(raw: String): Decoded? {
        val cfg = com.tirexnet.app.thefeed.TheFeedConfig.parse(raw) ?: return null
        val values = linkedMapOf<String, String>()
        values["name"] = cfg.nickname
        values["scheme"] = cfg.scheme
        values["domain"] = cfg.domain
        values["key"] = cfg.key
        values["serverKey"] = cfg.serverKey
        values["extraDomains"] = cfg.extraDomains.joinToString("\n")
        values["chatDomains"] = cfg.chatDomains.joinToString("\n")
        values["mtprotoDomains"] = cfg.mtprotoDomains.joinToString("\n")
        values["apiBase"] = cfg.apiBase
        values["resolvers"] = cfg.resolvers.joinToString("\n")
        val preserved = cfg.extraParams.map { "query." + it.key to it.value }
        return finish(ManualProtocol.THEFEED, values, preserved)
    }

    private fun finish(
        protocol: ManualProtocol,
        values: LinkedHashMap<String, String>,
        preserved: List<Pair<String, String>>
    ): Decoded {
        PreservedFields.withEntry(values, preserved)
        val note = if (preserved.isEmpty()) "" else
            "${preserved.size} extra field(s) from the original profile are in Advanced / Preserved fields and are kept exactly on save."
        return Decoded(protocol, values, true, note)
    }

    // ------------------------------------------------------------------ Xray links

    private fun decodeUri(raw: String, protocol: ManualProtocol): Decoded {
        val uri = Uri.parse(raw)
        val values = linkedMapOf<String, String>()
        values["name"] = ProfileParser.fragmentName(raw)
        values["address"] = uri.host.orEmpty()
        values["port"] = uri.port.takeIf { it > 0 }?.toString() ?: "443"
        if (protocol == ManualProtocol.VLESS) values["uuid"] = percent(uri.userInfo.orEmpty())
        else values["password"] = percent(uri.userInfo.orEmpty())
        values["encryption"] = uri.getQueryParameter("encryption") ?: "none"
        values["network"] = uri.getQueryParameter("type") ?: "tcp"
        values["headerType"] = uri.getQueryParameter("headerType").orEmpty()
        values["path"] = uri.getQueryParameter("path").orEmpty()
        values["hostHeader"] = uri.getQueryParameter("host").orEmpty()
        values["serviceName"] = uri.getQueryParameter("serviceName").orEmpty()
        values["mode"] = uri.getQueryParameter("mode").orEmpty()
        values["authority"] = uri.getQueryParameter("authority").orEmpty()
        values["seed"] = uri.getQueryParameter("seed").orEmpty()
        values["security"] = uri.getQueryParameter("security") ?: "none"
        values["sni"] = uri.getQueryParameter("sni").orEmpty()
        values["fp"] = uri.getQueryParameter("fp") ?: "chrome"
        values["alpn"] = uri.getQueryParameter("alpn").orEmpty()
        values["flow"] = uri.getQueryParameter("flow").orEmpty()
        values["pbk"] = uri.getQueryParameter("pbk").orEmpty()
        values["sid"] = uri.getQueryParameter("sid").orEmpty()
        values["spx"] = uri.getQueryParameter("spx").orEmpty()
        val known = setOf("encryption", "type", "security", "path", "host", "sni", "fp", "alpn",
            "flow", "pbk", "sid", "spx", "serviceName", "mode", "authority", "headerType", "seed")
        val preserved = ArrayList<Pair<String, String>>()
        // Walk the raw query so duplicate and unknown parameters survive in order.
        val query = raw.substringBefore('#').substringAfter('?', "")
        val seenKnown = HashSet<String>()
        if (query.isNotEmpty()) {
            for (pair in query.split('&')) {
                if (pair.isEmpty()) continue
                val key = percent(pair.substringBefore('='))
                val value = percent(pair.substringAfter('=', ""))
                if (key in known && seenKnown.add(key)) continue
                preserved.add("query.$key" to value)
            }
        }
        val path = uri.path.orEmpty()
        if (path.isNotEmpty() && path != "/") preserved.add("uri.path" to path)
        return finish(protocol, values, preserved)
    }

    private fun decodeVmess(raw: String): Decoded {
        // Standard base64-JSON (any alphabet/padding) and URL-style links.
        val vmess = VmessProfiles.decode(raw)
            ?: return Decoded(ManualProtocol.VMESS, emptyMap(), true,
                "This VMess link could not be decoded (damaged Base64 or JSON).")
        val values = LinkedHashMap(vmess.values)
        val note = when {
            vmess.errors.isNotEmpty() -> vmess.errors.joinToString(" ")
            vmess.form == "url" -> "URL-style VMess link; saving writes the standard VMess form."
            else -> ""
        }
        val decoded = finish(ManualProtocol.VMESS, values, vmess.preserved)
        return if (note.isBlank()) decoded
        else decoded.copy(note = (decoded.note + " " + note).trim())
    }

    private fun decodeShadowsocks(raw: String): Decoded {
        val noFragment = raw.substringBefore('#')
        val query = noFragment.substringAfter('?', "")
        val body = noFragment.substringAfter("ss://").substringBefore('?')
        val at = body.lastIndexOf('@')
        val userInfo: String
        val hostPort: String
        if (at < 0) {
            val decoded = decodeBase64(body)
                ?: return Decoded(ManualProtocol.SHADOWSOCKS, emptyMap(), true,
                    "Unsupported Shadowsocks encoding.")
            val split = decoded.lastIndexOf('@')
            if (split < 0) return Decoded(ManualProtocol.SHADOWSOCKS, emptyMap(), true,
                "Shadowsocks endpoint is missing.")
            userInfo = decoded.substring(0, split)
            hostPort = decoded.substring(split + 1)
        } else {
            val rawUser = body.substring(0, at)
            userInfo = decodeBase64(rawUser)?.takeIf { it.contains(':') } ?: percent(rawUser)
            hostPort = body.substring(at + 1)
        }
        val colon = userInfo.indexOf(':')
        if (colon <= 0) return Decoded(ManualProtocol.SHADOWSOCKS, emptyMap(), true,
            "Shadowsocks method/password is invalid.")
        val uri = Uri.parse("ss://placeholder@$hostPort")
        val values = linkedMapOf(
            "name" to ProfileParser.fragmentName(raw), "address" to uri.host.orEmpty(),
            "port" to uri.port.takeIf { it > 0 }?.toString().orEmpty(),
            "method" to userInfo.substring(0, colon),
            "password" to userInfo.substring(colon + 1),
            "plugin" to ""
        )
        val preserved = ArrayList<Pair<String, String>>()
        if (query.isNotEmpty()) {
            for (pair in query.split('&')) {
                if (pair.isEmpty()) continue
                val key = percent(pair.substringBefore('='))
                val value = percent(pair.substringAfter('=', ""))
                if (key == "plugin" && values["plugin"].isNullOrEmpty()) values["plugin"] = value
                else preserved.add("query.$key" to value)
            }
        }
        val path = uri.path.orEmpty()
        if (path.isNotEmpty() && path != "/") preserved.add("uri.path" to path)
        return finish(ManualProtocol.SHADOWSOCKS, values, preserved)
    }

    /** socks:// socks5:// socks5h:// http:// https:// proxy links, section by section. */
    private fun decodeProxy(raw: String): Decoded? {
        val proxy = ProxyProfiles.parse(raw) ?: return null
        val values = linkedMapOf<String, String>()
        values["name"] = proxy.name
        values["scheme"] = proxy.scheme
        values["address"] = proxy.host
        values["port"] = proxy.port.toString()
        values["username"] = proxy.username
        values["password"] = proxy.password
        if (!proxy.isSocks) {
            values["sni"] = proxy.queryValue("sni")
            values["allowInsecure"] = if (
                listOf("allowInsecure", "insecure").any {
                    proxy.queryValue(it).equals("true", true) || proxy.queryValue(it) == "1"
                }) "true" else "false"
            values["pinnedPeerCertSha256"] = proxy.queryValue("pcs")
                .ifBlank { proxy.queryValue("pinnedPeerCertSha256") }
            values["verifyPeerCertByName"] = proxy.queryValue("vcn")
                .ifBlank { proxy.queryValue("verifyPeerCertByName") }
            values["alpn"] = proxy.queryValue("alpn")
            values["fp"] = proxy.queryValue("fp")
        }
        val preserved = ArrayList<Pair<String, String>>()
        val seenKnown = HashSet<String>()
        for ((key, value) in proxy.query) {
            val canonical = ProxyProfiles.KNOWN_QUERY_KEYS
                .firstOrNull { it.equals(key, true) }
            // First occurrence of a known key feeds the form field (http/https
            // only); duplicates and every unknown key survive verbatim.
            if (!proxy.isSocks && canonical != null && seenKnown.add(canonical.lowercase())) {
                if (canonical in setOf("insecure", "pinnedPeerCertSha256", "verifyPeerCertByName")) {
                    // Folded into allowInsecure / pcs / vcn on rebuild.
                    continue
                }
                continue
            }
            preserved.add("query.$key" to value)
        }
        if (proxy.path.isNotEmpty() && proxy.path != "/") {
            preserved.add("uri.path" to proxy.path)
        }
        return finish(
            if (proxy.isSocks) ManualProtocol.SOCKS else ManualProtocol.HTTP_PROXY,
            values, preserved
        )
    }

    private fun decodeXrayJson(raw: String): Decoded {
        val root = JSONObject(raw)
        var outbound: JSONObject? = null
        val outbounds = root.optJSONArray("outbounds")
        if (outbounds != null) {
            for (i in 0 until outbounds.length()) {
                val o = outbounds.optJSONObject(i) ?: continue
                val tag = o.optString("tag").lowercase()
                val proto = o.optString("protocol").lowercase()
                if (tag in setOf("direct", "block") || proto in setOf("freedom", "blackhole", "dns")) continue
                outbound = o; break
            }
        }
        val values = linkedMapOf<String, String>()
        values["name"] = root.optString("remarks").ifBlank { root.optString("ps") }
        values["xrayProtocol"] = outbound?.optString("protocol", "vless")?.ifBlank { "vless" } ?: "vless"
        val settings = outbound?.optJSONObject("settings")
        val vnext = settings?.optJSONArray("vnext")?.optJSONObject(0)
        val server = vnext ?: settings?.optJSONArray("servers")?.optJSONObject(0)
        values["address"] = server?.optString("address").orEmpty()
        values["port"] = server?.optInt("port", 443)?.toString() ?: "443"
        val user = vnext?.optJSONArray("users")?.optJSONObject(0)
        values["uuid"] = user?.optString("id").orEmpty()
            .ifBlank { server?.optString("user").orEmpty() }
        values["password"] = server?.optString("password").orEmpty()
        values["method"] = server?.optString("method").orEmpty()
        values["encryption"] = user?.optString("encryption", "none") ?: "none"
        values["flow"] = user?.optString("flow").orEmpty()
        val stream = outbound?.optJSONObject("streamSettings")
        values["network"] = stream?.optString("network", "tcp")?.ifBlank { "tcp" } ?: "tcp"
        values["security"] = stream?.optString("security", "none")?.ifBlank { "none" } ?: "none"
        val ws = stream?.optJSONObject("wsSettings")
        val grpc = stream?.optJSONObject("grpcSettings")
        val xhttp = stream?.optJSONObject("xhttpSettings") ?: stream?.optJSONObject("splithttpSettings")
        val http = stream?.optJSONObject("httpSettings")
        values["path"] = ws?.optString("path").orEmpty()
            .ifBlank { xhttp?.optString("path").orEmpty() }
            .ifBlank { http?.optString("path").orEmpty() }
        values["hostHeader"] = ws?.optJSONObject("headers")?.optString("Host").orEmpty()
            .ifBlank { xhttp?.optString("host").orEmpty() }
            .ifBlank { http?.optJSONArray("host")?.optString(0).orEmpty() }
        values["serviceName"] = grpc?.optString("serviceName").orEmpty()
        values["authority"] = grpc?.optString("authority").orEmpty()
        values["mode"] = xhttp?.optString("mode").orEmpty()
        values["headerType"] = stream?.optJSONObject("tcpSettings")
            ?.optJSONObject("header")?.optString("type").orEmpty()
        val tls = stream?.optJSONObject("tlsSettings")
        val reality = stream?.optJSONObject("realitySettings")
        values["sni"] = tls?.optString("serverName").orEmpty()
            .ifBlank { reality?.optString("serverName").orEmpty() }
        values["fp"] = tls?.optString("fingerprint").orEmpty()
            .ifBlank { reality?.optString("fingerprint").orEmpty() }
            .ifBlank { "chrome" }
        values["alpn"] = tls?.optJSONArray("alpn")?.let { a ->
            (0 until a.length()).joinToString(",") { a.optString(it) }
        }.orEmpty()
        values["pbk"] = reality?.optString("publicKey").orEmpty()
        values["sid"] = reality?.optString("shortId").orEmpty()
        values["spx"] = reality?.optString("spiderX").orEmpty()
        // The whole document is the preserved section: inbounds, routing, dns,
        // extra outbounds and every vendor key stay exactly as written.
        values["__xrayJson"] = root.toString(2)
        return Decoded(ManualProtocol.XRAY_JSON, values, true,
            "All Xray sections are kept in the Full Xray JSON field; the fields above edit the first proxy outbound.")
    }

    // ------------------------------------------------------------------ WireGuard / OpenVPN

    private fun decodeWireGuard(raw: String): Decoded {
        val values = linkedMapOf<String, String>()
        values["name"] = ProfileParser.parse(raw).name
        // Split into sections, keeping every line so nothing is lost.
        val sections = ArrayList<Pair<String, MutableList<Pair<String, String>>>>()
        var current: MutableList<Pair<String, String>>? = null
        for (line in raw.lineSequence()) {
            val t = line.trim()
            if (t.startsWith("[") && t.endsWith("]")) {
                val body = ArrayList<Pair<String, String>>()
                sections.add(t.trim('[', ']') to body)
                current = body
            } else if (current != null && t.contains('=') && !t.startsWith("#") && !t.startsWith(";")) {
                current.add(t.substringBefore('=').trim() to t.substringAfter('=').trim())
            }
        }
        val iface = sections.firstOrNull { it.first.equals("Interface", true) }?.second.orEmpty()
        val peers = sections.filter { it.first.equals("Peer", true) }.map { it.second }
        val peer = peers.firstOrNull().orEmpty()

        val preserved = ArrayList<Pair<String, String>>()
        fun take(lines: List<Pair<String, String>>, key: String, section: String): String {
            var found = ""
            var seen = false
            for ((k, v) in lines) {
                if (!k.equals(key, true)) continue
                if (!seen) { found = v; seen = true }
                else preserved.add("wg.$section.$k" to v)
            }
            return found
        }
        values["privateKey"] = take(iface, "PrivateKey", "Interface")
        values["localAddress"] = take(iface, "Address", "Interface")
        values["dns"] = take(iface, "DNS", "Interface")
        values["mtu"] = take(iface, "MTU", "Interface")
        values["listenPort"] = take(iface, "ListenPort", "Interface")
        values["table"] = take(iface, "Table", "Interface")
        values["saveConfig"] = take(iface, "SaveConfig", "Interface")
        values["preUp"] = take(iface, "PreUp", "Interface")
        values["postUp"] = take(iface, "PostUp", "Interface")
        values["preDown"] = take(iface, "PreDown", "Interface")
        values["postDown"] = take(iface, "PostDown", "Interface")
        val awgKeys = listOf("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
            "I1", "I2", "I3", "I4", "I5")
        awgKeys.forEach { values["awg$it"] = take(iface, it, "Interface") }
        val knownIface = setOf("PrivateKey", "Address", "DNS", "MTU", "ListenPort", "Table",
            "SaveConfig", "PreUp", "PostUp", "PreDown", "PostDown") + awgKeys
        for ((k, v) in iface) {
            if (knownIface.none { it.equals(k, true) }) preserved.add("wg.Interface.$k" to v)
        }
        values["publicKey"] = take(peer, "PublicKey", "Peer")
        values["presharedKey"] = take(peer, "PresharedKey", "Peer")
        values["allowedIps"] = take(peer, "AllowedIPs", "Peer").ifBlank { "0.0.0.0/0, ::/0" }
        values["keepalive"] = take(peer, "PersistentKeepalive", "Peer")
        val endpoint = take(peer, "Endpoint", "Peer")
        val hp = splitEndpoint(endpoint)
        values["address"] = hp.first; values["port"] = hp.second
        val knownPeer = setOf("PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive")
        for ((k, v) in peer) {
            if (knownPeer.none { it.equals(k, true) }) preserved.add("wg.Peer.$k" to v)
        }
        if (peers.size > 1) {
            values["extraPeers"] = peers.drop(1).joinToString("\n\n") { lines ->
                "[Peer]\n" + lines.joinToString("\n") { "${it.first} = ${it.second}" }
            }
        }
        val proto = if (awgKeys.any { values["awg$it"].orEmpty().isNotBlank() }) {
            ManualProtocol.AMNEZIAWG
        } else ManualProtocol.WIREGUARD
        return finish(proto, values, preserved)
    }

    private fun decodeOpenVpn(raw: String): Decoded {
        val values = linkedMapOf<String, String>()
        values["name"] = ProfileParser.parse(raw).name
        val remote = Regex("(?im)^\\s*remote\\s+(\\S+)(?:\\s+(\\d+))?").find(raw)
        values["address"] = remote?.groupValues?.get(1).orEmpty()
        values["port"] = remote?.groupValues?.get(2)?.ifBlank { null }
            ?: Regex("(?im)^\\s*port\\s+(\\d+)").find(raw)?.groupValues?.get(1) ?: "1194"
        values["proto"] = Regex("(?im)^\\s*proto\\s+(\\S+)").find(raw)?.groupValues?.get(1)
            ?.lowercase() ?: "udp"
        values["__ovpn"] = raw.trim()
        return Decoded(ManualProtocol.OPENVPN, values, true,
            "Certificates, keys and every directive are kept in the Full OpenVPN config field.")
    }

    // ------------------------------------------------------------------ DNS tunnels

    private fun decodeTirexNetDns(raw: String): Decoded? {
        // Validate with the real engine first (tag, pubkey, token, domain).
        val cfg = runCatching { tirexnet.dns.TirexNetDnsEngine.parseUri(raw) }.getOrNull()
            ?: return null
        val body = raw.substringAfter("tirexnet://").substringBefore('#')
        val obj = runCatching {
            val padded = body + "=".repeat((4 - body.length % 4) % 4)
            JSONObject(String(Base64.decode(padded, Base64.URL_SAFE or Base64.NO_WRAP), Charsets.UTF_8))
        }.getOrNull() ?: return null
        fun strList(key: String, fallback: List<String>): String {
            val arr = obj.optJSONArray(key)
            if (arr == null || arr.length() == 0) return fallback.joinToString("\n")
            return (0 until arr.length()).joinToString("\n") { arr.optString(it) }
        }
        fun boolText(key: String, default: Boolean): String =
            if (obj.has(key)) obj.optBoolean(key, default).toString() else default.toString()
        val values = linkedMapOf(
            "name" to cfg.name,
            "domain" to cfg.domain,
            "pubkey" to obj.optString("pubkey"),
            "token" to cfg.token,
            "resolvers" to strList("resolvers", cfg.resolvers),
            "queryTypes" to QueryTypes.serialize(
                QueryTypes.parse(strList("query_types", cfg.queryTypes))),
            "mtu" to cfg.mtu.toString(),
            "mtuMin" to obj.optInt("mtu_min", 70).toString(),
            "mtuMax" to obj.optInt("mtu_max", 180).toString(),
            "mtuMode" to obj.optString("mtu_mode", "auto").ifBlank { "auto" },
            "parallel" to obj.optInt("parallel", 2).toString(),
            "hedgeMs" to obj.optInt("hedge_ms", 350).toString(),
            "fec" to obj.optInt("fec", 4).toString(),
            "keepaliveMs" to obj.optLong("keepalive_ms", 15_000).toString(),
            "dnsTcp" to cfg.dnsTcp,
            "mode" to cfg.mode,
            "resolverMode" to obj.optString("resolver_mode", "mixed").ifBlank { "mixed" },
            "doh" to if (obj.has("doh")) strList("doh", emptyList())
                else "https://cloudflare-dns.com/dns-query\nhttps://dns.google/dns-query",
            "dot" to if (obj.has("dot")) strList("dot", emptyList())
                else "dns.google:853\none.one.one.one:853",
            "compression" to boolText("compression", true),
            "caseRandomize" to boolText("case_randomize", false),
            "discovery" to boolText("discovery", false),
            "resumeGraceMs" to obj.optLong("resume_grace_ms", 20_000).toString(),
            "queueKb" to obj.optInt("queue_kb", 512).toString(),
            "version" to cfg.version.toString(),
            "tag" to obj.optString("tag", "tirexnet"),
            "quota" to cfg.quota.toString(),
            "expiry" to cfg.expiry.toString()
        )
        val known = setOf("v", "tag", "name", "domain", "pubkey", "token", "resolvers",
            "query_types", "mtu", "mtu_min", "mtu_max", "mtu_mode", "parallel",
            "hedge_ms", "fec", "keepalive_ms", "dns_tcp", "transport", "mode",
            "resolver_mode", "doh", "dot", "compression", "case_randomize",
            "discovery", "resume_grace_ms", "queue_kb", "quota", "expiry")
        val preserved = obj.keys().asSequence().filter { it !in known }
            .map { "json.$it" to PreservedFields.jsonRaw(obj.opt(it)) }.toList()
        return finish(ManualProtocol.TIREXNET_DNS, values, preserved)
    }

    private fun jsonText(obj: JSONObject, key: String): String {
        val arr = obj.optJSONArray(key)
        if (arr != null) return (0 until arr.length()).joinToString("\n") { arr.optString(it) }
        return obj.optString(key)
    }

    /** whitedns.profile form: every nested field editable, unknown preserved. */
    private fun decodeWhiteDns(raw: String, protocol: ManualProtocol): Decoded? {
        val white = WhiteDnsProfiles.decode(raw) ?: return null
        val values = LinkedHashMap(white.values)
        values["__format"] = "whitedns"
        values["__scheme"] = white.scheme
        val decoded = finish(protocol, values, white.preserved)
        val note = if (white.errors.isEmpty()) ""
            else white.errors.joinToString(" ")
        return if (note.isBlank()) decoded
        else decoded.copy(note = (decoded.note + " " + note).trim())
    }

    private fun decodeMasterDns(raw: String): Decoded {
        if (WhiteDnsProfiles.isWhiteDnsProfile(raw)) {
            decodeWhiteDns(raw, ManualProtocol.MASTERDNS)?.let { return it }
        }
        val obj = decodeWrapper(raw, "masterdns://")
            ?: throw IllegalArgumentException("Invalid MasterDNS payload")
        val values = linkedMapOf(
            "name" to obj.optString("name", "MasterDNS"),
            "domains" to jsonText(obj, "domains"),
            "encryption" to obj.optInt("encryption_method", 1).toString(),
            "encryptionKey" to obj.optString("encryption_key"),
            "resolvers" to jsonText(obj, "resolvers"),
            "listenPort" to obj.optInt("listen_port", 18000).toString(),
            "workers" to obj.optInt("workers", 4).toString(),
            "mtu" to obj.optInt("mtu", 1280).toString(),
            "logLevel" to obj.optString("log_level", "WARN")
        )
        val known = setOf("name", "domains", "encryption_method", "encryption_key",
            "resolvers", "listen_port", "workers", "mtu", "log_level")
        val preserved = obj.keys().asSequence().filter { it !in known }
            .map { "json.$it" to PreservedFields.jsonRaw(obj.opt(it)) }.toList()
        return finish(ManualProtocol.MASTERDNS, values, preserved)
    }

    /** TOML lines the builder regenerates identically; only custom values are preserved. */
    private val tomlDefaults = mapOf(
        "PROTOCOL_TYPE" to "\"SOCKS5\"", "LISTEN_IP" to "\"127.0.0.1\"",
        "SOCKS5_AUTH" to "false", "STARTUP_MODE" to "\"resolvers\"",
        "MTU_TEST_PARALLELISM_RESOLVERS" to "12", "MTU_TEST_RETRIES_RESOLVERS" to "2",
        "MTU_TEST_TIMEOUT_RESOLVERS" to "1.5", "RECHECK_BATCH_SIZE" to "8",
        "RX_TX_WORKERS" to "2", "TUNNEL_PROCESS_WORKERS" to "2", "LOG_TO_FILE" to "true"
    )

    /** Every TOML line: known keys become fields, the rest are preserved raw. */
    private fun tomlPreserved(config: String, knownKeys: Set<String>): List<Pair<String, String>> {
        val out = ArrayList<Pair<String, String>>()
        val seen = HashSet<String>()
        for (line in config.lineSequence()) {
            val m = Regex("^\\s*([A-Za-z0-9_]+)\\s*=\\s*(.+?)\\s*$").find(line) ?: continue
            val key = m.groupValues[1]
            val value = m.groupValues[2]
            if (key in knownKeys && seen.add(key)) continue
            if (tomlDefaults[key] == value && seen.add(key)) continue
            out.add("toml.$key" to value)
        }
        return out
    }

    private fun wrapperPreserved(obj: JSONObject, known: Set<String>): List<Pair<String, String>> =
        obj.keys().asSequence().filter { it !in known }
            .map { "json.wrapper.$it" to PreservedFields.jsonRaw(obj.opt(it)) }.toList()

    private fun decodeStormDns(raw: String): Decoded {
        val wrapper = decodeWrapper(raw, "stormdns://")
            ?: return Decoded(ManualProtocol.STORMDNS, emptyMap(), true, "StormDNS payload is invalid.")
        val config = wrapper.optString("client_config")
        val values = linkedMapOf(
            "name" to wrapper.optString("name", "StormDNS"),
            "domains" to tomlDomains(config),
            "encryption" to tomlValue(config, "DATA_ENCRYPTION_METHOD").ifBlank { "1" },
            "encryptionKey" to tomlString(config, "ENCRYPTION_KEY"),
            "resolvers" to jsonText(wrapper, "resolvers"),
            "listenPort" to tomlValue(config, "LISTEN_PORT").ifBlank { "18000" }
        )
        val preserved = tomlPreserved(config,
            setOf("DOMAINS", "DATA_ENCRYPTION_METHOD", "ENCRYPTION_KEY", "LISTEN_PORT")) +
            wrapperPreserved(wrapper, setOf("name", "client_config", "resolvers"))
        return finish(ManualProtocol.STORMDNS, values, preserved)
    }

    private fun decodeCottenDns(raw: String): Decoded {
        if (WhiteDnsProfiles.isWhiteDnsProfile(raw)) {
            decodeWhiteDns(raw, ManualProtocol.COTTENDNS)?.let { return it }
        }
        val wrapper = decodeWrapper(raw, "cottendns://")
            ?: return Decoded(ManualProtocol.COTTENDNS, emptyMap(), true, "CottenDNS payload is invalid.")
        val config = wrapper.optString("client_config")
        val values = linkedMapOf(
            "name" to wrapper.optString("name", "CottenDNS"),
            "domains" to tomlDomains(config),
            "encryption" to tomlValue(config, "DATA_ENCRYPTION_METHOD").ifBlank { "3" },
            "encryptionKey" to tomlString(config, "ENCRYPTION_KEY"),
            "resolvers" to jsonText(wrapper, "resolvers"),
            "tunnelMode" to tomlString(config, "TUNNEL_MODE").ifBlank { "legacy" },
            "resolverTransport" to tomlString(config, "RESOLVER_TRANSPORT").ifBlank { "auto" },
            "preset" to tomlString(config, "CONFIG_PRESET").ifBlank { "speed" },
            "listenPort" to tomlValue(config, "LISTEN_PORT").ifBlank { "18000" }
        )
        val preserved = tomlPreserved(config,
            setOf("DOMAINS", "DATA_ENCRYPTION_METHOD", "ENCRYPTION_KEY", "LISTEN_PORT",
                "TUNNEL_MODE", "RESOLVER_TRANSPORT", "CONFIG_PRESET")) +
            wrapperPreserved(wrapper, setOf("name", "client_config", "resolvers"))
        return finish(ManualProtocol.COTTENDNS, values, preserved)
    }

    private fun decodeMhrv(raw: String): Decoded {
        val wrapper = decodeWrapper(raw, "mhrv-rs://")
            ?: return Decoded(ManualProtocol.MHRV, emptyMap(), true, "MHRV profile could not be decoded.")
        val obj = wrapper.optJSONObject("config")
            ?: return Decoded(ManualProtocol.MHRV, emptyMap(), true, "MHRV config is missing.")
        val ids = obj.optJSONArray("script_ids")
        val scriptIds = when {
            ids != null && ids.length() > 0 ->
                (0 until ids.length()).joinToString("\n") { ids.optString(it) }
            else -> obj.optString("script_id")
        }
        val values = linkedMapOf(
            "name" to wrapper.optString("name", "MHRV"),
            "mode" to obj.optString("mode", "apps_script"),
            "scriptIds" to scriptIds,
            "authKey" to obj.optString("auth_key"),
            "googleIp" to obj.optString("google_ip", "216.239.38.120"),
            "frontDomain" to obj.optString("front_domain", "www.google.com"),
            "sniHosts" to obj.optJSONArray("sni_hosts")?.let { a ->
                (0 until a.length()).joinToString(",") { a.optString(it) }
            }.orEmpty(),
            "listenHost" to obj.optString("listen_host", "127.0.0.1"),
            "listenPort" to obj.optInt("listen_port", 8080).toString(),
            "socks5Port" to obj.optInt("socks5_port", 1081).toString(),
            "verifySsl" to obj.optBoolean("verify_ssl", true).toString(),
            "fetchIpsFromApi" to obj.optBoolean("fetch_ips_from_api", false).toString(),
            "maxIpsToScan" to obj.optInt("max_ips_to_scan", 20).toString()
        )
        val knownConfig = setOf("mode", "listen_host", "listen_port", "socks5_port", "google_ip",
            "front_domain", "verify_ssl", "fetch_ips_from_api", "max_ips_to_scan",
            "script_ids", "script_id", "auth_key", "sni_hosts")
        val preserved = obj.keys().asSequence().filter { it !in knownConfig }
            .map { "json.config.$it" to PreservedFields.jsonRaw(obj.opt(it)) }.toList() +
            wrapperPreserved(wrapper, setOf("name", "config"))
        return finish(ManualProtocol.MHRV, values, preserved)
    }

    private fun decodeDnsChanger(raw: String): Decoded {
        val obj = decodeWrapper(raw, "dnschanger://")
            ?: throw IllegalArgumentException("Invalid DNS Changer profile")
        val values = linkedMapOf(
            "name" to obj.optString("name", "DNS Profile"),
            "ipv4Primary" to obj.optString("ipv4_primary"),
            "ipv4Secondary" to obj.optString("ipv4_secondary"),
            "ipv6Primary" to obj.optString("ipv6_primary"),
            "ipv6Secondary" to obj.optString("ipv6_secondary"),
            "version" to obj.optInt("version", 1).toString()
        )
        val known = setOf("version", "name", "ipv4_primary", "ipv4_secondary",
            "ipv6_primary", "ipv6_secondary")
        val preserved = obj.keys().asSequence().filter { it !in known }
            .map { "json.$it" to PreservedFields.jsonRaw(obj.opt(it)) }.toList()
        return finish(ManualProtocol.DNS_CHANGER, values, preserved)
    }

    private fun decodeSniSpoof(raw: String): Decoded {
        val obj = decodeWrapper(raw, "snispoof://")
            ?: return Decoded(ManualProtocol.SNI_SPOOF, emptyMap(), true, "Patterniha profile is invalid.")
        val values = linkedMapOf(
            "name" to obj.optString("name", "Patterniha SNI"),
            "connectIp" to obj.optString("connect_ip"),
            "connectPort" to obj.optInt("connect_port", 443).toString(),
            "fakeSni" to obj.optString("fake_sni"),
            "listenPort" to obj.optInt("listen_port", 40443).toString(),
            "baseProfile" to obj.optString("base_profile")
        )
        val known = setOf("name", "base_profile", "connect_ip", "connect_port", "fake_sni", "listen_port")
        val preserved = obj.keys().asSequence().filter { it !in known }
            .map { "json.$it" to PreservedFields.jsonRaw(obj.opt(it)) }.toList()
        return finish(ManualProtocol.SNI_SPOOF, values, preserved)
    }

    private fun decodeSoarLink(raw: String): Decoded? {
        // whitedns.profile form: all soarSettings keys are editable fields.
        WhiteDnsProfiles.decode(raw)?.let { white ->
            val values = LinkedHashMap(white.values)
            values["__format"] = "whitedns"
            values["__scheme"] = "soar"
            val decoded = finish(ManualProtocol.SOAR_LINK, values, white.preserved)
            val note = if (white.errors.isEmpty()) "" else white.errors.joinToString(" ")
            return if (note.isBlank()) decoded
            else decoded.copy(note = (decoded.note + " " + note).trim())
        }
        // Legacy URL form soar://domain?pk=...&resolvers=...#name
        val parsed = SoarProfile.parse(raw)
        if (parsed !is SoarProfile.Result.Ok) return null
        val p = parsed.data
        val values = linkedMapOf(
            "name" to p.name,
            "profileId" to "",
            "engine" to "soar",
            "schema" to "whitedns.profile",
            "version" to "1",
            "domain" to p.domain,
            "publicKey" to p.publicKey,
            "resolvers" to p.resolvers.joinToString("\n"),
            "country" to p.country,
            "__format" to "whitedns",
            "__scheme" to "soar"
        )
        for ((k, v) in p.settings) values["soar.$k"] = v
        return finish(ManualProtocol.SOAR_LINK, values, emptyList())
    }

    // ------------------------------------------------------------------ SlipNet

    /** Positional indices that have a real form field; everything else is preserved. */
    private val slipMapped = setOf(1, 2, 3, 4, 6, 7, 8, 9, 11, 12, 13, 15, 16, 17, 19, 21, 22,
        23, 24, 25, 26, 27, 39, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56,
        57, 58, 59, 60, 79, 80, 81, 82, 83)

    private fun decodeSlipNet(raw: String): Decoded {
        val token = raw.substringAfter("slipnet://").substringBefore('#')
            .replace("\r", "").replace("\n", "").replace(' ', '+')
        val bytes = runCatching { Base64.decode(token, Base64.DEFAULT) }.getOrNull()
            ?: runCatching {
                val padded = token + "=".repeat((4 - token.length % 4) % 4)
                Base64.decode(padded, Base64.URL_SAFE or Base64.NO_WRAP)
            }.getOrNull()
            ?: return Decoded(ManualProtocol.SLIPNET_SS, emptyMap(), true,
                "SlipNet payload is not valid Base64.")
        // No lock concept: owner lock / hidden resolver / sharing restriction
        // segments are cleared on decode, every segment stays editable.
        val unlocked = SlipNetSegments.unlock(
            SlipNetSegments.split(String(bytes, Charsets.UTF_8)))
        val split = unlocked.map { it.value }
        val version = split.firstOrNull()?.toIntOrNull()
        if (version == null || version < 1 || split.size < 11) {
            return Decoded(ManualProtocol.SLIPNET_SS, emptyMap(), true,
                "This SlipNet payload could not be read.")
        }
        val f = split.toMutableList()
        while (f.size < 84) f += ""

        val protocol = SlipNetManualProfile.modeOf.entries
            .firstOrNull { it.value == f[1].lowercase() }?.key
            ?: when (f[1].lowercase()) {
                "slipstream" -> ManualProtocol.SLIPNET_SS
                "slipstream_ssh" -> ManualProtocol.SLIPNET_SS_SSH
                else -> return Decoded(ManualProtocol.SLIPNET_SS, emptyMap(), true,
                    "This SlipNet protocol (${f[1]}) is not recognised by the importer.")
            }

        fun on(index: Int) = if (f.getOrNull(index) == "1") "on" else "off"
        fun unb64(index: Int) = decodeBase64(f.getOrNull(index).orEmpty()).orEmpty()

        // Resolver entries keep their full ip:port:extra form.
        val resolvers = f[4].split(',').map { it.trim() }.filter { it.isNotEmpty() }
            .joinToString("\n") { entry ->
                val parts = entry.split(':')
                when {
                    parts.size >= 3 -> entry
                    parts.size == 2 -> "$entry:0"
                    else -> "$entry:53:0"
                }
            }

        val values = linkedMapOf(
            "name" to f[2],
            "domain" to f[3],
            "resolvers" to resolvers,
            "congestion" to f[7].ifBlank { "bbr" },
            "listenAddress" to f[9].ifBlank { "127.0.0.1" },
            "dohUrl" to f[21].ifBlank { "https://dns.google/dns-query" },
            "dnsTransport" to f[22].ifBlank { "udp" },
            "resolverMode" to f[60].ifBlank { "roundrobin" },
            "keepAlive" to f[6].ifBlank { "5000" },
            "tcpListenPort" to f[8].ifBlank { "1080" },
            "dnsPayloadSize" to f.getOrNull(39).orEmpty().ifBlank { "0" },
            "socksUsername" to f[12],
            "socksPassword" to f[13],
            "publicKey" to f[11],
            "dnsttAuthoritative" to on(27),
            "torBridges" to unb64(26),
            "sshUsername" to f[15],
            "sshPassword" to f[16],
            "sshPort" to f[17].ifBlank { "22" },
            "sshHost" to f[19],
            "sshAuthType" to f[23].ifBlank { "password" },
            "sshPrivateKey" to unb64(24),
            "sshKeyPassphrase" to unb64(25),
            "sshTls" to on(50),
            "sshTlsSni" to f[51],
            "sshHttpProxyHost" to f[52],
            "sshHttpProxyPort" to f[53].ifBlank { "8080" },
            "sshHttpProxyCustomHost" to f[54],
            "sshWebSocket" to on(55),
            "sshWsPath" to f[56].ifBlank { "/" },
            "sshWsTls" to on(57),
            "sshWsHost" to f[58],
            "sshPayload" to unb64(59),
            "vaydnsCompat" to on(41),
            "vaydnsRecordType" to f[42].ifBlank { "txt" },
            "vaydnsMaxQname" to f[43].ifBlank { "101" },
            "vaydnsRps" to f[44].ifBlank { "0" },
            "vaydnsIdleTimeout" to f[45].ifBlank { "0" },
            "vaydnsKeepalive" to f[46].ifBlank { "0" },
            "vaydnsUdpTimeout" to f[47].ifBlank { "0" },
            "vaydnsMaxLabels" to f[48].ifBlank { "0" },
            "vaydnsClientId" to f[49].ifBlank { "0" },
            "soarDiscovery" to on(79),
            "soarCountry" to f[80],
            "soarTcpMode" to f[81].ifBlank { "auto" },
            "soarDiscoveryList" to f[82].ifBlank { "soar" },
            "soarDiscoveryCustom" to f[83]
        )
        val preserved = ArrayList<Pair<String, String>>()
        if (version != 30) preserved.add("slip.0" to version.toString())
        // Indices the builder regenerates with a fixed default are only
        // preserved when the original carries a different (custom) value.
        val slipDefaults = mapOf(
            5 to "0", 10 to "0", 18 to "0", 20 to "0", 28 to "443", 31 to "0",
            33 to "0", 34 to "0", 36 to "0", 38 to "0", 40 to f[8].ifBlank { "1080" },
            61 to "2", 63 to "tls", 64 to "ws", 65 to "/", 67 to "443", 68 to "1",
            69 to "micro", 70 to "300", 72 to "0", 73 to "1", 74 to "0", 75 to "8", 77 to "0",
            14 to if (f[15].isNotBlank() || f[19].isNotBlank()) "1" else "0"
        )
        for (i in split.indices) {
            if (i == 0 || i in slipMapped) continue
            if (split[i].isEmpty()) continue
            if (slipDefaults[i] == split[i]) continue
            preserved.add("slip.$i" to split[i])
        }
        return finish(protocol, values, preserved)
    }

    // ------------------------------------------------------------------ helpers

    private fun decodeWrapper(raw: String, prefix: String): JSONObject? = runCatching {
        val token = raw.trim().substring(prefix.length).substringBefore('#').trim()
        require(token.isNotEmpty())
        val padded = token + "=".repeat((4 - token.length % 4) % 4)
        JSONObject(String(Base64.decode(padded, Base64.URL_SAFE or Base64.NO_WRAP), Charsets.UTF_8))
    }.getOrNull()

    private fun tomlValue(config: String, key: String): String =
        Regex("(?im)^\\s*${Regex.escape(key)}\\s*=\\s*([^\\r\\n]+)")
            .find(config)?.groupValues?.get(1)?.trim()?.trim('"').orEmpty()

    private fun tomlString(config: String, key: String): String =
        Regex("(?im)^\\s*${Regex.escape(key)}\\s*=\\s*\"((?:\\\\.|[^\"])*)\"")
            .find(config)?.groupValues?.get(1)?.replace("\\\"", "\"")?.replace("\\\\", "\\").orEmpty()

    private fun tomlDomains(config: String): String {
        val line = Regex("(?im)^\\s*DOMAINS\\s*=\\s*\\[(.*?)]\\s*$")
            .find(config)?.groupValues?.get(1).orEmpty()
        return Regex("\"([^\"]+)\"").findAll(line).joinToString("\n") { it.groupValues[1] }
    }

    private fun splitEndpoint(value: String): Pair<String, String> {
        val v = value.trim()
        if (v.startsWith("[")) {
            val end = v.indexOf(']')
            if (end > 0) return v.substring(1, end) to v.substring(end + 1).removePrefix(":")
        }
        val i = v.lastIndexOf(':')
        return if (i > 0) v.substring(0, i) to v.substring(i + 1) else v to "51820"
    }

    private fun decodeBase64(value: String): String? = runCatching {
        String(Base64.decode(value, Base64.DEFAULT or Base64.URL_SAFE or Base64.NO_WRAP), Charsets.UTF_8)
    }.getOrNull()

    private fun percent(value: String): String =
        runCatching { URLDecoder.decode(value.replace("+", "%2B"), "UTF-8") }.getOrDefault(value)

    // --- SlipNet encrypted unlock (same public app key as SlipNetDecodeFallback) ---

    private const val SLIPNET_PUBLIC_KEY_HEX =
        "214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3"

    private fun decryptAndUnlockSlipNetEnc(raw: String): String? {
        val token = raw.substringAfter("://").substringBefore('#')
            .replace("%2B", "+", ignoreCase = true)
            .replace("%2F", "/", ignoreCase = true)
            .replace("%3D", "=", ignoreCase = true)
            .replace(' ', '+')
            .replace("\r", "").replace("\n", "").replace("\t", "")
        val compact = token.trim()
        if (compact.isEmpty()) return null
        val padded = compact + "=".repeat((4 - compact.length % 4) % 4)
        val data = listOf(
            Base64.NO_WRAP,
            Base64.URL_SAFE or Base64.NO_WRAP,
            Base64.DEFAULT,
            Base64.URL_SAFE or Base64.DEFAULT
        ).firstNotNullOfOrNull { mode ->
            runCatching { Base64.decode(padded, mode) }.getOrNull()?.takeIf { it.isNotEmpty() }
        } ?: return null

        if (data.size < 29 || data[0] != 0x01.toByte()) return null
        val nonce = data.copyOfRange(1, 13)
        val ciphertext = data.copyOfRange(13, data.size)
        val keyBytes = ByteArray(SLIPNET_PUBLIC_KEY_HEX.length / 2) { i ->
            SLIPNET_PUBLIC_KEY_HEX.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        val plaintext = runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"),
                GCMParameterSpec(128, nonce))
            cipher.doFinal(ciphertext)
        }.getOrNull() ?: return null

        val plain = runCatching {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(plaintext)).toString()
        }.getOrNull() ?: return null

        if (plain.isBlank() || plain.contains('\u0000')) return null
        val parts = plain.trimEnd('|').split('|').toMutableList()
        if (parts.isEmpty() || parts[0].toIntOrNull() == null) return null

        if (parts.size > 37) {
            val mainResolver = parts.getOrNull(4)?.trim().orEmpty()
            val hiddenResolver = parts.getOrNull(37)?.trim().orEmpty()
            if (mainResolver.isEmpty() && hiddenResolver.isNotEmpty()) parts[4] = hiddenResolver
        }
        if (parts.size > 31) parts[31] = "0"
        if (parts.size > 32) parts[32] = ""
        if (parts.size > 36) parts[36] = "0"
        if (parts.size > 37) parts[37] = ""

        val unlocked = parts.joinToString("|") + "|"
        val encoded = Base64.encodeToString(unlocked.toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
        return "slipnet://$encoded"
    }
}
