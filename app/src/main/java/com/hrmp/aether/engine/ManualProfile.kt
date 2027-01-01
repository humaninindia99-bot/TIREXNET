package com.tirexnet.app.engine

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

enum class ManualProtocol(val label: String, val group: String) {
    VLESS("VLESS", "Xray"), VMESS("VMess", "Xray"), TROJAN("Trojan", "Xray"),
    SHADOWSOCKS("Shadowsocks", "Xray"), XRAY_JSON("Xray JSON", "Xray"),
    SOCKS("SOCKS5 proxy", "Proxy"), HTTP_PROXY("HTTP / HTTPS proxy", "Proxy"),
    WIREGUARD("WireGuard", "VPN"), AMNEZIAWG("AmneziaWG", "VPN"), OPENVPN("OpenVPN", "VPN"),
    SLIPNET_SS("Slipstream", "SlipNet"), SLIPNET_SS_SSH("Slipstream + SSH", "SlipNet"),
    SLIPNET_DNSTT("DNSTT", "SlipNet"), SLIPNET_DNSTT_SSH("DNSTT + SSH", "SlipNet"),
    SLIPNET_VAYDNS("VayDNS", "SlipNet"), SLIPNET_VAYDNS_SSH("VayDNS + SSH", "SlipNet"),
    SLIPNET_SOAR("Soar", "SlipNet"), SLIPNET_SOAR_SSH("Soar + SSH", "SlipNet"),
    SLIPNET_NOIZDNS("NoizDNS", "SlipNet"), SLIPNET_NOIZDNS_SSH("NoizDNS + SSH", "SlipNet"),
    SLIPNET_SAYEDNS("SayeDNS", "SlipNet"), SLIPNET_SAYEDNS_SSH("SayeDNS + SSH", "SlipNet"),
    SLIPNET_SSH("SSH", "SlipNet"), SLIPNET_DOH("DoH", "SlipNet"),
    SLIPNET_SNOWFLAKE("Snowflake / Tor", "SlipNet"), SLIPNET_NAIVE("NaiveProxy", "SlipNet"),
    SLIPNET_NAIVE_SSH("NaiveProxy + SSH", "SlipNet"), SLIPNET_SOCKS5("SOCKS5", "SlipNet"),
    SLIPNET_VLESS("VLESS (SlipNet)", "SlipNet"),
    SOAR_LINK("Soar (soar://)", "DNS Tunnel"),
    TIREXNET_DNS("TirexNet DNS", "DNS Tunnel"),
    MASTERDNS("MasterDNS", "DNS Tunnel"), STORMDNS("StormDNS", "DNS Tunnel"),
    COTTENDNS("CottenDNS", "DNS Tunnel"),
    MHRV("MHRV", "Other"), DNS_CHANGER("DNS Changer", "Other"),
    SNI_SPOOF("Patterniha SNI", "Other"),
    THEFEED("TheFeed", "Feed");

    val isSlipNet: Boolean get() = group == "SlipNet"

    companion object {
        val groups: List<String> get() = values().map { it.group }.distinct()
    }
}

enum class FieldKind { TEXT, NUMBER, SECRET, CHOICE, MULTILINE, MULTI_CHOICE }

data class FieldSpec(
    val key: String,
    val label: String,
    val kind: FieldKind = FieldKind.TEXT,
    val required: Boolean = false,
    val hint: String = "",
    val choices: List<String> = emptyList(),
    val default: String = "",
    val showWhen: ((Map<String, String>) -> Boolean)? = null,
    val section: String = ""
)

sealed class ManualOutcome {
    data class Ok(val raw: String, val name: String) : ManualOutcome()
    data class Invalid(val key: String, val message: String) : ManualOutcome()
}

/**
 * Unknown / vendor fields of a decoded profile, kept verbatim and editable.
 *
 * Stored in the values map under [KEY] as one `key=value` entry per line.
 * Keys are namespaced by where they belong on rebuild:
 *  - `query.<name>`   extra URI query parameter (duplicates kept, in order)
 *  - `json.<name>`    extra JSON key (value is the raw JSON representation)
 *  - `json.wrapper.<name>` / `json.config.<name>` / `json.root|profile|server|settings.<name>`
 *  - `toml.<KEY>`     extra TOML line (value is the raw TOML right-hand side)
 *  - `wg.Interface.<Key>` / `wg.Peer.<Key>`  extra WireGuard lines
 *  - `slip.<index>`   extra SlipNet positional field
 *  - `uri.path`       non-empty URI path component
 * Values escape `\`, newline and carriage return so every entry stays one line.
 * Nothing here is dropped on save: [ManualProfile.build] re-applies every entry.
 */
object PreservedFields {
    const val KEY = "__preserved"

    fun encode(entries: List<Pair<String, String>>): String =
        entries.joinToString("\n") { "${it.first}=${escape(it.second)}" }

    fun parse(values: Map<String, String>): List<Pair<String, String>> = parseText(values[KEY].orEmpty())

    fun parseText(text: String): List<Pair<String, String>> =
        text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() && it.contains('=') }
            .map { it.substringBefore('=') to unescape(it.substringAfter('=')) }.toList()

    fun withEntry(values: MutableMap<String, String>, entries: List<Pair<String, String>>) {
        if (entries.isNotEmpty()) values[KEY] = encode(entries)
    }

    /** Extra JSON keys for [prefix] (e.g. "json." or "json.wrapper.") as a JSONObject. */
    fun jsonExtras(values: Map<String, String>, prefix: String): JSONObject {
        val obj = JSONObject()
        for ((k, v) in parse(values)) {
            if (!k.startsWith(prefix)) continue
            val name = k.removePrefix(prefix)
            if (name.isEmpty() || name.contains('.')) continue
            obj.put(name, runCatching { JSONTokener(v).nextValue() }.getOrDefault(v))
        }
        return obj
    }

    /** Raw JSON representation of a decoded value, so types survive the round trip. */
    fun jsonRaw(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is String -> JSONObject.quote(value)
        else -> value.toString()
    }

    fun escape(s: String): String =
        s.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")

    fun unescape(s: String): String {
        val sb = StringBuilder()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && i + 1 < s.length) {
                when (s[i + 1]) {
                    'n' -> sb.append('\n')
                    'r' -> sb.append('\r')
                    '\\' -> sb.append('\\')
                    else -> { sb.append(c); sb.append(s[i + 1]) }
                }
                i += 2
            } else { sb.append(c); i++ }
        }
        return sb.toString()
    }
}

/**
 * Builds the same raw formats the importers/engines already understand, so
 * nothing new is needed downstream. Every section of every supported format
 * is a form field; anything the form does not know is carried in
 * [PreservedFields] and written back exactly, so editing never drops data.
 */
object ManualProfile {

    private val tlsOrReality: (Map<String, String>) -> Boolean =
        { it["security"] == "tls" || it["security"] == "reality" }

    fun fields(p: ManualProtocol): List<FieldSpec> {
        val name = FieldSpec("name", "Profile name", hint = "Shown in your server list", section = "Profile")
        val address = FieldSpec("address", "Server address", required = true, hint = "domain or IP", section = "Server")
        val port = FieldSpec("port", "Port", FieldKind.NUMBER, required = true, hint = "443", default = "443")
        val transport = listOf(
            FieldSpec("network", "Network / transport", FieldKind.CHOICE,
                choices = listOf("tcp", "ws", "grpc", "http", "xhttp", "splithttp", "httpupgrade", "kcp", "quic", "raw"),
                default = "tcp", section = "Transport"),
            FieldSpec("headerType", "Header type", hint = "none / http / srtp … (optional)"),
            FieldSpec("path", "Path", hint = "/", showWhen = { it["network"] != "tcp" && it["network"] != "raw" }),
            FieldSpec("hostHeader", "Host header", hint = "optional",
                showWhen = { it["network"] in setOf("ws", "http", "xhttp", "splithttp", "httpupgrade") }),
            FieldSpec("serviceName", "gRPC service name", hint = "optional", showWhen = { it["network"] == "grpc" }),
            FieldSpec("mode", "Transport mode", hint = "auto / packet-up / stream-up (xhttp, optional)",
                showWhen = { it["network"] in setOf("xhttp", "splithttp", "grpc") }),
            FieldSpec("authority", "Authority", hint = "optional (grpc / xhttp)",
                showWhen = { it["network"] in setOf("grpc", "xhttp", "splithttp") }),
            FieldSpec("seed", "KCP seed", FieldKind.SECRET, hint = "optional", showWhen = { it["network"] == "kcp" })
        )
        val tls = listOf(
            FieldSpec("security", "Security", FieldKind.CHOICE, choices = listOf("none", "tls", "reality"),
                default = "tls", section = "TLS & Reality"),
            FieldSpec("sni", "SNI / server name", hint = "optional", showWhen = tlsOrReality),
            FieldSpec("fp", "Fingerprint", FieldKind.CHOICE,
                choices = listOf("chrome", "firefox", "safari", "ios", "android", "random", "randomized"),
                default = "chrome", showWhen = tlsOrReality),
            FieldSpec("alpn", "ALPN", hint = "h2,http/1.1 (optional)", showWhen = { it["security"] == "tls" }),
            FieldSpec("pbk", "Reality public key", FieldKind.SECRET, required = true,
                showWhen = { it["security"] == "reality" }),
            FieldSpec("sid", "Reality short ID", hint = "optional", showWhen = { it["security"] == "reality" }),
            FieldSpec("spx", "Reality spider X", hint = "optional", showWhen = { it["security"] == "reality" })
        )
        val result = when (p) {
            ManualProtocol.VLESS -> listOf(name, address, port,
                FieldSpec("uuid", "UUID", FieldKind.SECRET, required = true,
                    hint = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", section = "Credentials"),
                FieldSpec("encryption", "Encryption", hint = "none", default = "none"),
                FieldSpec("flow", "Flow", FieldKind.CHOICE, choices = listOf("", "xtls-rprx-vision"), default = "")
            ) + transport + tls
            ManualProtocol.VMESS -> listOf(name, address, port,
                FieldSpec("uuid", "UUID", FieldKind.SECRET, required = true, section = "Credentials"),
                FieldSpec("aid", "Alter ID", FieldKind.NUMBER, hint = "0", default = "0"),
                FieldSpec("cipher", "Encryption", FieldKind.CHOICE,
                    choices = listOf("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"), default = "auto"),
                FieldSpec("version", "VMess link version", hint = "2", default = "2")
            ) + transport + listOf(
                FieldSpec("security", "TLS", FieldKind.CHOICE, choices = listOf("none", "tls"),
                    default = "tls", section = "TLS & Reality"),
                FieldSpec("sni", "SNI / server name", hint = "optional", showWhen = { it["security"] == "tls" }),
                FieldSpec("fp", "Fingerprint", hint = "optional", showWhen = { it["security"] == "tls" }),
                FieldSpec("alpn", "ALPN", hint = "optional", showWhen = { it["security"] == "tls" }),
                FieldSpec("flow", "Flow", hint = "optional (xtls-rprx-vision)")
            )
            ManualProtocol.TROJAN -> listOf(name, address, port,
                FieldSpec("password", "Password", FieldKind.SECRET, required = true, section = "Credentials")
            ) + transport + tls
            ManualProtocol.SHADOWSOCKS -> listOf(name, address, port,
                FieldSpec("method", "Encryption method", FieldKind.CHOICE, required = true, section = "Credentials",
                    choices = listOf("aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305",
                        "2022-blake3-aes-256-gcm", "2022-blake3-aes-128-gcm", "2022-blake3-chacha20-poly1305",
                        "xchacha20-ietf-poly1305", "none"),
                    default = "aes-256-gcm"),
                FieldSpec("password", "Password", FieldKind.SECRET, required = true),
                FieldSpec("plugin", "Plugin", hint = "obfs-local;obfs=http;obfs-host=… (optional)", section = "Plugin")
            )
            ManualProtocol.SOCKS -> listOf(name,
                FieldSpec("scheme", "Proxy scheme", FieldKind.CHOICE, section = "Server",
                    choices = listOf("socks5", "socks", "socks5h"), default = "socks5",
                    hint = "socks5h = DNS resolved by the proxy"),
                address.copy(section = ""), port.copy(hint = "1080", default = "1080"),
                FieldSpec("username", "Username", section = "Credentials", hint = "optional"),
                FieldSpec("password", "Password", FieldKind.SECRET, hint = "optional")
            )
            ManualProtocol.HTTP_PROXY -> listOf(name,
                FieldSpec("scheme", "Proxy scheme", FieldKind.CHOICE, section = "Server",
                    choices = listOf("http", "https"), default = "http",
                    hint = "https = TLS connection to the proxy itself"),
                address.copy(section = ""), port.copy(hint = "8080", default = "8080"),
                FieldSpec("username", "Username", section = "Credentials", hint = "optional"),
                FieldSpec("password", "Password", FieldKind.SECRET, hint = "optional"),
                FieldSpec("sni", "TLS SNI / server name", section = "TLS to proxy",
                    hint = "optional; defaults to the proxy host",
                    showWhen = { it["scheme"] == "https" }),
                FieldSpec("allowInsecure", "Allow insecure TLS (legacy flag)", FieldKind.CHOICE,
                    choices = listOf("false", "true"), default = "false",
                    hint = "Kept in the link; current Xray ignores it — pin the cert below for self-signed proxies",
                    showWhen = { it["scheme"] == "https" }),
                FieldSpec("pinnedPeerCertSha256", "Pinned cert SHA-256 (pcs)", FieldKind.SECRET,
                    hint = "64 hex chars; trusts a self-signed proxy cert",
                    showWhen = { it["scheme"] == "https" }),
                FieldSpec("verifyPeerCertByName", "Verify cert by name (vcn)",
                    hint = "Name the certificate is verified against (optional)",
                    showWhen = { it["scheme"] == "https" }),
                FieldSpec("alpn", "ALPN", hint = "h2,http/1.1 (optional)",
                    showWhen = { it["scheme"] == "https" }),
                FieldSpec("fp", "Fingerprint", hint = "chrome (optional)",
                    showWhen = { it["scheme"] == "https" })
            )
            ManualProtocol.XRAY_JSON -> listOf(name,
                FieldSpec("xrayProtocol", "Outbound protocol", FieldKind.CHOICE, section = "Server",
                    choices = listOf("vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard"),
                    default = "vless"),
                address.copy(section = ""), port,
                FieldSpec("uuid", "UUID / user ID", FieldKind.SECRET, section = "Credentials",
                    showWhen = { it["xrayProtocol"] in setOf("vless", "vmess", "socks", "http", "") }),
                FieldSpec("password", "Password", FieldKind.SECRET,
                    showWhen = { it["xrayProtocol"] in setOf("trojan", "shadowsocks", "socks", "http") }),
                FieldSpec("method", "Encryption method", hint = "aes-256-gcm (Shadowsocks)",
                    showWhen = { it["xrayProtocol"] == "shadowsocks" }),
                FieldSpec("flow", "Flow", hint = "xtls-rprx-vision (optional)",
                    showWhen = { it["xrayProtocol"] == "vless" })
            ) + transport + tls + listOf(
                FieldSpec("__xrayJson", "Full Xray JSON", FieldKind.MULTILINE, section = "Advanced JSON",
                    hint = "Every other section (inbounds, routing, dns, extra outbounds…) is kept exactly as written here. The fields above edit the first proxy outbound inside it.")
            )
            ManualProtocol.WIREGUARD, ManualProtocol.AMNEZIAWG -> {
                val base = listOf(name, address, port.copy(hint = "51820", default = "51820"),
                    FieldSpec("privateKey", "Interface private key", FieldKind.SECRET, required = true,
                        hint = "base64, 44 characters", section = "Interface"),
                    FieldSpec("localAddress", "Interface address", required = true, hint = "10.0.0.2/32"),
                    FieldSpec("dns", "DNS", hint = "1.1.1.1 (optional)"),
                    FieldSpec("mtu", "MTU", FieldKind.NUMBER, hint = "optional"),
                    FieldSpec("listenPort", "Listen port", FieldKind.NUMBER, hint = "optional"),
                    FieldSpec("table", "Routing table", hint = "auto / off / number (optional)"),
                    FieldSpec("saveConfig", "Save config", FieldKind.CHOICE, choices = listOf("", "true", "false"), default = ""),
                    FieldSpec("preUp", "PreUp command", hint = "optional"),
                    FieldSpec("postUp", "PostUp command", hint = "optional"),
                    FieldSpec("preDown", "PreDown command", hint = "optional"),
                    FieldSpec("postDown", "PostDown command", hint = "optional"),
                    FieldSpec("publicKey", "Peer public key", required = true,
                        hint = "base64, 44 characters", section = "Peer"),
                    FieldSpec("presharedKey", "Preshared key", FieldKind.SECRET, hint = "optional"),
                    FieldSpec("allowedIps", "Allowed IPs", hint = "0.0.0.0/0, ::/0", default = "0.0.0.0/0, ::/0"),
                    FieldSpec("keepalive", "Persistent keepalive", FieldKind.NUMBER, hint = "25 (optional)"),
                    FieldSpec("extraPeers", "Additional [Peer] sections", FieldKind.MULTILINE, section = "Extra peers",
                        hint = "Extra peers from the original file, kept exactly. Leave empty for a single-peer profile.",
                        showWhen = { !it["extraPeers"].isNullOrBlank() })
                )
                val awg = listOf("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
                    "I1", "I2", "I3", "I4", "I5")
                    .map { FieldSpec("awg$it", it, FieldKind.TEXT, hint = "optional",
                        section = if (it == "Jc") "AmneziaWG obfuscation" else "") }
                if (p == ManualProtocol.AMNEZIAWG) base + awg else base
            }
            ManualProtocol.OPENVPN -> listOf(name, address, port.copy(hint = "1194", default = "1194"),
                FieldSpec("proto", "Protocol", FieldKind.CHOICE, section = "Server",
                    choices = listOf("udp", "tcp", "udp4", "tcp4", "udp6", "tcp6"), default = "udp"),
                FieldSpec("__ovpn", "Full OpenVPN config", FieldKind.MULTILINE, section = "Advanced config",
                    hint = "Certificates, keys and every other directive are kept exactly as written here. The fields above edit the remote line.")
            )
            ManualProtocol.SLIPNET_SS, ManualProtocol.SLIPNET_SS_SSH,
            ManualProtocol.SLIPNET_DNSTT, ManualProtocol.SLIPNET_DNSTT_SSH,
            ManualProtocol.SLIPNET_VAYDNS, ManualProtocol.SLIPNET_VAYDNS_SSH,
            ManualProtocol.SLIPNET_SOAR, ManualProtocol.SLIPNET_SOAR_SSH,
            ManualProtocol.SLIPNET_NOIZDNS, ManualProtocol.SLIPNET_NOIZDNS_SSH,
            ManualProtocol.SLIPNET_SAYEDNS, ManualProtocol.SLIPNET_SAYEDNS_SSH,
            ManualProtocol.SLIPNET_SSH, ManualProtocol.SLIPNET_DOH,
            ManualProtocol.SLIPNET_SNOWFLAKE, ManualProtocol.SLIPNET_NAIVE,
            ManualProtocol.SLIPNET_NAIVE_SSH, ManualProtocol.SLIPNET_SOCKS5,
            ManualProtocol.SLIPNET_VLESS ->
                SlipNetManualProfile.fields(p, name).map { it.copy(section = slipNetSection(it.key)) }
                    .sortedBy { SLIPNET_SECTION_ORDER.indexOf(it.section).let { i -> if (i < 0) 99 else i } }
            ManualProtocol.THEFEED -> listOf(
                name,
                FieldSpec("scheme", "Config scheme", FieldKind.CHOICE, section = "Server",
                    choices = listOf("thefeed", "tirexnet-feed"), default = "thefeed",
                    hint = "thefeed:// (TheFeed) or tirexnet://feed/ (TirexNet)"),
                FieldSpec("domain", "Feed domain", required = true, section = "Server",
                    hint = "NS-delegated feed subdomain, e.g. f.example.com"),
                FieldSpec("key", "Feed key / passphrase", FieldKind.SECRET, required = true,
                    section = "Credentials"),
                FieldSpec("serverKey", "Server key (sk=)", FieldKind.SECRET, section = "Credentials",
                    hint = "Pinned ed25519 public key, base64url (optional but recommended)"),
                FieldSpec("extraDomains", "Extra feed domains (d=)", FieldKind.MULTILINE,
                    section = "Domains", hint = "One per line (optional)"),
                FieldSpec("chatDomains", "Chat domains (c=)", FieldKind.MULTILINE,
                    hint = "One per line (optional)"),
                FieldSpec("mtprotoDomains", "Telegram MTProto domains (m=)", FieldKind.MULTILINE,
                    hint = "One per line (optional)"),
                FieldSpec("apiBase", "API base (api=)", section = "Server",
                    hint = "http://host:2088 (optional; default is the TirexNet Feed server)"),
                FieldSpec("resolvers", "Bootstrap resolvers (r=)", FieldKind.MULTILINE,
                    section = "DNS", hint = "One IP or IP:port per line",
                    default = "1.1.1.1\n8.8.8.8")
            )
            ManualProtocol.SOAR_LINK -> whiteDnsFields("soar")
            ManualProtocol.TIREXNET_DNS -> tirexNetDnsFields()
            ManualProtocol.MASTERDNS -> listOf(
                FieldSpec("__format", "Profile format", FieldKind.CHOICE, section = "Profile",
                    choices = listOf("flat", "whitedns"), default = "flat",
                    hint = "flat = TIREXNET wrapper, whitedns = whitedns.profile link"),
                name.copy(showWhen = { it["__format"] != "whitedns" }),
                FieldSpec("domains", "Tunnel domains", FieldKind.MULTILINE, required = true, section = "Server",
                    hint = "One domain per line; must match the MasterDNS server"),
                FieldSpec("encryption", "Data encryption", FieldKind.CHOICE,
                    choices = listOf("0", "1", "2", "3", "4", "5"), default = "1"),
                FieldSpec("encryptionKey", "Shared encryption key", FieldKind.SECRET, required = true,
                    showWhen = { it["encryption"] != "0" }),
                FieldSpec("resolvers", "DNS resolvers", FieldKind.MULTILINE, required = true, section = "DNS",
                    hint = "One IP, IP:port or CIDR per line", default = "1.1.1.1:53\n8.8.8.8:53"),
                FieldSpec("listenPort", "Local SOCKS5 port", FieldKind.NUMBER, required = true,
                    hint = "18000", default = "18000", section = "Performance"),
                FieldSpec("workers", "Workers", FieldKind.NUMBER, hint = "1-32", default = "4"),
                FieldSpec("mtu", "MTU", FieldKind.NUMBER, hint = "576-9000", default = "1280"),
                FieldSpec("logLevel", "Log level", FieldKind.CHOICE,
                    choices = listOf("ERROR", "WARN", "INFO", "DEBUG"), default = "WARN")
            ) + whiteDnsFields("masterdns") { it["__format"] == "whitedns" }
            ManualProtocol.MHRV -> listOf(
                name,
                FieldSpec("mode", "MHRV mode", FieldKind.CHOICE, section = "Server",
                    choices = listOf("apps_script", "direct"), default = "apps_script"),
                FieldSpec("scriptIds", "Google Apps Script deployment IDs / URLs", FieldKind.MULTILINE,
                    required = true, hint = "One per line: https://script.google.com/macros/s/.../exec",
                    showWhen = { it["mode"] != "direct" }),
                FieldSpec("authKey", "MHRV authentication key", FieldKind.SECRET, required = true,
                    showWhen = { it["mode"] != "direct" }),
                FieldSpec("googleIp", "Google edge IPv4", required = true, hint = "216.239.38.120",
                    default = "216.239.38.120"),
                FieldSpec("frontDomain", "Front SNI domain", required = true, hint = "www.google.com",
                    default = "www.google.com"),
                FieldSpec("sniHosts", "SNI rotation pool (optional)", hint = "www.google.com,mail.google.com"),
                FieldSpec("listenHost", "Listen host", hint = "127.0.0.1", default = "127.0.0.1",
                    section = "Local runtime"),
                FieldSpec("listenPort", "Listen port", FieldKind.NUMBER, hint = "8080", default = "8080"),
                FieldSpec("socks5Port", "SOCKS5 port", FieldKind.NUMBER, hint = "1081", default = "1081"),
                FieldSpec("verifySsl", "Verify SSL", FieldKind.CHOICE, choices = listOf("true", "false"),
                    default = "true"),
                FieldSpec("fetchIpsFromApi", "Fetch IPs from API", FieldKind.CHOICE,
                    choices = listOf("true", "false"), default = "false"),
                FieldSpec("maxIpsToScan", "Max IPs to scan", FieldKind.NUMBER, hint = "20", default = "20")
            )
            ManualProtocol.STORMDNS -> listOf(
                name,
                FieldSpec("domains", "Tunnel domains", FieldKind.MULTILINE, required = true, section = "Server",
                    hint = "One domain per line; must match the StormDNS server"),
                FieldSpec("encryption", "Data encryption", FieldKind.CHOICE,
                    choices = listOf("0", "1", "2", "3", "4", "5"), default = "1"),
                FieldSpec("encryptionKey", "Shared encryption key", FieldKind.SECRET, required = true),
                FieldSpec("resolvers", "DNS resolvers", FieldKind.MULTILINE, required = true, section = "DNS",
                    hint = "One IP or IP:port per line", default = "1.1.1.1:53\n8.8.8.8:53"),
                FieldSpec("listenPort", "Local SOCKS5 port", FieldKind.NUMBER, required = true,
                    hint = "18000", default = "18000", section = "Performance")
            )
            ManualProtocol.COTTENDNS -> listOf(
                FieldSpec("__format", "Profile format", FieldKind.CHOICE, section = "Profile",
                    choices = listOf("flat", "whitedns"), default = "flat",
                    hint = "flat = TIREXNET wrapper, whitedns = whitedns.profile link"),
                name.copy(showWhen = { it["__format"] != "whitedns" }),
                FieldSpec("domains", "Tunnel domains", FieldKind.MULTILINE, required = true, section = "Server",
                    hint = "One domain per line; must match the CottenDNS server"),
                FieldSpec("encryption", "Data encryption (legacy mode)", FieldKind.CHOICE,
                    choices = listOf("0", "1", "2", "3", "4", "5"), default = "3"),
                FieldSpec("encryptionKey", "Shared encryption key", FieldKind.SECRET, required = true),
                FieldSpec("resolvers", "DNS resolvers", FieldKind.MULTILINE, required = true, section = "DNS",
                    hint = "One IP or IP:port per line", default = "1.1.1.1:53\n8.8.8.8:53"),
                FieldSpec("tunnelMode", "Tunnel mode", FieldKind.CHOICE, section = "Engine",
                    choices = listOf("legacy", "cottenmax"), default = "legacy"),
                FieldSpec("resolverTransport", "Resolver transport", FieldKind.CHOICE,
                    choices = listOf("auto", "udp", "tcp", "dot", "doh", "doh3", "doq"), default = "auto"),
                FieldSpec("preset", "Config preset", FieldKind.CHOICE,
                    choices = listOf("speed", "survival", "tcp-survival", "low-bandwidth"), default = "speed"),
                FieldSpec("listenPort", "Local SOCKS5 port", FieldKind.NUMBER, required = true,
                    hint = "18000", default = "18000")
            ) + whiteDnsFields("cottendns") { it["__format"] == "whitedns" }
            ManualProtocol.DNS_CHANGER -> listOf(
                name,
                FieldSpec("ipv4Primary", "IPv4 Primary", hint = "1.1.1.1", default = "1.1.1.1", section = "DNS servers"),
                FieldSpec("ipv4Secondary", "IPv4 Secondary", hint = "1.0.0.1", default = "1.0.0.1"),
                FieldSpec("ipv6Primary", "IPv6 Primary", hint = "2606:4700:4700::1111",
                    default = "2606:4700:4700::1111"),
                FieldSpec("ipv6Secondary", "IPv6 Secondary", hint = "2606:4700:4700::1001",
                    default = "2606:4700:4700::1001"),
                FieldSpec("version", "Profile version", FieldKind.NUMBER, hint = "1", default = "1",
                    section = "Profile format")
            )
            ManualProtocol.SNI_SPOOF -> listOf(
                name,
                FieldSpec("connectIp", "Connect IP", required = true, section = "Server", hint = "1.2.3.4"),
                FieldSpec("connectPort", "Connect port", FieldKind.NUMBER, required = true,
                    hint = "443", default = "443"),
                FieldSpec("fakeSni", "Fake SNI", required = true, hint = "www.google.com"),
                FieldSpec("listenPort", "Local relay port", FieldKind.NUMBER, hint = "40443", default = "40443"),
                FieldSpec("baseProfile", "Base Xray profile", FieldKind.MULTILINE, required = true,
                    section = "Base profile",
                    hint = "vless:// / trojan:// / vmess:// link or Xray JSON the relay wraps")
            )
        }
        // Flat Cotten/MasterDNS fields hide when the whitedns.profile form
        // is selected (and vice versa via their own showWhen).
        if (p == ManualProtocol.COTTENDNS || p == ManualProtocol.MASTERDNS) {
            return result.map { f ->
                when {
                    f.key == "__format" -> f
                    // whitedns fields already carry their own showWhen
                    f.showWhen != null && f.section in setOf("Profile", "Server", "DNS", "Profile format", "Soar settings") && f.key in WHITEDNS_KEYS -> f
                    f.showWhen != null -> {
                        val inner = f.showWhen
                        f.copy(showWhen = { it["__format"] != "whitedns" && inner.invoke(it) })
                    }
                    else -> f.copy(showWhen = { it["__format"] != "whitedns" })
                }
            }
        }
        return result
    }

    private val WHITEDNS_KEYS = setOf(
        "name", "profileId", "domain", "engine", "encryptionMethod",
        "encryptionKey", "resolvers", "country", "schema", "version"
    )

    /** WhiteDNS-family form fields (soar/cotten/master whitedns.profile). */
    private fun whiteDnsFields(
        scheme: String,
        showWhen: ((Map<String, String>) -> Boolean)? = null
    ): List<FieldSpec> = WhiteDnsProfiles.fieldSpecs(scheme).map { s ->
        FieldSpec(
            key = s.key, label = s.label,
            kind = when (s.kind) {
                "secret" -> FieldKind.SECRET
                "number" -> FieldKind.NUMBER
                "multiline" -> FieldKind.MULTILINE
                "choice" -> FieldKind.CHOICE
                "multi_choice" -> FieldKind.MULTI_CHOICE
                else -> FieldKind.TEXT
            },
            required = s.required,
            hint = when (s.key) {
                "domain" -> "Tunnel domain from the profile"
                "publicKey" -> "32-byte base64 key (standard or url-safe)"
                "resolvers" -> "One resolver IP or IP:port per line"
                "country" -> "IR (optional)"
                else -> ""
            },
            choices = s.choices,
            default = when (s.key) {
                "resolvers" -> "1.1.1.1:53\n8.8.8.8:53"
                "schema" -> "whitedns.profile"
                "version" -> "1"
                "encryptionMethod" -> if (scheme == "cottendns") "3" else "1"
                "engine" -> scheme
                else -> ""
            },
            showWhen = showWhen,
            section = s.section
        )
    }

    /** TirexNet DNS form fields from the dedicated settings model (v3). */
    private fun tirexNetDnsFields(): List<FieldSpec> {
        val defaults = TirexNetDnsSettings().toValues()
        return TirexNetDnsSettings.fieldSpecs.map { s ->
            FieldSpec(
                key = s.key, label = s.label,
                kind = when (s.kind) {
                    "secret" -> FieldKind.SECRET
                    "number" -> FieldKind.NUMBER
                    "multiline" -> FieldKind.MULTILINE
                    "choice" -> FieldKind.CHOICE
                    "multi_choice" -> FieldKind.MULTI_CHOICE
                    else -> FieldKind.TEXT
                },
                required = s.required,
                hint = when (s.key) {
                    "domain" -> "t.hrm.qzz.io"
                    "pubkey" -> "base64url, 32-byte X25519 key from the panel"
                    "token" -> "Token from the TirexNet DNS panel (never share it)"
                    "resolvers" -> "One resolver IP per line"
                    "queryTypes" -> "Tap to toggle; number = rotation order"
                    else -> ""
                },
                choices = s.choices,
                default = when (s.key) {
                    "name", "domain", "pubkey", "token" -> ""
                    else -> defaults[s.key].orEmpty()
                },
                section = s.section
            )
        }
    }
    fun build(p: ManualProtocol, values: Map<String, String>): ManualOutcome {
        val v = values.mapValues { it.value.trim() }
        for (f in fields(p)) {
            if (f.showWhen != null && !f.showWhen.invoke(v)) continue
            val value = v[f.key].orEmpty()
            if (f.required && value.isEmpty()) return ManualOutcome.Invalid(f.key, "${f.label} is required.")
        }
        val name = v["name"].orEmpty()
        if (p.isSlipNet) return buildSlipNet(p, v, name)
        when (p) {
            ManualProtocol.MASTERDNS -> return buildMasterDns(v, name)
            ManualProtocol.MHRV -> return buildMhrv(v, name)
            ManualProtocol.STORMDNS -> return buildStormDns(v, name)
            ManualProtocol.COTTENDNS -> return buildCottenDns(v, name)
            ManualProtocol.TIREXNET_DNS -> return buildTirexNetDns(v, name)
            ManualProtocol.THEFEED -> return buildTheFeed(v, name)
            ManualProtocol.SOAR_LINK -> return buildSoarLink(v, name)
            ManualProtocol.XRAY_JSON -> return buildXrayJson(v, name)
            ManualProtocol.OPENVPN -> return buildOpenVpn(v, name)
            ManualProtocol.SNI_SPOOF -> return buildSniSpoof(v, name)
            ManualProtocol.DNS_CHANGER -> return buildDnsChanger(v, name)
            else -> Unit
        }

        val address = v["address"].orEmpty()
        if (!isValidHost(address)) return ManualOutcome.Invalid("address", "Server address must be a domain name or an IP address.")
        val port = v["port"]?.toIntOrNull()
        if (port == null || port !in 1..65535) return ManualOutcome.Invalid("port", "Port must be a number from 1 to 65535.")

        return when (p) {
            ManualProtocol.VLESS -> {
                val uuid = v["uuid"].orEmpty()
                if (!UUID_RE.matches(uuid)) return ManualOutcome.Invalid("uuid", "UUID format is not valid.")
                val q = LinkedHashMap<String, String>()
                q["encryption"] = v["encryption"].orEmpty().ifBlank { "none" }
                streamQuery(q, v)
                val uriPath = preservedUriPath(v)
                ManualOutcome.Ok("vless://$uuid@${hostForUri(address)}:$port$uriPath?${queryString(q, v)}#${enc(name)}", name)
            }
            ManualProtocol.TROJAN -> {
                val q = LinkedHashMap<String, String>()
                streamQuery(q, v)
                val uriPath = preservedUriPath(v)
                ManualOutcome.Ok("trojan://${enc(v["password"].orEmpty())}@${hostForUri(address)}:$port$uriPath?${queryString(q, v)}#${enc(name)}", name)
            }
            ManualProtocol.VMESS -> {
                val uuid = v["uuid"].orEmpty()
                if (!UUID_RE.matches(uuid)) return ManualOutcome.Invalid("uuid", "UUID format is not valid.")
                // Standard base64-JSON rebuild; unknown fields preserved.
                val preserved = PreservedFields.parse(v)
                    .filter { it.first.startsWith("json.") }
                ManualOutcome.Ok(VmessProfiles.rebuild(v, preserved), name)
            }
            ManualProtocol.SHADOWSOCKS -> {
                val userInfo = "${v["method"].orEmpty()}:${v["password"].orEmpty()}"
                val b64 = Base64.encodeToString(userInfo.toByteArray(StandardCharsets.UTF_8),
                    Base64.NO_WRAP or Base64.NO_PADDING or Base64.URL_SAFE)
                val query = ArrayList<Pair<String, String>>()
                v["plugin"]?.takeIf { it.isNotEmpty() }?.let { query.add("plugin" to it) }
                query.addAll(PreservedFields.parse(v).filter { it.first.startsWith("query.") }
                    .map { it.first.removePrefix("query.") to it.second })
                val qs = if (query.isEmpty()) "" else "?" + query.joinToString("&") { "${enc(it.first)}=${enc(it.second)}" }
                ManualOutcome.Ok("ss://$b64@${hostForUri(address)}:$port${preservedUriPath(v)}$qs#${enc(name)}", name)
            }
            ManualProtocol.WIREGUARD, ManualProtocol.AMNEZIAWG -> buildWireGuard(p, v, address, port, name)
            ManualProtocol.SOCKS, ManualProtocol.HTTP_PROXY -> {
                val scheme = v["scheme"].orEmpty().lowercase().ifBlank {
                    if (p == ManualProtocol.SOCKS) "socks5" else "http"
                }
                val valid = if (p == ManualProtocol.SOCKS)
                    scheme in setOf("socks", "socks5", "socks5h")
                else scheme in setOf("http", "https")
                if (!valid) return ManualOutcome.Invalid("scheme", "Proxy scheme is not valid.")
                // Known TLS-to-proxy query keys are written back whenever set,
                // even if the scheme was switched, so no section is dropped.
                val knownQuery = listOf(
                    "sni" to v["sni"].orEmpty(),
                    "allowInsecure" to v["allowInsecure"].orEmpty()
                        .takeIf { it.equals("true", true) }.orEmpty(),
                    "pcs" to v["pinnedPeerCertSha256"].orEmpty(),
                    "vcn" to v["verifyPeerCertByName"].orEmpty(),
                    "alpn" to v["alpn"].orEmpty(),
                    "fp" to v["fp"].orEmpty()
                )
                val raw = ProxyProfiles.buildUri(scheme, address, port,
                    v["username"].orEmpty(), v["password"].orEmpty(), name, knownQuery, v)
                if (ProxyProfiles.parse(raw) == null) {
                    ManualOutcome.Invalid("address", "The generated proxy link was rejected by the importer. Check the fields and try again.")
                } else ManualOutcome.Ok(raw, name)
            }
            else -> ManualOutcome.Invalid("name", "Profile settings are incomplete.")
        }
    }

    private val SLIPNET_SECTION_ORDER = listOf(
        "Profile", "Server key", "DNS", "Resolver discovery", "Tunnel tuning", "SSH account", "SSH transport"
    )

    private fun slipNetSection(key: String): String = when {
        key == "name" || key == "domain" -> "Profile"
        key == "publicKey" || key.startsWith("dnstt") -> "Server key"
        key.startsWith("soar") -> "Resolver discovery"
        key == "resolvers" || key == "dnsTransport" || key == "resolverMode" ||
            key == "dnsPayloadSize" || key == "vaydnsRecordType" || key == "vaydnsMaxQname" ||
            key == "dohUrl" -> "DNS"
        key.startsWith("vaydns") || key == "keepAlive" || key == "tcpListenPort" ||
            key == "congestion" || key == "listenAddress" || key == "torBridges" -> "Tunnel tuning"
        key == "sshTls" || key == "sshTlsSni" || key.startsWith("sshHttpProxy") ||
            key.startsWith("sshWs") || key == "sshWebSocket" || key == "sshPayload" -> "SSH transport"
        key.startsWith("ssh") -> "SSH account"
        else -> "Profile"
    }

    private fun buildSlipNet(p: ManualProtocol, v: Map<String, String>, name: String): ManualOutcome {
        val out = SlipNetManualProfile.build(p, v, name)
        if (out is ManualOutcome.Ok && EngineProfiles.decodeSlipNet(out.raw) == null) {
            return ManualOutcome.Invalid("domain", "The generated SlipNet profile was rejected by the importer. Check the fields and try again.")
        }
        return out
    }

    // ------------------------------------------------------------------ DNS tunnels

    private fun buildMasterDns(v: Map<String, String>, name: String): ManualOutcome {
        if (v["__format"] == "whitedns") return buildWhiteDns("masterdns", v, name)
        val domains = v["domains"].orEmpty().split(',', '\n', ';').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (domains.isEmpty() || domains.any { !isValidHost(it) || it.contains(':') || it.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) }) {
            return ManualOutcome.Invalid("domains", "Enter tunnel domain names supplied by your MasterDNS server, not resolver IP addresses.")
        }
        val method = v["encryption"]?.toIntOrNull() ?: 1
        if (method !in 0..5) return ManualOutcome.Invalid("encryption", "Choose an encryption method from 0 to 5.")
        val key = v["encryptionKey"].orEmpty()
        if (method != 0 && (key.isBlank() || key.contains('\n') || key.length > 1024)) {
            return ManualOutcome.Invalid("encryptionKey", "Enter the shared encryption key from the MasterDNS server.")
        }
        val resolvers = v["resolvers"].orEmpty().split('\n', ',', ';').map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }.distinct()
        if (resolvers.isEmpty()) return ManualOutcome.Invalid("resolvers", "Add at least one DNS resolver.")
        val port = v["listenPort"]?.toIntOrNull() ?: 18000
        if (port !in 1024..65535) return ManualOutcome.Invalid("listenPort", "Local SOCKS5 port must be between 1024 and 65535.")
        val workers = v["workers"].orEmpty().ifBlank { "4" }.toIntOrNull()
        if (workers == null || workers !in 1..32) return ManualOutcome.Invalid("workers", "Workers must be between 1 and 32.")
        val mtu = v["mtu"].orEmpty().ifBlank { "1280" }.toIntOrNull()
        if (mtu == null || mtu !in 576..9000) return ManualOutcome.Invalid("mtu", "MTU must be between 576 and 9000.")
        val log = v["logLevel"].orEmpty().ifBlank { "WARN" }.uppercase()
        val profileName = name.ifBlank { "MasterDNS" }
        val raw = MasterDnsProfiles.encode(profileName, domains.joinToString("\n"), method, key,
            resolvers.joinToString("\n"), port, workers, mtu, log,
            PreservedFields.jsonExtras(v, "json."))
        if (MasterDnsProfiles.decode(raw) == null) {
            return ManualOutcome.Invalid("resolvers", "Resolvers must be IPv4/IPv6 addresses (optionally :port or /CIDR), not host names.")
        }
        return ManualOutcome.Ok(raw, profileName)
    }

    /** Applies preserved TOML lines over a generated config: same key replaces, new key appends. */
    private fun applyPreservedToml(config: String, v: Map<String, String>): String {
        var out = config
        for ((k, value) in PreservedFields.parse(v)) {
            if (!k.startsWith("toml.")) continue
            val key = k.removePrefix("toml.")
            if (!Regex("^[A-Za-z0-9_]+$").matches(key)) continue
            val line = Regex("(?im)^\\s*${Regex.escape(key)}\\s*=.*$")
            out = if (line.containsMatchIn(out)) line.replace(out, Regex.escapeReplacement("$key = $value"))
            else out.trimEnd() + "\n$key = $value"
        }
        return out
    }

    private fun buildStormDns(v: Map<String, String>, name: String): ManualOutcome {
        val domains = v["domains"].orEmpty().split(',', '\n', ';').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (domains.isEmpty() || domains.any { !isValidHost(it) || it.contains(':') || it.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) }) {
            return ManualOutcome.Invalid("domains", "Enter tunnel domain names supplied by your StormDNS server, not resolver IP addresses.")
        }
        val key = v["encryptionKey"].orEmpty()
        if (key.isBlank() || key.contains('\n') || key.length > 512) {
            return ManualOutcome.Invalid("encryptionKey", "Enter the shared encryption key from the StormDNS server.")
        }
        val encryption = v["encryption"]?.toIntOrNull() ?: 1
        if (encryption !in 0..5) return ManualOutcome.Invalid("encryption", "Choose an encryption method from 0 to 5.")
        val resolvers = v["resolvers"].orEmpty().lineSequence().map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }.toList()
        if (resolvers.isEmpty() || resolvers.any { !EngineProfiles.isResolverEndpoint(it) }) {
            return ManualOutcome.Invalid("resolvers", "Enter valid IPv4 or IPv6 DNS resolver addresses, optionally followed by :port.")
        }
        val listenPort = v["listenPort"]?.toIntOrNull() ?: 18000
        if (listenPort !in 1024..65535) return ManualOutcome.Invalid("listenPort", "Local SOCKS5 port must be between 1024 and 65535.")
        val domainArray = domains.joinToString(", ") { "\"${tomlEscape(it)}\"" }
        val config = applyPreservedToml("""
DOMAINS = [$domainArray]
DATA_ENCRYPTION_METHOD = $encryption
ENCRYPTION_KEY = "${tomlEscape(key)}"
PROTOCOL_TYPE = "SOCKS5"
LISTEN_IP = "127.0.0.1"
LISTEN_PORT = $listenPort
SOCKS5_AUTH = false
STARTUP_MODE = "resolvers"
MTU_TEST_PARALLELISM_RESOLVERS = 12
MTU_TEST_RETRIES_RESOLVERS = 2
MTU_TEST_TIMEOUT_RESOLVERS = 1.5
RECHECK_BATCH_SIZE = 8
RX_TX_WORKERS = 2
TUNNEL_PROCESS_WORKERS = 2
LOG_TO_FILE = true
""".trim(), v)
        val profileName = name.ifBlank { "DNS Tunnel" }
        return ManualOutcome.Ok(
            EngineProfiles.encodeStormDns(profileName, config, resolvers.joinToString("\n"),
                PreservedFields.jsonExtras(v, "json.wrapper.")), profileName)
    }

    private fun buildCottenDns(v: Map<String, String>, name: String): ManualOutcome {
        if (v["__format"] == "whitedns") return buildWhiteDns("cottendns", v, name)
        val domains = v["domains"].orEmpty().split(',', '\n', ';').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (domains.isEmpty() || domains.any { !isValidHost(it) || it.contains(':') || it.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")) }) {
            return ManualOutcome.Invalid("domains", "Enter tunnel domain names supplied by your CottenDNS server, not resolver IP addresses.")
        }
        val key = v["encryptionKey"].orEmpty()
        if (key.isBlank() || key.contains('\n') || key.length > 512) {
            return ManualOutcome.Invalid("encryptionKey", "Enter the shared encryption key from the CottenDNS server.")
        }
        val encryption = v["encryption"]?.toIntOrNull() ?: 3
        if (encryption !in 0..5) return ManualOutcome.Invalid("encryption", "Choose an encryption method from 0 to 5.")
        val resolvers = v["resolvers"].orEmpty().lineSequence().map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }.toList()
        if (resolvers.isEmpty() || resolvers.any { !EngineProfiles.isResolverEndpoint(it) }) {
            return ManualOutcome.Invalid("resolvers", "Enter valid IPv4 or IPv6 DNS resolver addresses, optionally followed by :port.")
        }
        val mode = v["tunnelMode"].orEmpty().ifBlank { "legacy" }
        if (mode !in setOf("legacy", "cottenmax")) return ManualOutcome.Invalid("tunnelMode", "Choose Legacy or CottenMax.")
        val transport = v["resolverTransport"].orEmpty().ifBlank { "auto" }
        if (transport !in setOf("auto", "udp", "tcp", "dot", "doh", "doh3", "doq")) {
            return ManualOutcome.Invalid("resolverTransport", "Choose a supported resolver transport.")
        }
        if ((transport == "doh3" || transport == "doq") && mode != "cottenmax") {
            return ManualOutcome.Invalid("resolverTransport", "HTTP/3 and DoQ resolver transports need CottenMax mode.")
        }
        val preset = v["preset"].orEmpty().ifBlank { "speed" }
        if (preset !in setOf("speed", "survival", "tcp-survival", "low-bandwidth")) {
            return ManualOutcome.Invalid("preset", "Choose a supported preset.")
        }
        val listenPort = v["listenPort"]?.toIntOrNull() ?: 18000
        if (listenPort !in 1024..65535) return ManualOutcome.Invalid("listenPort", "Local SOCKS5 port must be between 1024 and 65535.")
        val domainArray = domains.joinToString(", ") { "\"${tomlEscape(it)}\"" }
        val config = applyPreservedToml("""
DOMAINS = [$domainArray]
DATA_ENCRYPTION_METHOD = $encryption
ENCRYPTION_KEY = "${tomlEscape(key)}"
PROTOCOL_TYPE = "SOCKS5"
LISTEN_IP = "127.0.0.1"
LISTEN_PORT = $listenPort
STARTUP_MODE = "resolvers"
CONFIG_PRESET = "$preset"
RESOLVER_TRANSPORT = "$transport"
TUNNEL_MODE = "$mode"
""".trim(), v)
        val profileName = name.ifBlank { "CottenDNS" }
        return ManualOutcome.Ok(
            EngineProfiles.encodeCottenDns(profileName, config, resolvers.joinToString("\n"),
                PreservedFields.jsonExtras(v, "json.wrapper.")), profileName)
    }

    private fun tomlEscape(value: String): String = value.replace("\\", "\\\\").replace("\"", "\\\"")

    /**
     * Rebuild a whitedns.profile link (soar/cotten/master) from form values.
     * Unknown nested fields ride in PreservedFields (root./profile./server./
     * soarSettings. paths, legacy json.* paths converted) and go back exactly.
     */
    private fun buildWhiteDns(scheme: String, v: Map<String, String>, name: String): ManualOutcome {
        val values = LinkedHashMap(v)
        if (name.isNotBlank()) values["name"] = name
        // Legacy flat soar setting keys (old builder) become soarSettings.
        for (legacy in listOf("dnsTransport", "resolverMode", "keepAlive", "tcpListenPort",
            "dnsPayloadSize", "soarDiscovery", "soarTcpMode", "soarDiscoveryList",
            "soarDiscoveryCustom")) {
            val value = values.remove(legacy)
            if (!value.isNullOrBlank() && values["soar.$legacy"].isNullOrBlank()) {
                values["soar.$legacy"] = value
            }
        }
        val preserved = PreservedFields.parse(v).mapNotNull { (k, value) ->
            when {
                k.startsWith("root.") || k.startsWith("profile.") ||
                    k.startsWith("server.") || k.startsWith("soarSettings.") -> k to value
                k.startsWith("json.root.") -> "root." + k.removePrefix("json.root.") to value
                k.startsWith("json.profile.") -> "profile." + k.removePrefix("json.profile.") to value
                k.startsWith("json.server.") -> "server." + k.removePrefix("json.server.") to value
                k.startsWith("json.settings.") -> "soarSettings." + k.removePrefix("json.settings.") to value
                else -> null
            }
        }
        val raw = WhiteDnsProfiles.rebuild(scheme, values, preserved)
        val decoded = WhiteDnsProfiles.decode(raw)
            ?: return ManualOutcome.Invalid("domain", "The generated ${WhiteDnsProfiles.label(scheme)} profile could not be read back. Check the fields.")
        if (decoded.errors.isNotEmpty()) {
            val message = decoded.errors.first()
            val key = when {
                message.contains("domain", true) -> "domain"
                message.contains("public key", true) -> "publicKey"
                message.contains("encryption key", true) -> "encryptionKey"
                message.contains("encryption method", true) -> "encryptionMethod"
                message.contains("resolver", true) -> "resolvers"
                else -> "name"
            }
            return ManualOutcome.Invalid(key, message)
        }
        return ManualOutcome.Ok(raw, decoded.name)
    }

    private fun buildTirexNetDns(v: Map<String, String>, name: String): ManualOutcome {
        val settings = TirexNetDnsSettings.fromValues(v)
        val errors = settings.validate()
        if (errors.isNotEmpty()) {
            val (key, message) = errors.entries.first()
            return ManualOutcome.Invalid(key, message)
        }
        val profileName = name.ifBlank { settings.name }
        val json = PreservedFields.jsonExtras(v, "json.")
        json.put("v", settings.version).put("tag", settings.tag).put("name", profileName)
            .put("domain", settings.domain)
            .put("pubkey", settings.pubkey).put("token", settings.token)
            .put("resolvers", JSONArray(settings.resolvers))
            .put("query_types", JSONArray(settings.queryTypes))
            .put("mtu", settings.mtu).put("mtu_min", settings.mtuMin)
            .put("mtu_max", settings.mtuMax).put("mtu_mode", settings.mtuMode)
            .put("parallel", settings.parallel).put("hedge_ms", settings.hedgeMs)
            .put("fec", settings.fec).put("keepalive_ms", settings.keepaliveMs)
            .put("dns_tcp", settings.dnsTcp)
            .put("mode", settings.mode).put("resolver_mode", settings.resolverMode)
            .put("doh", JSONArray(settings.doh)).put("dot", JSONArray(settings.dot))
            .put("compression", settings.compression)
            .put("case_randomize", settings.caseRandomize)
            .put("discovery", settings.discovery)
            .put("resume_grace_ms", settings.resumeGraceMs)
            .put("queue_kb", settings.queueKb)
            .put("quota", settings.quota).put("expiry", settings.expiry)
        val encoded = Base64.encodeToString(json.toString().toByteArray(StandardCharsets.UTF_8),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val raw = "tirexnet://$encoded#tirexnet"
        if (runCatching { tirexnet.dns.TirexNetDnsEngine.parseUri(raw) }.isFailure) {
            return ManualOutcome.Invalid("domain", "The TirexNet DNS engine rejected this profile. Check domain, pubkey and token.")
        }
        return ManualOutcome.Ok(raw, profileName)
    }

    private fun buildTheFeed(v: Map<String, String>, name: String): ManualOutcome {
        val domain = v["domain"].orEmpty().trim().lowercase().trimEnd('.')
        if (!isValidHost(domain) || !domain.contains('.')) {
            return ManualOutcome.Invalid("domain", "Feed domain must be a valid domain name.")
        }
        val key = v["key"].orEmpty()
        if (key.isBlank()) return ManualOutcome.Invalid("key", "Feed key is required.")
        fun lines(field: String): List<String> =
            v[field].orEmpty().split("\n", ",").map { it.trim() }.filter { it.isNotEmpty() }
        val extra = PreservedFields.parse(v)
            .filter { it.first.startsWith("query.") }
            .associate { it.first.removePrefix("query.") to it.second }
        val cfg = com.tirexnet.app.thefeed.TheFeedConfig(
            scheme = v["scheme"].orEmpty().ifBlank { "thefeed" },
            domain = domain,
            key = key,
            nickname = name.ifBlank { domain },
            serverKey = v["serverKey"].orEmpty().trim(),
            extraDomains = lines("extraDomains").map { it.lowercase() },
            chatDomains = lines("chatDomains").map { it.lowercase() },
            mtprotoDomains = lines("mtprotoDomains").map { it.lowercase() },
            apiBase = v["apiBase"].orEmpty().trim().trimEnd('/'),
            resolvers = lines("resolvers"),
            extraParams = extra
        )
        val raw = cfg.build()
        if (com.tirexnet.app.thefeed.TheFeedConfig.parse(raw) == null) {
            return ManualOutcome.Invalid("domain", "The generated TheFeed config was rejected by the importer.")
        }
        return ManualOutcome.Ok(raw, cfg.displayName)
    }

    private fun buildSoarLink(v: Map<String, String>, name: String): ManualOutcome =
        buildWhiteDns("soar", v, name)

    // ------------------------------------------------------------------ other formats

    private fun buildMhrv(v: Map<String, String>, name: String): ManualOutcome {
        val mode = v["mode"].orEmpty().ifBlank { "apps_script" }
        if (mode !in setOf("apps_script", "direct")) return ManualOutcome.Invalid("mode", "Choose a supported MHRV mode.")
        val googleIp = v["googleIp"].orEmpty()
        if (!isValidHost(googleIp) || googleIp.contains(':')) {
            return ManualOutcome.Invalid("googleIp", "Enter a valid Google edge IPv4 address or host.")
        }
        val front = v["frontDomain"].orEmpty()
        if (!isValidHost(front) || front.matches(Regex("^[0-9.]+$"))) {
            return ManualOutcome.Invalid("frontDomain", "Enter a valid front SNI domain.")
        }
        val listenPort = v["listenPort"].orEmpty().ifBlank { "8080" }.toIntOrNull()
        if (listenPort == null || listenPort !in 1..65535) return ManualOutcome.Invalid("listenPort", "Listen port must be 1-65535.")
        val socksPort = v["socks5Port"].orEmpty().ifBlank { "1081" }.toIntOrNull()
        if (socksPort == null || socksPort !in 1..65535) return ManualOutcome.Invalid("socks5Port", "SOCKS5 port must be 1-65535.")
        val config = PreservedFields.jsonExtras(v, "json.config.")
        config.put("mode", mode)
            .put("listen_host", v["listenHost"].orEmpty().ifBlank { "127.0.0.1" })
            .put("listen_port", listenPort)
            .put("socks5_port", socksPort)
            .put("google_ip", googleIp)
            .put("front_domain", front)
            .put("verify_ssl", v["verifySsl"] != "false")
            .put("fetch_ips_from_api", v["fetchIpsFromApi"] == "true")
            .put("max_ips_to_scan", v["maxIpsToScan"].orEmpty().ifBlank { "20" }.toIntOrNull() ?: 20)
        val scriptIds = v["scriptIds"].orEmpty().lineSequence().map { it.trim() }.filter { it.isNotEmpty() }
            .map { input ->
                val marker = "/macros/s/"
                if (input.contains(marker)) input.substringAfter(marker).substringBefore('/').substringBefore('?')
                else input.substringBefore('/').substringBefore('?')
            }.toList()
        if (mode == "apps_script") {
            if (scriptIds.isEmpty() || scriptIds.any { !Regex("^[A-Za-z0-9_-]{10,}$").matches(it) }) {
                return ManualOutcome.Invalid("scriptIds", "Enter valid Apps Script deployment URLs or deployment IDs, one per line.")
            }
            if (v["authKey"].orEmpty().length < 16) {
                return ManualOutcome.Invalid("authKey", "The MHRV authentication key must be at least 16 characters.")
            }
        }
        if (scriptIds.isNotEmpty()) config.put("script_ids", JSONArray(scriptIds))
        if (v["authKey"].orEmpty().isNotBlank()) config.put("auth_key", v["authKey"])
        val snis = v["sniHosts"].orEmpty().split(',', '\n', ';').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (snis.any { !isValidHost(it) || it.matches(Regex("^[0-9.]+$")) }) {
            return ManualOutcome.Invalid("sniHosts", "SNI pool entries must be valid hostnames.")
        }
        if (snis.isNotEmpty()) config.put("sni_hosts", JSONArray(snis)) else config.remove("sni_hosts")
        val profileName = name.ifBlank { "MHRV" }
        return ManualOutcome.Ok(
            EngineProfiles.encodeMhrv(profileName, config, PreservedFields.jsonExtras(v, "json.wrapper.")),
            profileName)
    }

    private fun buildDnsChanger(v: Map<String, String>, name: String): ManualOutcome {
        val ipv4Primary = v["ipv4Primary"].orEmpty()
        val ipv4Secondary = v["ipv4Secondary"].orEmpty()
        val ipv6Primary = v["ipv6Primary"].orEmpty()
        val ipv6Secondary = v["ipv6Secondary"].orEmpty()
        if (ipv4Primary.isNotEmpty() && !DnsChangerProfiles.isValidIpv4(ipv4Primary)) {
            return ManualOutcome.Invalid("ipv4Primary", "Enter a valid IPv4 address.")
        }
        if (ipv4Secondary.isNotEmpty() && !DnsChangerProfiles.isValidIpv4(ipv4Secondary)) {
            return ManualOutcome.Invalid("ipv4Secondary", "Enter a valid IPv4 address.")
        }
        if (ipv6Primary.isNotEmpty() && !DnsChangerProfiles.isValidIpv6(ipv6Primary)) {
            return ManualOutcome.Invalid("ipv6Primary", "Enter a valid IPv6 address.")
        }
        if (ipv6Secondary.isNotEmpty() && !DnsChangerProfiles.isValidIpv6(ipv6Secondary)) {
            return ManualOutcome.Invalid("ipv6Secondary", "Enter a valid IPv6 address.")
        }
        if (listOf(ipv4Primary, ipv4Secondary, ipv6Primary, ipv6Secondary).none { it.isNotBlank() }) {
            return ManualOutcome.Invalid("ipv4Primary", "Enter at least one DNS server address.")
        }
        val version = v["version"].orEmpty().ifBlank { "1" }.toIntOrNull()
            ?: return ManualOutcome.Invalid("version", "Profile version must be a number.")
        val profileName = name.ifBlank { "DNS Profile" }
        return ManualOutcome.Ok(
            DnsChangerProfiles.encode(profileName, ipv4Primary, ipv4Secondary, ipv6Primary, ipv6Secondary,
                version, PreservedFields.jsonExtras(v, "json.")), profileName)
    }

    private fun buildSniSpoof(v: Map<String, String>, name: String): ManualOutcome {
        val base = v["baseProfile"].orEmpty()
        if (base.isBlank() || ConfigDetector.detect(base) != ConfigEngine.XRAY) {
            return ManualOutcome.Invalid("baseProfile", "Base profile must be a VLESS / Trojan / VMess / Shadowsocks link or Xray JSON.")
        }
        val ip = v["connectIp"].orEmpty()
        val connectPort = v["connectPort"].orEmpty().ifBlank { "443" }.toIntOrNull()
        if (connectPort == null || connectPort !in 1..65535) return ManualOutcome.Invalid("connectPort", "Connect port must be 1-65535.")
        val listenPort = v["listenPort"].orEmpty().ifBlank { "40443" }.toIntOrNull()
        if (listenPort == null || listenPort !in 1024..65535) return ManualOutcome.Invalid("listenPort", "Local relay port must be 1024-65535.")
        val profileName = name.ifBlank { "Patterniha SNI" }
        val raw = EngineProfiles.encodeSniSpoof(profileName, base, ip, connectPort,
            v["fakeSni"].orEmpty(), listenPort, PreservedFields.jsonExtras(v, "json."))
        if (EngineProfiles.decodeSniSpoof(raw) == null) {
            return ManualOutcome.Invalid("connectIp", "Check connect IP, fake SNI and that the base profile uses TLS or Reality.")
        }
        return ManualOutcome.Ok(raw, profileName)
    }

    private fun buildOpenVpn(v: Map<String, String>, name: String): ManualOutcome {
        val address = v["address"].orEmpty()
        if (address.isNotBlank() && !isValidHost(address)) {
            return ManualOutcome.Invalid("address", "Server address must be a domain name or an IP address.")
        }
        val port = v["port"].orEmpty().ifBlank { "1194" }.toIntOrNull()
        if (port == null || port !in 1..65535) return ManualOutcome.Invalid("port", "Port must be 1-65535.")
        val proto = v["proto"].orEmpty().ifBlank { "udp" }
        var text = v["__ovpn"].orEmpty()
        val profileName = name.ifBlank { "OpenVPN" }
        if (text.isBlank()) {
            if (address.isBlank()) return ManualOutcome.Invalid("address", "Server address is required.")
            text = """
client
dev tun
proto $proto
remote $address $port
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verb 3
""".trim()
        } else {
            // Edit only the first remote line + proto; every other directive,
            // certificate and key block stays byte-for-byte as written.
            if (address.isNotBlank()) {
                val remote = Regex("(?im)^\\s*remote\\s+\\S+(?:\\s+\\d+)?(?:\\s+\\S+)?\\s*$")
                text = if (remote.containsMatchIn(text)) {
                    remote.replaceFirst(text, Regex.escapeReplacement("remote $address $port"))
                } else "remote $address $port\n$text"
            }
            val protoLine = Regex("(?im)^\\s*proto\\s+\\S+\\s*$")
            if (protoLine.containsMatchIn(text)) {
                text = protoLine.replaceFirst(text, Regex.escapeReplacement("proto $proto"))
            }
        }
        val clean = text.replace(Regex("(?im)^\\s*#\\s*Name\\s*=.*(?:\\r?\\n)?"), "").trim()
        return ManualOutcome.Ok("# Name = ${profileName.replace('\n', ' ')}\n$clean", profileName)
    }

    private fun buildXrayJson(v: Map<String, String>, name: String): ManualOutcome {
        val address = v["address"].orEmpty()
        if (address.isNotBlank() && !isValidHost(address)) {
            return ManualOutcome.Invalid("address", "Server address must be a domain name or an IP address.")
        }
        val port = v["port"].orEmpty().ifBlank { "443" }.toIntOrNull()
        if (port == null || port !in 1..65535) return ManualOutcome.Invalid("port", "Port must be 1-65535.")
        val protocol = v["xrayProtocol"].orEmpty().ifBlank { "vless" }
        val profileName = name.ifBlank { "Xray" }
        val existing = v["__xrayJson"].orEmpty()
        val root: JSONObject = if (existing.isNotBlank()) {
            runCatching { JSONObject(existing) }.getOrNull()
                ?: return ManualOutcome.Invalid("__xrayJson", "Full Xray JSON is not valid JSON.")
        } else {
            if (address.isBlank()) return ManualOutcome.Invalid("address", "Server address is required.")
            JSONObject().put("outbounds", JSONArray().put(JSONObject()
                .put("tag", "proxy").put("protocol", protocol)
                .put("settings", JSONObject()).put("streamSettings", JSONObject())))
        }
        root.put("remarks", profileName)
        val outbounds = root.optJSONArray("outbounds")
            ?: JSONArray().also { root.put("outbounds", it) }
        var found: JSONObject? = null
        for (i in 0 until outbounds.length()) {
            val o = outbounds.optJSONObject(i) ?: continue
            val tag = o.optString("tag").lowercase()
            val proto = o.optString("protocol").lowercase()
            if (tag in setOf("direct", "block") || proto in setOf("freedom", "blackhole", "dns")) continue
            found = o; break
        }
        val outbound: JSONObject = found ?: JSONObject().put("tag", "proxy").also {
            outbounds.put(0, it)
        }
        outbound.put("protocol", protocol)
        val settings = outbound.optJSONObject("settings") ?: JSONObject().also { outbound.put("settings", it) }
        if (protocol in setOf("vless", "vmess")) {
            val vnext = settings.optJSONArray("vnext") ?: JSONArray().also { settings.put("vnext", it) }
            val server = vnext.optJSONObject(0) ?: JSONObject().also { vnext.put(0, it) }
            if (address.isNotBlank()) server.put("address", address)
            server.put("port", port)
            val users = server.optJSONArray("users") ?: JSONArray().also { server.put("users", it) }
            val user = users.optJSONObject(0) ?: JSONObject().also { users.put(0, it) }
            if (v["uuid"].orEmpty().isNotBlank()) user.put("id", v["uuid"])
            if (protocol == "vless") {
                user.put("encryption", v["encryption"].orEmpty().ifBlank { "none" })
                if (v["flow"].orEmpty().isNotBlank()) user.put("flow", v["flow"]) else user.remove("flow")
            }
        } else {
            val servers = settings.optJSONArray("servers") ?: JSONArray().also { settings.put("servers", it) }
            val server = servers.optJSONObject(0) ?: JSONObject().also { servers.put(0, it) }
            if (address.isNotBlank()) server.put("address", address)
            server.put("port", port)
            if (v["password"].orEmpty().isNotBlank()) server.put("password", v["password"])
            if (v["uuid"].orEmpty().isNotBlank()) server.put("user", v["uuid"])
            if (v["method"].orEmpty().isNotBlank()) server.put("method", v["method"])
        }
        val stream = outbound.optJSONObject("streamSettings")
            ?: JSONObject().also { outbound.put("streamSettings", it) }
        stream.put("network", v["network"].orEmpty().ifBlank { "tcp" })
        stream.put("security", v["security"].orEmpty().ifBlank { "none" })
        when (v["network"]) {
            "ws" -> {
                val ws = stream.optJSONObject("wsSettings") ?: JSONObject().also { stream.put("wsSettings", it) }
                ws.put("path", v["path"].orEmpty().ifBlank { "/" })
                val headers = ws.optJSONObject("headers") ?: JSONObject().also { ws.put("headers", it) }
                if (v["hostHeader"].orEmpty().isNotBlank()) headers.put("Host", v["hostHeader"])
            }
            "grpc" -> {
                val grpc = stream.optJSONObject("grpcSettings") ?: JSONObject().also { stream.put("grpcSettings", it) }
                grpc.put("serviceName", v["serviceName"].orEmpty())
                if (v["authority"].orEmpty().isNotBlank()) grpc.put("authority", v["authority"])
            }
            "xhttp", "splithttp" -> {
                val xh = stream.optJSONObject("xhttpSettings") ?: JSONObject().also { stream.put("xhttpSettings", it) }
                xh.put("path", v["path"].orEmpty().ifBlank { "/" })
                if (v["hostHeader"].orEmpty().isNotBlank()) xh.put("host", v["hostHeader"])
                if (v["mode"].orEmpty().isNotBlank()) xh.put("mode", v["mode"])
            }
            "http" -> {
                val http = stream.optJSONObject("httpSettings") ?: JSONObject().also { stream.put("httpSettings", it) }
                http.put("path", v["path"].orEmpty().ifBlank { "/" })
                if (v["hostHeader"].orEmpty().isNotBlank()) http.put("host", JSONArray(listOf(v["hostHeader"])))
            }
        }
        if (v["security"] == "tls") {
            val tls = stream.optJSONObject("tlsSettings") ?: JSONObject().also { stream.put("tlsSettings", it) }
            if (v["sni"].orEmpty().isNotBlank()) tls.put("serverName", v["sni"])
            if (v["fp"].orEmpty().isNotBlank()) tls.put("fingerprint", v["fp"])
            if (v["alpn"].orEmpty().isNotBlank()) {
                tls.put("alpn", JSONArray(v["alpn"].orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }))
            }
        }
        if (v["security"] == "reality") {
            val reality = stream.optJSONObject("realitySettings")
                ?: JSONObject().also { stream.put("realitySettings", it) }
            if (v["sni"].orEmpty().isNotBlank()) reality.put("serverName", v["sni"])
            if (v["fp"].orEmpty().isNotBlank()) reality.put("fingerprint", v["fp"])
            if (v["pbk"].orEmpty().isNotBlank()) reality.put("publicKey", v["pbk"])
            if (v["sid"].orEmpty().isNotBlank()) reality.put("shortId", v["sid"])
            if (v["spx"].orEmpty().isNotBlank()) reality.put("spiderX", v["spx"])
        }
        return ManualOutcome.Ok(root.toString(2), profileName)
    }

    private fun buildWireGuard(
        p: ManualProtocol, v: Map<String, String>, address: String, port: Int, name: String
    ): ManualOutcome {
        if (!isWgKey(v["privateKey"].orEmpty())) return ManualOutcome.Invalid("privateKey", "Private key must be a 44-character base64 key.")
        if (!isWgKey(v["publicKey"].orEmpty())) return ManualOutcome.Invalid("publicKey", "Peer public key must be a 44-character base64 key.")
        val psk = v["presharedKey"].orEmpty()
        if (psk.isNotEmpty() && !isWgKey(psk)) return ManualOutcome.Invalid("presharedKey", "Preshared key must be a 44-character base64 key.")
        val addr = v["localAddress"].orEmpty()
        if (!Regex("^[0-9a-fA-F:.]+/\\d{1,3}(\\s*,\\s*[0-9a-fA-F:.]+/\\d{1,3})*$").matches(addr)) {
            return ManualOutcome.Invalid("localAddress", "Interface address must look like 10.0.0.2/32.")
        }
        val mtu = v["mtu"].orEmpty()
        if (mtu.isNotEmpty() && (mtu.toIntOrNull() ?: 0) !in 576..9000) return ManualOutcome.Invalid("mtu", "MTU must be between 576 and 9000.")
        val ka = v["keepalive"].orEmpty()
        if (ka.isNotEmpty() && (ka.toIntOrNull() ?: -1) !in 0..65535) return ManualOutcome.Invalid("keepalive", "Keepalive must be a number from 0 to 65535.")
        val awgKeys = listOf("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
            "I1", "I2", "I3", "I4", "I5")
        val anyAwg = awgKeys.any { v["awg$it"].orEmpty().isNotEmpty() }
        if (p == ManualProtocol.AMNEZIAWG && !anyAwg) {
            return ManualOutcome.Invalid("awgJc", "Enter the AmneziaWG parameters (Jc, Jmin, Jmax, S1, S2, H1-H4), or choose WireGuard.")
        }
        for (k in awgKeys) {
            val value = v["awg$k"].orEmpty()
            if (value.isEmpty()) continue
            val ok = if (k.startsWith("I")) value.length <= 1024
            else Regex("^[0-9]+(-[0-9]+)?$").matches(value)
            if (!ok) return ManualOutcome.Invalid("awg$k", "$k must be a number${if (k.startsWith("H")) " or a range like 100-200" else ""}.")
        }

        val preserved = PreservedFields.parse(v)
        val sb = StringBuilder()
        if (name.isNotEmpty()) sb.append("# Name = ").append(name.replace('\n', ' ')).append('\n')
        sb.append("[Interface]\n")
        sb.append("PrivateKey = ").append(v["privateKey"]).append('\n')
        sb.append("Address = ").append(addr).append('\n')
        v["dns"]?.takeIf { it.isNotEmpty() }?.let { sb.append("DNS = ").append(it).append('\n') }
        if (mtu.isNotEmpty()) sb.append("MTU = ").append(mtu).append('\n')
        v["listenPort"]?.takeIf { it.isNotEmpty() }?.let { sb.append("ListenPort = ").append(it).append('\n') }
        v["table"]?.takeIf { it.isNotEmpty() }?.let { sb.append("Table = ").append(it).append('\n') }
        v["saveConfig"]?.takeIf { it.isNotEmpty() }?.let { sb.append("SaveConfig = ").append(it).append('\n') }
        for ((field, key) in listOf("preUp" to "PreUp", "postUp" to "PostUp", "preDown" to "PreDown", "postDown" to "PostDown")) {
            v[field]?.takeIf { it.isNotEmpty() }?.let { sb.append(key).append(" = ").append(it).append('\n') }
        }
        for (k in awgKeys) {
            val value = v["awg$k"].orEmpty()
            if (value.isNotEmpty()) sb.append(k).append(" = ").append(value).append('\n')
        }
        for ((k, value) in preserved) {
            if (k.startsWith("wg.Interface.")) {
                sb.append(k.removePrefix("wg.Interface.")).append(" = ").append(value).append('\n')
            }
        }
        sb.append("\n[Peer]\n")
        sb.append("PublicKey = ").append(v["publicKey"]).append('\n')
        if (psk.isNotEmpty()) sb.append("PresharedKey = ").append(psk).append('\n')
        sb.append("AllowedIPs = ").append(v["allowedIps"]?.ifEmpty { "0.0.0.0/0, ::/0" } ?: "0.0.0.0/0, ::/0").append('\n')
        sb.append("Endpoint = ").append(hostForUri(address)).append(':').append(port).append('\n')
        if (ka.isNotEmpty()) sb.append("PersistentKeepalive = ").append(ka).append('\n')
        for ((k, value) in preserved) {
            if (k.startsWith("wg.Peer.")) {
                sb.append(k.removePrefix("wg.Peer.")).append(" = ").append(value).append('\n')
            }
        }
        val extraPeers = v["extraPeers"].orEmpty().trim()
        if (extraPeers.isNotEmpty()) sb.append('\n').append(extraPeers).append('\n')
        return ManualOutcome.Ok(sb.toString().trim(), name)
    }

    // ------------------------------------------------------------------ helpers

    private fun preservedUriPath(v: Map<String, String>): String =
        PreservedFields.parse(v).firstOrNull { it.first == "uri.path" }?.second
            ?.takeIf { it.isNotEmpty() && it != "/" }?.let { if (it.startsWith("/")) it else "/$it" } ?: ""

    /** Every known transport/TLS value that is set is written, even if the
     *  current network/security would not normally use it — switching a field
     *  in the form must never silently delete another section. */
    private fun streamQuery(q: MutableMap<String, String>, v: Map<String, String>) {
        q["type"] = v["network"] ?: "tcp"
        q["security"] = v["security"] ?: "none"
        v["headerType"]?.takeIf { it.isNotEmpty() }?.let { q["headerType"] = it }
        v["path"]?.takeIf { it.isNotEmpty() }?.let { q["path"] = it }
        v["hostHeader"]?.takeIf { it.isNotEmpty() }?.let { q["host"] = it }
        v["serviceName"]?.takeIf { it.isNotEmpty() }?.let { q["serviceName"] = it }
        v["mode"]?.takeIf { it.isNotEmpty() }?.let { q["mode"] = it }
        v["authority"]?.takeIf { it.isNotEmpty() }?.let { q["authority"] = it }
        v["seed"]?.takeIf { it.isNotEmpty() }?.let { q["seed"] = it }
        v["sni"]?.takeIf { it.isNotEmpty() }?.let { q["sni"] = it }
        if (v["security"] == "tls" || v["security"] == "reality") {
            q["fp"] = v["fp"]?.ifEmpty { "chrome" } ?: "chrome"
        } else {
            v["fp"]?.takeIf { it.isNotEmpty() }?.let { q["fp"] = it }
        }
        v["alpn"]?.takeIf { it.isNotEmpty() }?.let { q["alpn"] = it }
        v["flow"]?.takeIf { it.isNotEmpty() }?.let { q["flow"] = it }
        v["pbk"]?.takeIf { it.isNotEmpty() }?.let { q["pbk"] = it }
        v["sid"]?.takeIf { it.isNotEmpty() }?.let { q["sid"] = it }
        v["spx"]?.takeIf { it.isNotEmpty() }?.let { q["spx"] = it }
    }

    private fun queryString(q: Map<String, String>, v: Map<String, String>): String {
        val parts = ArrayList<String>()
        q.entries.forEach { parts.add("${it.key}=${enc(it.value)}") }
        // Unknown/vendor parameters, duplicates included, exactly as decoded.
        PreservedFields.parse(v).filter { it.first.startsWith("query.") }.forEach {
            parts.add("${enc(it.first.removePrefix("query."))}=${enc(it.second)}")
        }
        return parts.joinToString("&")
    }

    private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

    private fun hostForUri(h: String): String = if (h.contains(':') && !h.startsWith("[")) "[$h]" else h

    private val UUID_RE = Regex("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

    private fun isWgKey(k: String): Boolean = Regex("^[A-Za-z0-9+/]{43}=$").matches(k)

    fun isValidHost(h: String): Boolean {
        if (h.isEmpty() || h.length > 253) return false
        if (Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(h)) return h.split('.').all { it.toInt() in 0..255 }
        if (h.contains(':')) return Regex("^[0-9a-fA-F:]+$").matches(h) && h.count { it == ':' } in 2..7
        return Regex("^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$").matches(h)
    }

    fun defaultsFor(p: ManualProtocol): MutableMap<String, String> {
        val m = LinkedHashMap<String, String>()
        for (f in fields(p)) m[f.key] = f.default
        return m
    }
}
