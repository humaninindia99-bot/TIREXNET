package com.tirexnet.app.engine

enum class ConfigEngine { XRAY, WIREGUARD, AMNEZIAWG, OPENVPN, MHRV, DNS_TUNNEL, COTTENDNS, MASTERDNS, TIREXNET_DNS, DNS_CHANGER, SNI_SPOOF, SLIPNET, THEFEED, UNKNOWN }

object ConfigDetector {
    fun detect(raw: String): ConfigEngine {
        val s = raw.trim()
        if (s.isEmpty()) return ConfigEngine.UNKNOWN
        val lower = s.lowercase()
        if (lower.startsWith("slipnet://") || lower.startsWith("slipnet-enc://") || lower.startsWith("slipnet-bundle-enc://")) {
            return if (EngineProfiles.decodeSlipNet(s) != null) ConfigEngine.SLIPNET else ConfigEngine.UNKNOWN
        }
        if (lower.startsWith("dnschanger://")) return if (DnsChangerProfiles.decode(s) != null) ConfigEngine.DNS_CHANGER else ConfigEngine.UNKNOWN
        if (lower.startsWith("snispoof://")) return if (EngineProfiles.decodeSniSpoof(s) != null) ConfigEngine.SNI_SPOOF else ConfigEngine.UNKNOWN
        if (lower.startsWith("mhrv-rs://")) return if (EngineProfiles.decodeMhrv(s) != null) ConfigEngine.MHRV else ConfigEngine.UNKNOWN
        // WhiteDNS-family whitedns.profile links (soar/cotten/master): the
        // nested profile shape is decoded by WhiteDnsProfiles; TIREXNET's own
        // flat wrappers keep their existing native path (backward compatible).
        if (lower.startsWith("soar://")) {
            val white = WhiteDnsProfiles.decode(s)
            if (white != null) return if (white.isValid) ConfigEngine.SLIPNET else ConfigEngine.UNKNOWN
            return if (SoarProfile.parse(s) is SoarProfile.Result.Ok) ConfigEngine.SLIPNET else ConfigEngine.UNKNOWN
        }
        if (lower.startsWith("cottendns://")) {
            if (WhiteDnsProfiles.isWhiteDnsProfile(s)) {
                return if (WhiteDnsProfiles.decode(s)?.isValid == true) ConfigEngine.COTTENDNS else ConfigEngine.UNKNOWN
            }
            return if (EngineProfiles.decodeCottenDns(s) != null) ConfigEngine.COTTENDNS else ConfigEngine.UNKNOWN
        }
        // TheFeed configs (thefeed:// and tirexnet://feed/) are feed profiles,
        // imported into the profile list and opened in the Telegram section.
        if (com.tirexnet.app.thefeed.TheFeedConfig.isTheFeed(s)) {
            return if (com.tirexnet.app.thefeed.TheFeedConfig.parse(s) != null) ConfigEngine.THEFEED else ConfigEngine.UNKNOWN
        }
        if (lower.startsWith("tirexnet://")) return if (runCatching { tirexnet.dns.TirexNetDnsEngine.parseUri(s) }.isSuccess) ConfigEngine.TIREXNET_DNS else ConfigEngine.UNKNOWN
        if (lower.startsWith("masterdns://")) {
            if (WhiteDnsProfiles.isWhiteDnsProfile(s)) {
                return if (WhiteDnsProfiles.decode(s)?.isValid == true) ConfigEngine.MASTERDNS else ConfigEngine.UNKNOWN
            }
            return if (MasterDnsProfiles.decode(s) != null) ConfigEngine.MASTERDNS else ConfigEngine.UNKNOWN
        }
        if (lower.startsWith("stormdns://")) return if (EngineProfiles.decodeStormDns(s) != null) ConfigEngine.DNS_TUNNEL else ConfigEngine.UNKNOWN
        if (lower.startsWith("vless://") || lower.startsWith("vmess://") ||
            lower.startsWith("trojan://") || lower.startsWith("ss://") ||
            (s.startsWith("{") && lower.contains("\"outbounds\""))) return ConfigEngine.XRAY
        // SOCKS / HTTP(S) proxy links run on the Xray core's native
        // socks/http outbounds, through the same VPN path as VLESS.
        // Plain http(s) web URLs are rejected inside ProxyProfiles.parse.
        if (ProxyProfiles.isProxyScheme(s)) {
            return if (ProxyProfiles.parse(s) != null) ConfigEngine.XRAY else ConfigEngine.UNKNOWN
        }
        if (lower.contains("[interface]") && lower.contains("[peer]")) {
            val awg = Regex("(?im)^\\s*(jc|jmin|jmax|s1|s2|s3|s4|h1|h2|h3|h4|i1|i2|i3|i4|i5)\\s*=").containsMatchIn(s)
            return if (awg) ConfigEngine.AMNEZIAWG else ConfigEngine.WIREGUARD
        }
        // OpenVPN .ovpn: a remote line plus either "client"/"dev tun" or an inline <ca> block.
        if (Regex("(?im)^\\s*remote\\s+\\S+").containsMatchIn(s) &&
            (Regex("(?im)^\\s*(client|dev\\s+tun\\d*|proto\\s+(udp|tcp))\\b").containsMatchIn(s) || lower.contains("<ca>"))
        ) return ConfigEngine.OPENVPN
        return ConfigEngine.UNKNOWN
    }
}

// TIREXNET DNS: configs starting with tirexnet:// -> TirexNetDnsEngine (SOCKS5 127.0.0.1:1080)
