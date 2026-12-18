package com.tirexnet.app.engine

/**
 * Makes a WireGuard / AmneziaWG config as forgiving as the official WireGuard app, so a config that works there also
 * connects here. It only repairs or drops things that would otherwise make the parser refuse the whole file; it never
 * invents keys, endpoints or addresses.
 *
 *  - BOM / CRLF / stray whitespace / "# inline comments" are cleaned.
 *  - wg-quick-only keys the Android parser does not know (Table, SaveConfig) are dropped.
 *  - DNS keeps IP addresses only (search domains and host names make the parser fail).
 *  - Empty values, an MTU outside 576..9000 and an invalid PersistentKeepalive are dropped instead of failing.
 *  - A peer without AllowedIPs gets the full-tunnel default.
 */
object WgConfigNormalizer {

    private val ipv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val dropInterfaceKeys = setOf("table", "saveconfig")

    fun normalize(raw: String): String {
        val lines = raw.removePrefix("\uFEFF").replace("\r\n", "\n").replace('\r', '\n').split('\n')
        val out = ArrayList<String>()
        var section = ""
        var peerHasAllowed = false
        var peerStart = -1

        fun closePeer() {
            if (section == "peer" && peerStart >= 0 && !peerHasAllowed) out.add(peerStart + 1, "AllowedIPs = 0.0.0.0/0, ::/0")
        }

        for (l in lines) {
            var line = l.trim()
            if (line.isEmpty()) { out.add(""); continue }
            if (line.startsWith("#") || line.startsWith(";")) { out.add(line); continue }
            if (line.startsWith("[")) {
                closePeer()
                section = line.trim('[', ']').trim().lowercase()
                out.add("[" + (if (section == "peer") "Peer" else "Interface") + "]")
                if (section == "peer") { peerHasAllowed = false; peerStart = out.size - 1 }
                continue
            }
            val eq = line.indexOf('=')
            if (eq <= 0) { out.add(line); continue }
            val key = line.substring(0, eq).trim()
            var value = line.substring(eq + 1).trim()
            val hash = value.indexOf(" #")
            if (hash >= 0) value = value.substring(0, hash).trim()
            val k = key.lowercase()
            if (value.isEmpty()) continue
            if (section == "interface" && k in dropInterfaceKeys) continue
            when {
                section == "interface" && k == "dns" -> {
                    val ips = value.split(',', ' ').map { it.trim() }.filter { it.isNotEmpty() && isIp(it) }
                    if (ips.isEmpty()) continue
                    value = ips.joinToString(", ")
                }
                section == "interface" && k == "mtu" -> if (value.toIntOrNull()?.let { it in 576..9000 } != true) continue
                section == "peer" && k == "persistentkeepalive" -> {
                    if (value.equals("off", true)) value = "0"
                    else if (value.toIntOrNull()?.let { it in 0..65535 } != true) continue
                }
                section == "peer" && k == "allowedips" -> peerHasAllowed = true
            }
            out.add("$key = $value")
        }
        closePeer()
        return out.joinToString("\n").trim() + "\n"
    }

    private fun isIp(s: String): Boolean {
        if (ipv4.matches(s)) return s.split('.').all { it.toInt() in 0..255 }
        return s.contains(':') && Regex("^[0-9a-fA-F:.]+$").matches(s)
    }
}
