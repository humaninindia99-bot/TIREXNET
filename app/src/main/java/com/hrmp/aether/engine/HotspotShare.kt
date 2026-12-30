package com.tirexnet.app.engine

import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.SecureRandom

/**
 * Shares the active Xray tunnel with devices connected to this phone's Wi-Fi hotspot.
 *
 * Android does not route tethered clients through the phone's VPN, so (like v2rayNG's "allow LAN") the tunnel is also
 * offered as a SOCKS5 and an HTTP proxy that listens on the hotspot network. The other device sets its Wi-Fi proxy to
 * the phone's hotspot address. The listeners require a user name and password (random, shown in the app) so that nobody
 * else on the network can use the connection. Off by default; works with Xray profiles.
 */
object HotspotShare {
    const val PREF_ENABLED = "hotspot_share"
    const val PORT_SOCKS = 10890
    const val PORT_HTTP = 10891
    private const val PREF_USER = "hotspot_user"
    private const val PREF_PASS = "hotspot_pass"

    fun isEnabled(prefs: SharedPreferences) = prefs.getBoolean(PREF_ENABLED, false)

    /** Returns the saved credentials, creating random ones the first time. */
    fun credentials(prefs: SharedPreferences): Pair<String, String> {
        var user = prefs.getString(PREF_USER, null)
        var pass = prefs.getString(PREF_PASS, null)
        if (user.isNullOrBlank() || pass.isNullOrBlank()) {
            user = "tirex"
            pass = random(10)
            prefs.edit().putString(PREF_USER, user).putString(PREF_PASS, pass).apply()
        }
        return user to pass
    }

    fun regenerate(prefs: SharedPreferences): Pair<String, String> {
        prefs.edit().remove(PREF_USER).remove(PREF_PASS).apply()
        return credentials(prefs)
    }

    private fun random(n: Int): String {
        val alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        val r = SecureRandom()
        return (1..n).map { alphabet[r.nextInt(alphabet.length)] }.joinToString("")
    }

    /** IPv4 addresses a hotspot client can reach this phone on (Wi-Fi AP / tethering interfaces, no mobile data or VPN). */
    fun lanAddresses(): List<String> = runCatching {
        NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp && !it.isLoopback && !it.isVirtual }
            .filterNot { n -> n.name.startsWith("rmnet") || n.name.startsWith("tun") || n.name.startsWith("ccmni") || n.name.startsWith("xray") || n.name.startsWith("dummy") }
            .flatMap { n -> n.inetAddresses.toList().filterIsInstance<Inet4Address>().filter { it.isSiteLocalAddress }.mapNotNull { it.hostAddress } }
            .distinct()
    }.getOrDefault(emptyList())

    /** Adds the two LAN listeners to an Xray config. Traffic arriving on them follows the config's normal routing. */
    fun applyTo(config: String, prefs: SharedPreferences): String {
        if (!isEnabled(prefs)) return config
        return runCatching {
            val json = JSONObject(config)
            val inbounds = json.optJSONArray("inbounds") ?: JSONArray().also { json.put("inbounds", it) }
            val (user, pass) = credentials(prefs)
            val accounts = JSONArray().put(JSONObject().put("user", user).put("pass", pass))
            val sniff = JSONObject().put("enabled", true).put("destOverride", JSONArray().put("http").put("tls"))
            inbounds.put(
                JSONObject().put("tag", "tirexnet-lan-socks").put("listen", "0.0.0.0").put("port", PORT_SOCKS).put("protocol", "socks")
                    .put("settings", JSONObject().put("auth", "password").put("accounts", accounts).put("udp", true))
                    .put("sniffing", sniff)
            )
            inbounds.put(
                JSONObject().put("tag", "tirexnet-lan-http").put("listen", "0.0.0.0").put("port", PORT_HTTP).put("protocol", "http")
                    .put("settings", JSONObject().put("accounts", accounts).put("allowTransparent", false))
            )
            json.toString()
        }.getOrDefault(config)
    }
}
