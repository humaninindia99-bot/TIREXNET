package com.tirexnet.app.engine

import android.util.Base64
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.tirexnet.app.QrImageDecoder
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.charset.StandardCharsets

/**
 * decode -> edit each section -> rebuild -> decode again, for every format
 * the app imports. Known fields must keep their edited value and unknown /
 * vendor fields (PreservedFields) must survive untouched.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ProfileCodecRoundTripTest {

    private fun b64Url(json: JSONObject): String = Base64.encodeToString(
        json.toString().toByteArray(StandardCharsets.UTF_8),
        Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)

    private fun decode(raw: String): ManualProfileDecoder.Decoded {
        val decoded = ManualProfileDecoder.decode(raw)
        assertNotNull("no structured decoder for: ${raw.take(40)}", decoded)
        assertTrue("decoder returned no fields for: ${raw.take(40)}",
            decoded!!.values.isNotEmpty())
        assertTrue(decoded.editableWithoutDroppingUnknownFields)
        return decoded
    }

    private fun rebuild(decoded: ManualProfileDecoder.Decoded, edits: Map<String, String>): String {
        val values = decoded.values.toMutableMap()
        values.putAll(edits)
        return when (val out = ManualProfile.build(decoded.protocol, values)) {
            is ManualOutcome.Ok -> out.raw
            is ManualOutcome.Invalid -> fail("build failed ${out.key}: ${out.message}").let { "" }
        }
    }

    /** Round trip with no edits: every decoded value + preserved entry identical. */
    private fun roundTrip(raw: String): ManualProfileDecoder.Decoded {
        val first = decode(raw)
        val second = decode(rebuild(first, emptyMap()))
        assertEquals(first.protocol, second.protocol)
        for ((k, v) in first.values) {
            if (k == PreservedFields.KEY || k.startsWith("__")) continue // full-document fields checked separately
            assertEquals("field $k changed in round trip", v, second.values[k])
        }
        assertEquals("preserved fields changed in round trip",
            PreservedFields.parse(first.values).toSet(),
            PreservedFields.parse(second.values).toSet())
        return second
    }

    /** Edit one field at a time; the edit must stick and nothing else may move. */
    private fun editEach(raw: String, edits: Map<String, String>) {
        val first = decode(raw)
        for ((key, value) in edits) {
            val second = decode(rebuild(first, mapOf(key to value)))
            assertEquals("edit of $key did not stick", value, second.values[key])
            assertEquals("preserved fields lost while editing $key",
                PreservedFields.parse(first.values).toSet(),
                PreservedFields.parse(second.values).toSet())
        }
    }

    // ---------------------------------------------------------------- samples

    private val uuid = "123e4567-e89b-12d3-a456-426614174000"
    private val wgKey = Base64.encodeToString(ByteArray(32) { 7 }, Base64.NO_WRAP)
    private val wgKey2 = Base64.encodeToString(ByteArray(32) { 9 }, Base64.NO_WRAP)

    private fun vless() = "vless://$uuid@example.com:443?encryption=none&type=xhttp&path=%2Fup" +
        "&host=cdn.example.com&mode=packet-up&security=reality&sni=www.google.com&fp=chrome" +
        "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&spx=%2Fspider&flow=xtls-rprx-vision" +
        "&vendor=keep-me&vendor=second#My%20VLESS"

    private fun trojan() = "trojan://secret-pass@example.com:8443?type=ws&path=%2Fws" +
        "&host=cdn.example.com&security=tls&sni=example.com&alpn=h2&vendor=keep#Trojan%201"

    private fun vmess(): String {
        val json = JSONObject()
            .put("v", "2").put("ps", "VMess 1").put("add", "example.com").put("port", "443")
            .put("id", uuid).put("aid", "2").put("scy", "aes-128-gcm").put("net", "ws")
            .put("type", "http").put("host", "cdn.example.com").put("path", "/vm")
            .put("tls", "tls").put("sni", "example.com")
            .put("vendor", JSONObject().put("x", 1)).put("extraFlag", true)
        return "vmess://" + Base64.encodeToString(
            json.toString().toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
    }

    private fun shadowsocks(): String {
        val user = Base64.encodeToString("aes-256-gcm:my-password".toByteArray(),
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        return "ss://$user@example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com" +
            "&vendor=keep#SS%201"
    }

    private fun wireGuard() = """
        # Name = WG 1
        [Interface]
        PrivateKey = $wgKey
        Address = 10.0.0.2/32
        DNS = 1.1.1.1
        MTU = 1280
        ListenPort = 51821
        Jc = 4
        Jmin = 40
        Jmax = 70
        S1 = 15
        S2 = 20
        H1 = 100-200
        I1 = <b 0x0102>
        VendorKey = keep-me

        [Peer]
        PublicKey = $wgKey2
        AllowedIPs = 0.0.0.0/0, ::/0
        Endpoint = example.com:51820
        PersistentKeepalive = 25
        VendorPeer = keep-peer

        [Peer]
        PublicKey = $wgKey
        AllowedIPs = 10.9.0.0/24
        Endpoint = backup.example.com:51820
    """.trimIndent()

    private fun tirexNetDns(): String {
        val pubkey = Base64.encodeToString(ByteArray(32) { 3 },
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        val json = JSONObject()
            .put("v", 1).put("tag", "tirexnet").put("name", "TirexNet DNS sample")
            .put("domain", "t.hrm.qzz.io").put("pubkey", pubkey)
            .put("token", "sample-token-not-real")
            .put("resolvers", JSONArray(listOf("217.218.127.127", "8.8.8.8")))
            .put("query_types", JSONArray(listOf("TXT", "AAAA", "A")))
            .put("mtu", 110).put("dns_tcp", "auto").put("mode", "nin")
            .put("quota", 10737418240L).put("expiry", 1893456000L)
            .put("vendor", "keep-me")
        return "tirexnet://${b64Url(json)}#tirexnet"
    }

    private fun masterDns() = "masterdns://" + b64Url(JSONObject()
        .put("name", "Master 1").put("domains", "t.example.com")
        .put("encryption_method", 3).put("encryption_key", "shared-key")
        .put("resolvers", "1.1.1.1:53\n8.8.8.8:53").put("listen_port", 18001)
        .put("workers", 6).put("mtu", 1400).put("log_level", "INFO")
        .put("vendor", "keep-me"))

    private fun stormDns(): String {
        val config = """
            DOMAINS = ["t.example.com"]
            DATA_ENCRYPTION_METHOD = 2
            ENCRYPTION_KEY = "shared-key"
            PROTOCOL_TYPE = "SOCKS5"
            LISTEN_IP = "127.0.0.1"
            LISTEN_PORT = 18002
            SOCKS5_AUTH = false
            STARTUP_MODE = "resolvers"
            CUSTOM_TUNING = 42
            VENDOR_FLAG = "keep-me"
        """.trimIndent()
        return "stormdns://" + b64Url(JSONObject().put("name", "Storm 1")
            .put("client_config", config).put("resolvers", "1.1.1.1:53")
            .put("vendor", "keep-wrapper"))
    }

    private fun cottenDns(): String {
        val config = """
            DOMAINS = ["t.example.com"]
            DATA_ENCRYPTION_METHOD = 3
            ENCRYPTION_KEY = "shared-key"
            PROTOCOL_TYPE = "SOCKS5"
            LISTEN_IP = "127.0.0.1"
            LISTEN_PORT = 18003
            STARTUP_MODE = "resolvers"
            CONFIG_PRESET = "survival"
            RESOLVER_TRANSPORT = "tcp"
            TUNNEL_MODE = "cottenmax"
            CUSTOM_TUNING = "keep-me"
        """.trimIndent()
        return "cottendns://" + b64Url(JSONObject().put("name", "Cotten 1")
            .put("client_config", config).put("resolvers", "8.8.8.8:53"))
    }

    private fun mhrv(): String {
        val config = JSONObject()
            .put("mode", "apps_script").put("listen_host", "127.0.0.1")
            .put("listen_port", 8080).put("socks5_port", 1081)
            .put("google_ip", "216.239.38.120").put("front_domain", "www.google.com")
            .put("verify_ssl", true).put("fetch_ips_from_api", false).put("max_ips_to_scan", 20)
            .put("script_ids", JSONArray(listOf("AKfycSampleDeploymentId123456")))
            .put("auth_key", "sample-auth-key-123456")
            .put("sni_hosts", JSONArray(listOf("www.google.com")))
            .put("vendor", "keep-me")
        return "mhrv-rs://" + b64Url(JSONObject().put("name", "MHRV 1")
            .put("config", config).put("vendorWrapper", 5))
    }

    private fun dnsChanger() = "dnschanger://" + b64Url(JSONObject()
        .put("version", 1).put("name", "DNS 1")
        .put("ipv4_primary", "1.1.1.1").put("ipv4_secondary", "1.0.0.1")
        .put("ipv6_primary", "2606:4700:4700::1111").put("ipv6_secondary", "")
        .put("vendor", "keep-me"))

    private fun sniSpoof() = "snispoof://" + b64Url(JSONObject()
        .put("name", "Patterniha 1").put("base_profile", trojan())
        .put("connect_ip", "1.2.3.4").put("connect_port", 443)
        .put("fake_sni", "www.google.com").put("listen_port", 40443)
        .put("vendor", "keep-me"))

    private fun soarLink(): String {
        val root = JSONObject()
            .put("schema", "whitedns.profile").put("version", 1)
            .put("vendorRoot", "keep-root")
            .put("profile", JSONObject()
                .put("name", "Soar 1").put("country", "IR")
                .put("resolvers", JSONArray(listOf("1.1.1.1:53", "8.8.8.8:53")))
                .put("vendorProfile", 7)
                .put("server", JSONObject().put("domain", "t.example.com")
                    .put("public_key", wgKey).put("vendorServer", "keep-server"))
                .put("soarSettings", JSONObject()
                    .put("dnsTransport", "udp").put("resolverMode", "roundrobin")
                    .put("keepAlive", "5000").put("vendorSetting", "keep-setting")))
        return "soar://" + b64Url(root)
    }

    private fun slipNet(mode: String): String {
        val f = MutableList(92) { "" }
        f[0] = "30"; f[1] = mode; f[2] = "Slip $mode"; f[3] = "t.example.com"
        f[4] = "1.1.1.1:53:0,8.8.8.8:53:7"; f[6] = "5000"; f[7] = "bbr"; f[8] = "1080"
        f[9] = "127.0.0.1"; f[11] = if (mode.startsWith("dnstt")) "a".repeat(64) else wgKey
        f[12] = "socks-user"; f[13] = "socks-pass"; f[14] = "1"
        f[15] = "ssh-user"; f[16] = "ssh-pass"; f[17] = "22"; f[19] = "ssh.example.com"
        f[21] = "https://dns.google/dns-query"; f[22] = "udp"; f[23] = "password"
        f[27] = "0"; f[39] = "0"; f[42] = "txt"; f[43] = "101"; f[44] = "0.0"
        f[45] = "0"; f[46] = "0"; f[47] = "0"; f[48] = "0"; f[49] = "0"
        f[50] = "0"; f[53] = "8080"; f[55] = "0"; f[56] = "/"; f[57] = "0"
        f[60] = "roundrobin"; f[65] = "vendor-positional"; f[79] = "0"
        f[81] = "auto"; f[82] = "soar"; f[90] = "future-field"
        return "slipnet://" + Base64.encodeToString(
            f.joinToString("|").toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
    }

    private fun xrayJson() = JSONObject()
        .put("remarks", "Xray JSON 1")
        .put("log", JSONObject().put("loglevel", "warning"))
        .put("inbounds", JSONArray().put(JSONObject().put("tag", "socks").put("port", 10808)
            .put("protocol", "socks")))
        .put("outbounds", JSONArray()
            .put(JSONObject().put("tag", "proxy").put("protocol", "vless")
                .put("settings", JSONObject().put("vnext", JSONArray().put(JSONObject()
                    .put("address", "example.com").put("port", 443)
                    .put("users", JSONArray().put(JSONObject().put("id", uuid)
                        .put("encryption", "none").put("flow", "xtls-rprx-vision"))))))
                .put("streamSettings", JSONObject().put("network", "tcp")
                    .put("security", "reality")
                    .put("realitySettings", JSONObject().put("serverName", "www.google.com")
                        .put("fingerprint", "chrome")
                        .put("publicKey", "A".repeat(43)).put("shortId", "abcd"))))
            .put(JSONObject().put("tag", "direct").put("protocol", "freedom")))
        .put("routing", JSONObject().put("domainStrategy", "AsIs"))
        .put("vendor", "keep-me")
        .toString()

    private fun openVpn() = """
        # Name = OVPN 1
        client
        dev tun
        proto udp
        remote vpn.example.com 1194
        resolv-retry infinite
        nobind
        remote-cert-tls server
        <ca>
        -----BEGIN CERTIFICATE-----
        SAMPLE
        -----END CERTIFICATE-----
        </ca>
    """.trimIndent()

    // ---------------------------------------------------------------- tests

    @Test fun vlessRoundTripAndEdits() {
        roundTrip(vless())
        editEach(vless(), mapOf(
            "name" to "VLESS edited", "address" to "other.example.com", "port" to "8443",
            "sni" to "www.microsoft.com", "path" to "/other", "mode" to "stream-up",
            "sid" to "1234", "flow" to ""))
    }

    @Test fun trojanRoundTripAndEdits() {
        roundTrip(trojan())
        editEach(trojan(), mapOf("password" to "new-pass", "port" to "443", "path" to "/new"))
    }

    @Test fun vmessRoundTripAndEdits() {
        roundTrip(vmess())
        editEach(vmess(), mapOf("address" to "other.example.com", "aid" to "0",
            "cipher" to "auto", "headerType" to "none"))
    }

    @Test fun shadowsocksRoundTripAndEdits() {
        roundTrip(shadowsocks())
        editEach(shadowsocks(), mapOf("password" to "new-password", "method" to "aes-128-gcm",
            "plugin" to "obfs-local;obfs=tls"))
    }

    @Test fun wireGuardAmneziaRoundTripAndEdits() {
        val decoded = roundTrip(wireGuard())
        assertEquals(ManualProtocol.AMNEZIAWG, decoded.protocol)
        assertTrue(decoded.values["extraPeers"].orEmpty().contains("backup.example.com"))
        editEach(wireGuard(), mapOf("address" to "other.example.com", "mtu" to "1400",
            "awgJc" to "5", "keepalive" to "15"))
    }

    @Test fun tirexNetDnsRoundTripAndEdits() {
        val decoded = roundTrip(tirexNetDns())
        assertEquals("t.hrm.qzz.io", decoded.values["domain"])
        editEach(tirexNetDns(), mapOf("name" to "TirexNet edited", "mtu" to "120",
            "dnsTcp" to "tcp", "mode" to "global", "quota" to "0",
            "queryTypes" to "TXT,AAAA", "resolvers" to "8.8.8.8\n1.1.1.1"))
        // share links are wrappers, never DNS configs
        assertNull(ManualProfileDecoder.decode("tirexnet://share/v1/abc"))
    }

    @Test fun dnsTunnelRoundTrips() {
        roundTrip(masterDns()); roundTrip(stormDns()); roundTrip(cottenDns())
        editEach(masterDns(), mapOf("workers" to "8", "mtu" to "1280", "logLevel" to "DEBUG"))
        editEach(stormDns(), mapOf("listenPort" to "18010", "encryption" to "3"))
        editEach(cottenDns(), mapOf("preset" to "speed", "resolverTransport" to "udp",
            "tunnelMode" to "legacy"))
    }

    @Test fun otherFormatsRoundTrip() {
        roundTrip(mhrv()); roundTrip(dnsChanger()); roundTrip(sniSpoof()); roundTrip(soarLink())
        editEach(mhrv(), mapOf("frontDomain" to "mail.google.com", "maxIpsToScan" to "30"))
        editEach(dnsChanger(), mapOf("ipv4Primary" to "8.8.8.8"))
        editEach(sniSpoof(), mapOf("fakeSni" to "mail.google.com", "connectPort" to "8443"))
        editEach(soarLink(), mapOf("country" to "RU", "soar.keepAlive" to "6000"))
    }

    @Test fun slipNetAllModesRoundTrip() {
        for ((protocol, mode) in SlipNetManualProfile.modeOf) {
            val decoded = roundTrip(slipNet(mode))
            assertEquals("mode $mode", protocol, decoded.protocol)
            val preserved = PreservedFields.parse(decoded.values).toMap()
            assertEquals("vendor-positional", preserved["slip.65"])
            assertEquals("future-field", preserved["slip.90"])
        }
        editEach(slipNet("dnstt_ssh"), mapOf("name" to "Slip edited",
            "sshHost" to "other.example.com", "keepAlive" to "6000"))
        editEach(slipNet("soar"), mapOf("soarCountry" to "IR", "domain" to "s.example.com"))
    }

    @Test fun xrayJsonAndOpenVpnRoundTrip() {
        val xray = roundTrip(xrayJson())
        assertTrue(xray.values["__xrayJson"].orEmpty().contains("keep-me"))
        editEach(xrayJson(), mapOf("address" to "other.example.com", "port" to "8443"))
        val ovpn = roundTrip(openVpn())
        assertTrue(ovpn.values["__ovpn"].orEmpty().contains("BEGIN CERTIFICATE"))
        editEach(openVpn(), mapOf("address" to "other.example.com", "port" to "443",
            "proto" to "tcp"))
    }

    @Test fun manualTirexNetDnsBuilds() {
        val values = ManualProfile.defaultsFor(ManualProtocol.TIREXNET_DNS)
        values["name"] = "Manual TirexNet"
        values["domain"] = "t.hrm.qzz.io"
        values["pubkey"] = Base64.encodeToString(ByteArray(32) { 5 },
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        values["token"] = "sample-token-not-real"
        val out = ManualProfile.build(ManualProtocol.TIREXNET_DNS, values)
        assertTrue(out is ManualOutcome.Ok)
        val decoded = decode((out as ManualOutcome.Ok).raw)
        assertEquals("t.hrm.qzz.io", decoded.values["domain"])
        assertEquals("tirexnet", decoded.values["tag"])
    }


    // ------------------------------------------------ 2026-12-31 fix round

    private fun whiteDns(scheme: String, engine: String): String {
        val server = JSONObject().put("domain", "t.example.com")
            .put("vendorServer", "keep-server")
        if (scheme == "soar") {
            server.put("public_key", wgKey)
        } else {
            server.put("encryption_key", "sample-key").put("encryption_method", 3)
        }
        val profile = JSONObject()
            .put("id", "p1").put("name", "White $scheme").put("engine", engine)
            .put("country", "IR")
            .put("resolvers", JSONArray(listOf("1.1.1.1:53", "8.8.8.8:53")))
            .put("vendorProfile", 7)
            .put("server", server)
            .put("soarSettings", JSONObject()
                .put("transport", "udp").put("discovery", true)
                .put("maxQName", 180).put("maxStreams", 32)
                .put("futureKnob", 7))
        val root = JSONObject().put("schema", "whitedns.profile").put("version", 1)
            .put("vendorRoot", "keep-root").put("profile", profile)
        return "$scheme://${b64Url(root)}"
    }

    @Test fun whiteDnsProfilesImportDecodeEditRoundTrip() {
        for ((scheme, engine, configEngine) in listOf(
            Triple("soar", "soar", ConfigEngine.SLIPNET),
            Triple("cottendns", "cottendns", ConfigEngine.COTTENDNS),
            Triple("masterdns", "masterdns", ConfigEngine.MASTERDNS)
        )) {
            val raw = whiteDns(scheme, engine)
            assertEquals(scheme, configEngine, ConfigDetector.detect(raw))
            assertEquals("White $scheme", ProfileParser.parse(raw).name)
            val decoded = roundTrip(raw)
            assertEquals("180", decoded.values["soar.maxQName"])
            assertEquals("7", decoded.values["soar.futureKnob"])
            editEach(raw, mapOf(
                "name" to "White edited", "domain" to "other.example.com",
                "country" to "RU", "soar.maxStreams" to "48"))
            // Connect-path conversion for cotten/master produces flat native.
            if (scheme != "soar") {
                val white = WhiteDnsProfiles.decode(raw)!!
                val native = WhiteDnsProfiles.toNativeRaw(white)
                assertNotNull(native)
                assertEquals(configEngine, ConfigDetector.detect(native!!))
            }
        }
        // MasterDNS whitedns without resolvers still imports.
        val noResolvers = whiteDns("masterdns", "masterdns")
        assertEquals(ConfigEngine.MASTERDNS, ConfigDetector.detect(noResolvers))
    }

    @Test fun vmessUrlStyleAndTolerantBase64() {
        val url = "vmess://$uuid@vm.example.com:8443?type=ws&security=tls" +
            "&path=%2Fws&host=cdn.example.com&sni=s.example.com&vendor=1#My%20VM"
        assertEquals(ConfigEngine.XRAY, ConfigDetector.detect(url))
        assertEquals("My VM", ProfileParser.parse(url).name)
        val decoded = decode(url)
        assertEquals("vm.example.com", decoded.values["address"])
        assertEquals("8443", decoded.values["port"])
        val rebuilt = rebuild(decoded, mapOf("address" to "other.example.com"))
        val again = decode(rebuilt)
        assertEquals("other.example.com", again.values["address"])
        assertEquals("My VM", again.values["name"])
        assertTrue(PreservedFields.parse(again.values)
            .any { it.first == "json.vendor" })
    }

    @Test fun slipNetEncLockedDecodesUnlockedAndEditable() {
        val f = MutableList(92) { "" }
        f[0] = "30"; f[1] = "soar"; f[2] = "Locked Slip"; f[3] = "t.example.com"
        f[6] = "5000"; f[7] = "bbr"; f[8] = "1080"; f[9] = "127.0.0.1"
        f[11] = wgKey; f[22] = "udp"; f[31] = "1"; f[32] = "hash"
        f[36] = "1"; f[37] = "1.1.1.1:53:0"; f[60] = "roundrobin"
        val plain = (f.joinToString("|") + "|").toByteArray(StandardCharsets.UTF_8)
        val keyHex = "214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3"
        val key = ByteArray(32) { keyHex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
        val nonce = ByteArray(12) { 3 }
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(key, "AES"),
            javax.crypto.spec.GCMParameterSpec(128, nonce))
        val packed = byteArrayOf(1) + nonce + cipher.doFinal(plain)
        val raw = "slipnet-enc://" + Base64.encodeToString(packed, Base64.NO_WRAP)
        val decoded = decode(raw)
        assertEquals("Locked Slip", decoded.values["name"])
        // Hidden resolver became visible; no lock fields preserved.
        assertTrue(decoded.values["resolvers"].orEmpty().contains("1.1.1.1"))
        assertTrue(PreservedFields.parse(decoded.values)
            .none { it.first in setOf("slip.31", "slip.32", "slip.36", "slip.37") })
        val rebuilt = rebuild(decoded, mapOf("name" to "Unlocked Slip"))
        assertTrue(rebuilt.startsWith("slipnet://"))
        assertEquals("Unlocked Slip", decode(rebuilt).values["name"])
    }

    @Test fun tirexNetDnsQueryTypeSubsetAndV3Fields() {
        val decoded = decode(tirexNetDns())
        val rebuilt = rebuild(decoded, mapOf(
            "queryTypes" to "NULL,SVCB,A", "dnsTcp" to "dot",
            "parallel" to "6", "compression" to "false"))
        val cfg = tirexnet.dns.TirexNetDnsEngine.parseUri(rebuilt)
        assertEquals(listOf("NULL", "SVCB", "A"), cfg.queryTypes)
        assertEquals("dot", cfg.dnsTcp)
        assertEquals(6, cfg.parallel)
        assertEquals(false, cfg.compression)
        // Legacy transport spelling normalizes, defaults stay compatible.
        val legacy = rebuild(decoded, mapOf("dnsTcp" to "only"))
        assertEquals("tcp", tirexnet.dns.TirexNetDnsEngine.parseUri(legacy).dnsTcp)
        assertTrue(tirexnet.dns.TirexNetDnsEngine.selfTest())
    }

    @Test fun qrImageDecode() {
        for (raw in listOf(vless(), tirexNetDns())) {
            val size = 720
            val hints = mapOf(
                EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
                EncodeHintType.MARGIN to 2,
                EncodeHintType.CHARACTER_SET to "UTF-8")
            val matrix = QRCodeWriter().encode(raw, BarcodeFormat.QR_CODE, size, size, hints)
            val pixels = IntArray(size * size)
            for (y in 0 until size) for (x in 0 until size) {
                pixels[y * size + x] = if (matrix.get(x, y)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
            }
            assertEquals(raw, QrImageDecoder.decodePixels(pixels, size, size))
            // and the scanned text decodes into the full field form
            decode(QrImageDecoder.decodePixels(pixels, size, size)!!)
        }
        val blank = IntArray(200 * 200) { 0xFFFFFFFF.toInt() }
        assertNull(QrImageDecoder.decodePixels(blank, 200, 200))
    }
}
