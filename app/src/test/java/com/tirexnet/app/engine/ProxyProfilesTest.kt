package com.tirexnet.app.engine

import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.tirexnet.app.QrImageDecoder
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.Base64

/**
 * SOCKS / HTTP(S) proxy links: import detection, section-by-section decode,
 * edit + round trip with unknown fields preserved, the real Xray outbound
 * the engine runs, QR and Protected share.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ProxyProfilesTest {

    private val socks = "socks5://alice:s3cret@proxy.example.com:1080?vendor=keep&vendor=second#My%20SOCKS"
    private val socksPlain = "socks://proxy.example.com#Plain"
    private val http = "http://bob:p%40ss@203.0.113.7:8080?vendor=keep#HTTP%201"
    private val pcs = "a".repeat(64)
    private val https = "https://carol:pw@proxy.example.com:8443?sni=cdn.example.com" +
        "&allowInsecure=true&pcs=" + pcs + "&vcn=proxy.example.com" +
        "&alpn=h2,http/1.1&fp=chrome&vendor=keep#HTTPS%201"

    private fun decode(raw: String): ManualProfileDecoder.Decoded {
        val decoded = ManualProfileDecoder.decode(raw)
        assertNotNull("no structured decoder for: ${raw.take(40)}", decoded)
        assertTrue(decoded!!.values.isNotEmpty())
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

    private fun roundTrip(raw: String) {
        val first = decode(raw)
        val second = decode(rebuild(first, emptyMap()))
        assertEquals(first.protocol, second.protocol)
        for ((k, v) in first.values) {
            if (k == PreservedFields.KEY) continue
            assertEquals("field $k changed in round trip", v, second.values[k])
        }
        assertEquals("preserved fields changed in round trip",
            PreservedFields.parse(first.values).toSet(),
            PreservedFields.parse(second.values).toSet())
    }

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

    @Test fun importDetectionAndParsing() {
        for (raw in listOf(socks, socksPlain, http, https,
            "socks5h://proxy.example.com:1080#RemoteDNS",
            "http://user:pass@proxy.example.com#DefaultPort",
            "socks5://user:pass@[2001:db8::1]:1080#V6")) {
            assertEquals(raw, ConfigEngine.XRAY, ConfigDetector.detect(raw))
        }
        // A plain web page is not a proxy profile.
        assertEquals(ConfigEngine.UNKNOWN, ConfigDetector.detect("https://example.com/some/page"))
        assertEquals(ConfigEngine.UNKNOWN, ConfigDetector.detect("http://example.com"))
        assertEquals(ConfigEngine.UNKNOWN, ConfigDetector.detect("socks5://:1080#NoHost"))
        assertEquals(ConfigEngine.UNKNOWN, ConfigDetector.detect("socks5://proxy.example.com:99999#BadPort"))

        val p = ProxyProfiles.parse(socks)!!
        assertEquals("socks5", p.scheme); assertEquals("proxy.example.com", p.host)
        assertEquals(1080, p.port); assertEquals("alice", p.username)
        assertEquals("s3cret", p.password); assertEquals("My SOCKS", p.name)
        assertEquals(1080, ProxyProfiles.parse(socksPlain)!!.port)
        assertEquals("p@ss", ProxyProfiles.parse(http)!!.password)
        assertEquals(80, ProxyProfiles.parse("http://user:pass@proxy.example.com#x")!!.port)

        // v2rayN style base64(user:pass) userinfo.
        val b64 = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("dave:hunter2".toByteArray())
        val legacy = ProxyProfiles.parse("socks://$b64@proxy.example.com:1080#Legacy")!!
        assertEquals("dave", legacy.username); assertEquals("hunter2", legacy.password)
        assertEquals(ConfigEngine.XRAY,
            ConfigDetector.detect("socks://$b64@proxy.example.com:1080#Legacy"))

        val meta = ProfileParser.parse(https)
        assertEquals("HTTPS 1", meta.name)
        assertEquals("proxy.example.com", meta.host); assertEquals(8443, meta.port)
        assertEquals("SOCKS5 proxy", ProfileParser.parse("socks5://proxy.example.com:1080").name)
    }

    @Test fun decodeEditRoundTripPreservesUnknown() {
        roundTrip(socks); roundTrip(http); roundTrip(https)
        roundTrip("socks://proxy.example.com:1080/extra/path?vendor=keep#Path")
        editEach(socks, mapOf(
            "name" to "Renamed", "scheme" to "socks5h",
            "address" to "other.example.com", "port" to "2080",
            "username" to "alice2", "password" to "new pass"))
        editEach(https, mapOf(
            "name" to "Renamed", "scheme" to "http",
            "address" to "other.example.com", "port" to "3128",
            "username" to "carol2", "password" to "pw2",
            "sni" to "sni.example.com", "allowInsecure" to "false",
            "pinnedPeerCertSha256" to "b".repeat(64),
            "verifyPeerCertByName" to "other.example.com",
            "alpn" to "h2", "fp" to "firefox"))
        // Manual entry from defaults builds an importable link.
        for (protocol in listOf(ManualProtocol.SOCKS, ManualProtocol.HTTP_PROXY)) {
            val values = ManualProfile.defaultsFor(protocol)
            values["name"] = "Manual"; values["address"] = "proxy.example.com"
            values["username"] = "u"; values["password"] = "p"
            val raw = rebuild(ManualProfileDecoder.Decoded(protocol, values), emptyMap())
            assertEquals(ConfigEngine.XRAY, ConfigDetector.detect(raw))
            assertEquals(protocol, decode(raw).protocol)
        }
    }

    @Test fun xrayOutboundIsRealSocksAndHttp() {
        fun primaryOutbound(raw: String): JSONObject {
            val config = JSONObject(XrayConfigBuilder.build(raw))
            val outbounds = config.getJSONArray("outbounds")
            assertEquals("tun", config.getJSONArray("inbounds")
                .getJSONObject(0).getString("protocol"))
            return outbounds.getJSONObject(0)
        }
        // Flat settings: accepted by the bundled core and current Xray
        // (settings.servers was removed upstream).
        val socksOut = primaryOutbound(socks)
        assertEquals("socks", socksOut.getString("protocol"))
        val socksSettings = socksOut.getJSONObject("settings")
        assertFalse(socksSettings.has("servers"))
        assertEquals("proxy.example.com", socksSettings.getString("address"))
        assertEquals(1080, socksSettings.getInt("port"))
        assertEquals("alice", socksSettings.getString("user"))
        assertEquals("s3cret", socksSettings.getString("pass"))

        val httpOut = primaryOutbound(http)
        assertEquals("http", httpOut.getString("protocol"))
        assertFalse(httpOut.has("streamSettings"))
        val httpSettings = httpOut.getJSONObject("settings")
        assertEquals("203.0.113.7", httpSettings.getString("address"))
        assertEquals(8080, httpSettings.getInt("port"))
        assertEquals("p@ss", httpSettings.getString("pass"))

        val httpsOut = primaryOutbound(https)
        assertEquals("http", httpsOut.getString("protocol"))
        val stream = httpsOut.getJSONObject("streamSettings")
        assertEquals("tls", stream.getString("security"))
        val tls = stream.getJSONObject("tlsSettings")
        assertEquals("cdn.example.com", tls.getString("serverName"))
        // allowInsecure=true makes current Xray reject the whole config;
        // it is never emitted. Self-signed trust is pcs/vcn.
        assertFalse(tls.has("allowInsecure"))
        assertEquals(pcs, tls.getString("pinnedPeerCertSha256"))
        assertEquals("proxy.example.com", tls.getString("verifyPeerCertByName"))
        assertEquals("chrome", tls.getString("fingerprint"))
        assertEquals(2, tls.getJSONArray("alpn").length())

        // Local proxy-only mode (no TUN) keeps the same outbound.
        val proxyMode = JSONObject(XrayConfigBuilder.buildProxy(socks, "socks"))
        assertEquals("socks", proxyMode.getJSONArray("outbounds")
            .getJSONObject(0).getString("protocol"))
        assertEquals(10880, proxyMode.getJSONArray("inbounds")
            .getJSONObject(0).getInt("port"))
    }

    @Test fun qrAndProtectedShare() {
        val size = 720
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.L,
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8")
        val matrix = QRCodeWriter().encode(socks, BarcodeFormat.QR_CODE, size, size, hints)
        val pixels = IntArray(size * size)
        for (y in 0 until size) for (x in 0 until size) {
            pixels[y * size + x] = if (matrix.get(x, y)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        assertEquals(socks, QrImageDecoder.decodePixels(pixels, size, size))
        decode(QrImageDecoder.decodePixels(pixels, size, size)!!)

        val shared = TirexNetShare.encode(
            name = "My SOCKS", engine = ConfigEngine.XRAY, raw = socks,
            origin = TirexNetShare.ProfileOrigin.MANUAL, protectedProfile = true).uri
        val payload = TirexNetShare.decode(shared).payload
        assertTrue(payload.protectedProfile)
        assertEquals(socks, payload.raw)
        assertFalse(TirexNetShare.canShare(
            TirexNetShare.ProfileOrigin.PROTECTED_IMPORT, isLocal = true, panelId = ""))
        // The sender's own copy stays fully decodable/editable.
        assertEquals(ManualProtocol.SOCKS, decode(socks).protocol)
        assertNull(ProxyProfiles.parse("https://example.com/page"))
    }
}
