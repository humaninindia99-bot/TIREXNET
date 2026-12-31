package com.tirexnet.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.Base64

/**
 * Connect-path regression for soar:// / cottendns:// / masterdns://
 * whitedns.profile links: import detection, full decode, and conversion to
 * the exact raw form each bundled engine consumes. Synthetic keys only.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class EngineConnectPathTest {

    private fun b64Url(text: String): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray(Charsets.UTF_8))

    private val soarKey: String =
        Base64.getEncoder().encodeToString(ByteArray(32) { (it + 3).toByte() })

    private fun whiteDns(scheme: String, engine: String, server: String, extra: String = ""): String {
        val json = """{"schema":"whitedns.profile","version":1,"profile":{"id":"t1","name":"Test $engine","engine":"$engine","resolvers":["1.1.1.1:53","8.8.8.8:53"],"server":$server$extra}}"""
        return "$scheme://${b64Url(json)}"
    }

    @Test
    fun soarConnectsThroughSlipNetProfile() {
        val raw = whiteDns(
            "soar", "soar",
            """{"domain":"t.example.com","public_key":"$soarKey"}""",
            ""","soarSettings":{"discovery":true,"country":"IR"}"""
        )
        assertEquals(ConfigEngine.SLIPNET, ConfigDetector.detect(raw))
        val decoded = WhiteDnsProfiles.decode(raw)
        assertNotNull(decoded)
        assertTrue(decoded!!.isValid)
        // The connect path converts to an official SlipNet soar profile.
        val slipNetRaw = WhiteDnsProfiles.soarToSlipNet(raw)
        assertNotNull("soar must convert to a SlipNet profile", slipNetRaw)
        assertTrue(slipNetRaw!!.startsWith("slipnet://"))
        val share = EngineProfiles.decodeSlipNet(slipNetRaw)
        assertNotNull(share)
        assertEquals("soar", share!!.protocol)
        // toNativeRaw (used by the connect path) yields the same form.
        val native = WhiteDnsProfiles.toNativeRaw(decoded)
        assertNotNull(native)
        assertTrue(native!!.startsWith("slipnet://"))
    }

    @Test
    fun flatSoarLinkAlsoConverts() {
        val raw = "soar://t.example.com?pk=${java.net.URLEncoder.encode(soarKey, "UTF-8")}" +
            "&resolvers=1.1.1.1,8.8.8.8&country=IR#FlatSoar"
        val slipNetRaw = WhiteDnsProfiles.soarToSlipNet(raw)
        assertNotNull(slipNetRaw)
        assertEquals("soar", EngineProfiles.decodeSlipNet(slipNetRaw!!)?.protocol)
    }

    @Test
    fun cottenConnectsThroughNativeWrapper() {
        val raw = whiteDns(
            "cottendns", "cottendns",
            """{"domain":"c.example.com","encryption_key":"synthetic-key","encryption_method":1}"""
        )
        assertEquals(ConfigEngine.COTTENDNS, ConfigDetector.detect(raw))
        val decoded = WhiteDnsProfiles.decode(raw)!!
        assertTrue(decoded.isValid)
        val native = WhiteDnsProfiles.toNativeRaw(decoded)
        assertNotNull(native)
        val profile = EngineProfiles.decodeCottenDns(native!!)
        assertNotNull("native CottenDNS wrapper must decode for the engine", profile)
        assertEquals("libcottendns.so", NativeEngineLocator.ENGINE_LIBS["CottenDNS"])
    }

    @Test
    fun masterDnsConnectsThroughNativeWrapper() {
        val raw = whiteDns(
            "masterdns", "masterdns",
            """{"domain":"m.example.com","encryption_key":"synthetic-key","encryption_method":2}"""
        )
        assertEquals(ConfigEngine.MASTERDNS, ConfigDetector.detect(raw))
        val decoded = WhiteDnsProfiles.decode(raw)!!
        assertTrue(decoded.isValid)
        val native = WhiteDnsProfiles.toNativeRaw(decoded)
        assertNotNull(native)
        val profile = MasterDnsProfiles.decode(native!!)
        assertNotNull("native MasterDNS wrapper must decode for the engine", profile)
        assertEquals("libmasterdnsvpn.so", NativeEngineLocator.ENGINE_LIBS["MasterDNS"])
    }
}
