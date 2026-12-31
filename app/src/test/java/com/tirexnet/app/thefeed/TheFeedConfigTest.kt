package com.tirexnet.app.thefeed

import com.tirexnet.app.engine.ConfigDetector
import com.tirexnet.app.engine.ConfigEngine
import com.tirexnet.app.engine.ManualOutcome
import com.tirexnet.app.engine.ManualProfile
import com.tirexnet.app.engine.ManualProfileDecoder
import com.tirexnet.app.engine.ManualProtocol
import com.tirexnet.app.engine.ProfileParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.Base64

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TheFeedConfigTest {

    private val sk: String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { it.toByte() })

    @Test
    fun parsesUpstreamTheFeedUri() {
        val raw = "thefeed://f.example.com/my%20key?n=My%20Feed&sk=$sk&d=a.example.com,b.example.com&r=1.1.1.1,8.8.8.8:53"
        val cfg = TheFeedConfig.parse(raw)
        assertNotNull(cfg)
        cfg!!
        assertEquals("thefeed", cfg.scheme)
        assertEquals("f.example.com", cfg.domain)
        assertEquals("my key", cfg.key)
        assertEquals("My Feed", cfg.nickname)
        assertEquals("ok", cfg.serverKeyState)
        assertEquals(listOf("a.example.com", "b.example.com"), cfg.extraDomains)
        assertEquals(listOf("1.1.1.1", "8.8.8.8:53"), cfg.resolvers)
        assertEquals(ConfigEngine.THEFEED, ConfigDetector.detect(raw))
        val meta = ProfileParser.parse(raw)
        assertEquals("My Feed", meta.name)
        assertEquals("f.example.com", meta.host)
    }

    @Test
    fun roundTripPreservesUnknownParams() {
        val raw = "tirexnet://feed/f.example.com/secret?n=Feed&sk=$sk&c=c.example.com&m=m.example.com" +
            "&api=http%3A%2F%2F116.203.60.242%3A2088&vendor=xyz&r=9.9.9.9"
        val first = TheFeedConfig.parse(raw)!!
        val second = TheFeedConfig.parse(first.build())!!
        assertEquals(first, second)
        assertEquals("xyz", second.extraParams["vendor"])
        assertTrue(first.build().substringAfterLast('&').startsWith("r="))
    }

    @Test
    fun decoderAndManualBuildRoundTrip() {
        val raw = "thefeed://f.example.com/secret?n=Feed&sk=$sk&d=a.example.com&vendor=1&r=1.1.1.1"
        val decoded = ManualProfileDecoder.decode(raw)
        assertNotNull(decoded)
        decoded!!
        assertEquals(ManualProtocol.THEFEED, decoded.protocol)
        assertEquals("f.example.com", decoded.values["domain"])
        assertEquals("secret", decoded.values["key"])
        val edited = decoded.values.toMutableMap()
        edited["nickname"] = "Edited"
        edited["name"] = "Edited"
        val out = ManualProfile.build(decoded.protocol, edited)
        assertTrue(out is ManualOutcome.Ok)
        val rebuilt = TheFeedConfig.parse((out as ManualOutcome.Ok).raw)!!
        assertEquals("Edited", rebuilt.nickname)
        assertEquals("1", rebuilt.extraParams["vendor"])
        assertEquals(listOf("a.example.com"), rebuilt.extraDomains)
    }

    @Test
    fun rejectsInvalid() {
        assertNull(TheFeedConfig.parse("thefeed://nodot/key"))
        assertNull(TheFeedConfig.parse("thefeed://f.example.com/"))
        assertEquals(ConfigEngine.UNKNOWN, ConfigDetector.detect("thefeed://nodot/key"))
    }

    @Test
    fun chatCryptoRoundTrip() {
        val aliceSeed = ByteArray(32) { (it * 7 + 1).toByte() }
        val bobSeed = ByteArray(32) { (it * 13 + 5).toByte() }
        val aliceAddr = TheFeedCrypto.addressOf(aliceSeed)
        val bobAddr = TheFeedCrypto.addressOf(bobSeed)
        assertEquals(43, aliceAddr.length)
        val blob = TheFeedCrypto.encrypt(aliceSeed, bobAddr, "سلام دنیا")
        assertEquals("سلام دنیا", TheFeedCrypto.decrypt(bobSeed, aliceAddr, blob))
        assertEquals(
            TheFeedCrypto.fingerprint(aliceSeed, bobAddr),
            TheFeedCrypto.fingerprint(bobSeed, aliceAddr)
        )
    }
}
