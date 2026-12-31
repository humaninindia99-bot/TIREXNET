package com.tirexnet.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * Round-trip tests for the 2026-12-31 Android fix round.
 * Samples are synthetic (no real keys/tokens).
 * Place under app/src/test/java/com/tirexnet/app/engine/.
 */
class WhiteDnsProfilesTest {

    private fun link(scheme: String, json: String): String =
        scheme + "://" + Base64.getUrlEncoder().withoutPadding()
            .encodeToString(json.toByteArray(Charsets.UTF_8))

    private val soarJson = """
        {"profile":{"id":"p1","name":"Soar Sample","resolvers":["1.1.1.1:53","8.8.8.8"],
        "server":{"domain":"t.example.com","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","extra_server":"keep"},
        "soarSettings":{"transport":"udp","discovery":true,"discoveryWant":8,"discoveryConcurrency":4,
        "discoveryPaceMs":120,"safeQName":true,"maxQName":180,"maxAnswer":512,"holdMs":200,
        "maxInflight":16,"maxPathWindow":8,"maxStreams":32,"streamWindowKiB":64,"sendBufferKiB":128,
        "sessionIdleSeconds":90,"dialTimeoutSeconds":10,"country":"IR","futureKnob":7}},
        "schema":"whitedns.profile","version":1,"futureRoot":{"x":1}}
    """.trimIndent()

    private val cottenJson = """
        {"profile":{"engine":"cottendns","id":"c1","name":"Cotten Sample",
        "resolvers":["9.9.9.9:53"],
        "server":{"domain":"c.example.com","encryption_key":"sample-key","encryption_method":3}},
        "schema":"whitedns.profile","version":1}
    """.trimIndent()

    private val masterJson = """
        {"profile":{"engine":"masterdns","id":"m1","name":"Master Sample",
        "server":{"domain":"m.example.com","encryption_key":"sample-key","encryption_method":1}},
        "schema":"whitedns.profile","version":1}
    """.trimIndent()

    @Test fun soarDecodesEveryNestedField() {
        val d = WhiteDnsProfiles.decode(link("soar", soarJson))!!
        assertTrue(d.errors.toString(), d.isValid)
        assertEquals("Soar Sample", d.name)
        assertEquals("t.example.com", d.domain)
        assertEquals("8", d.values["soar.discoveryWant"])
        assertEquals("64", d.values["soar.streamWindowKiB"])
        assertEquals("IR", d.values["country"])
        assertTrue(d.preserved.any { it.first == "server.extra_server" })
        assertTrue(d.preserved.any { it.first == "root.futureRoot" })
    }

    @Test fun soarRoundTripPreservesUnknownAndEdits() {
        val d = WhiteDnsProfiles.decode(link("soar", soarJson))!!
        val edited = LinkedHashMap(d.values)
        edited["name"] = "Renamed"
        edited["soar.maxStreams"] = "48"
        val rebuilt = WhiteDnsProfiles.rebuild("soar", edited, d.preserved)
        val again = WhiteDnsProfiles.decode(rebuilt)!!
        assertEquals("Renamed", again.name)
        assertEquals("48", again.values["soar.maxStreams"])
        assertEquals("7", again.values["soar.futureKnob"])
        assertTrue(again.preserved.any { it.first == "server.extra_server" })
        assertTrue(again.preserved.any { it.first == "root.futureRoot" })
    }

    @Test fun cottenAndMasterDecodeAndConvertToNative() {
        val cotten = WhiteDnsProfiles.decode(link("cottendns", cottenJson))!!
        assertTrue(cotten.isValid)
        val cottenNative = WhiteDnsProfiles.toNativeRaw(cotten)
        assertNotNull(cottenNative)
        assertTrue(cottenNative!!.startsWith("cottendns://"))

        // MasterDNS sample has no resolvers: still importable, defaults on convert.
        val master = WhiteDnsProfiles.decode(link("masterdns", masterJson))!!
        assertTrue(master.errors.toString(), master.isValid)
        val masterNative = WhiteDnsProfiles.toNativeRaw(master)
        assertNotNull(masterNative)
        assertTrue(masterNative!!.startsWith("masterdns://"))
    }

    @Test fun flatWrapperIsNotWhiteDnsProfile() {
        val flat = link("masterdns", """{"name":"x","domains":"m.example.com"}""")
        assertFalse(WhiteDnsProfiles.isWhiteDnsProfile(flat))
        assertTrue(WhiteDnsProfiles.isWhiteDnsProfile(link("masterdns", masterJson)))
    }

    @Test fun vmessStandardUrlSafeNoPadding() {
        val json = """{"v":"2","ps":"VM Sample","add":"vm.example.com","port":443,""" +
            """"id":"11111111-2222-3333-4444-555555555555","aid":0,"scy":"auto","net":"ws",""" +
            """"type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"s.example.com",""" +
            """"future":true}"""
        val encoded = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(json.toByteArray(Charsets.UTF_8))
        val d = VmessProfiles.decode("vmess://$encoded#Remark")!!
        assertTrue(d.errors.toString(), d.isValid)
        assertEquals("VM Sample", d.name)
        assertEquals("443", d.values["port"])
        val again = VmessProfiles.decode(VmessProfiles.rebuild(d.values, d.preserved))!!
        assertEquals("vm.example.com", again.values["address"])
        assertTrue(again.preserved.any { it.first == "json.future" })
    }

    @Test fun vmessUrlStyle() {
        val raw = "vmess://11111111-2222-3333-4444-555555555555@vm.example.com:8443" +
            "?type=ws&security=tls&path=%2Fws&host=cdn.example.com&sni=s.example.com&vendor=1#My%20VM"
        val d = VmessProfiles.decode(raw)!!
        assertEquals("url", d.form)
        assertTrue(d.errors.toString(), d.isValid)
        assertEquals("My VM", d.name)
        assertEquals("8443", d.values["port"])
        assertEquals("/ws", d.values["path"])
        val again = VmessProfiles.decode(VmessProfiles.rebuild(d.values, d.preserved))!!
        assertEquals("json", again.form)
        assertEquals("My VM", again.name)
        assertTrue(again.preserved.any { it.first == "json.vendor" })
    }

    @Test fun queryTypesToggleAnySubsetInOrder() {
        var selected = QueryTypes.DEFAULT
        selected = QueryTypes.toggle(selected, "AAAA")
        selected = QueryTypes.toggle(selected, "MX")
        assertEquals(listOf("TXT", "HTTPS", "CNAME", "SRV", "A"), selected)
        selected = QueryTypes.toggle(selected, "AAAA") // back on, at the end
        assertEquals(listOf("TXT", "HTTPS", "CNAME", "SRV", "A", "AAAA"), selected)
        // Last active type cannot be turned off.
        assertEquals(listOf("A"), QueryTypes.toggle(listOf("A"), "A"))
        assertNull(QueryTypes.validate(listOf("TXT")))
        assertNotNull(QueryTypes.validate(emptyList()))
    }

    @Test fun slipNetUnlockClearsLockAndKeepsResolver() {
        val fields = MutableList(84) { "" }
        fields[0] = "30"; fields[1] = "soar"; fields[2] = "Locked Sample"
        fields[3] = "t.example.com"; fields[31] = "1"; fields[32] = "hash"
        fields[36] = "1"; fields[37] = "1.1.1.1:53:0"
        val unlocked = SlipNetSegments.unlock(SlipNetSegments.split(fields.joinToString("|")))
        val byIndex = unlocked.associateBy { it.index }
        assertEquals("0", byIndex[31]?.value)
        assertEquals("", byIndex[32]?.value)
        assertEquals("1.1.1.1:53:0", byIndex[4]?.value)
        assertTrue(SlipNetSegments.rebuild(unlocked).startsWith("slipnet://"))
    }

    @Test fun wireGuardAndOpenVpnChecksAreClear() {
        val key = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val wg = """
            [Interface]
            PrivateKey = $key
            Address = 10.0.0.2/32
            Jc = 4
            [Peer]
            PublicKey = $key
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = wg.example.com:51820
        """.trimIndent()
        assertTrue(VpnProfileCheck.wireGuard(wg).isEmpty())
        assertTrue(VpnProfileCheck.wireGuard("[Interface]\nPrivateKey = nope")
            .any { it.contains("private key", true) })

        val ovpn = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nauth-user-pass\n<ca>\nCERT\n</ca>"
        val check = VpnProfileCheck.openVpn(ovpn)
        assertTrue(check.errors.isEmpty())
        assertTrue(check.needsCredentials)
    }

    @Test fun queryTypesNullSvcbOptInNotDefault() {
        assertTrue("NULL" in QueryTypes.ALL && "SVCB" in QueryTypes.ALL)
        assertFalse("NULL" in QueryTypes.DEFAULT)
        assertFalse("SVCB" in QueryTypes.DEFAULT)
        assertEquals(listOf("TXT", "NULL"),
            QueryTypes.toggle(listOf("TXT"), "NULL"))
        assertEquals(listOf("SVCB"),
            QueryTypes.parse("SVCB,NOPE,SVCB"))
    }

    @Test fun tirexNetDnsSettingsValidation() {
        val pubkey = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(ByteArray(32) { 2 })
        val ok = TirexNetDnsSettings(
            domain = "t.example.com", pubkey = pubkey, token = "sample",
            queryTypes = listOf("TXT", "A")
        )
        assertTrue(ok.validate().toString(), ok.validate().isEmpty())
        val bad = ok.copy(queryTypes = emptyList(), mtuMin = 200, mtuMax = 100)
        assertTrue(bad.validate().containsKey("queryTypes"))
        assertTrue(bad.validate().containsKey("mtuMin"))
        val roundTrip = TirexNetDnsSettings.fromValues(ok.toValues())
        assertEquals(listOf("TXT", "A"), roundTrip.queryTypes)
        // v3 fields survive values round trip; legacy transport accepted.
        val v3 = ok.copy(dnsTcp = "only", parallel = 6, compression = false,
            caseRandomize = true, queryTypes = listOf("NULL", "SVCB", "A"))
        assertTrue(v3.validate().toString(), v3.validate().isEmpty())
        val v3Back = TirexNetDnsSettings.fromValues(v3.toValues())
        assertEquals(listOf("NULL", "SVCB", "A"), v3Back.queryTypes)
        assertEquals(6, v3Back.parallel)
        assertFalse(v3Back.compression)
        assertTrue(v3Back.caseRandomize)
    }
}
