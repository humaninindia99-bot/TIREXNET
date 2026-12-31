package com.tirexnet.app.thefeed

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.util.Base64

/**
 * Wire-protocol vectors for the Kotlin TheFeed client. Expected values
 * were generated independently (HKDF/AES/metadata/message layouts from
 * the documented format), not by calling the code under test.
 */
class TheFeedProtocolTest {

    private fun hex(text: String): ByteArray = TheFeedProtocol.hexDecode(text)
    private fun ByteArray.hex(): String = with(TheFeedProtocol) { toHex() }

    @Test
    fun deriveKeysVector() {
        val (queryKey, responseKey) = TheFeedProtocol.deriveKeys("test-passphrase")
        assertEquals(
            "0df2869b2a6b5a84edf0cce1a04d17993dcd47a8f29df4e2c313518142e60af7",
            queryKey.hex()
        )
        assertEquals(
            "b6ada739d8287f4d879d2426a839596749b6cc3f36ffb665e2b1c925547e819b",
            responseKey.hex()
        )
        assertEquals(
            "f4450f0fee1450e453230ad8b34f9fa5cefa869d85dc7670164caee51341f7f0",
            TheFeedProtocol.deriveRelayKey("test-passphrase").hex()
        )
    }

    @Test
    fun relayPathVectors() {
        assertEquals(
            "274e048dd5d25f69",
            TheFeedProtocol.relayDomainSegment("f.example.com", "test-passphrase")
        )
        assertEquals(
            "d2b37b62ff100dcfb1bbc771",
            TheFeedProtocol.relayObjectName(1234, 0xabc, "test-passphrase")
        )
        // Deterministic and passphrase-bound.
        assertEquals(
            TheFeedProtocol.relayDomainSegment("f.example.com", "test-passphrase"),
            TheFeedProtocol.relayDomainSegment("f.example.com", "test-passphrase")
        )
        assertTrue(
            TheFeedProtocol.relayDomainSegment("f.example.com", "other") !=
                TheFeedProtocol.relayDomainSegment("f.example.com", "test-passphrase")
        )
    }

    @Test
    fun queryEncodingVectorSingleAndMultiLabel() {
        val (queryKey, _) = TheFeedProtocol.deriveKeys("test-passphrase")
        val single = TheFeedProtocol.encodeQuery(
            queryKey, channel = 5, block = 7, domain = "f.example.com",
            mode = TfQueryMode.SINGLE_LABEL,
            random4 = byteArrayOf(1, 2, 3, 4), suffix = ByteArray(0)
        )
        // AES-256-ECB(queryKey, 01020304 0005 0007 || zeros) =
        // d06f6767ae1843b810a5cf3667fba434 -> base32 lower, no padding.
        assertEquals("2bxwoz5odbb3qeffz43gp65egq.f.example.com", single)
        assertEquals(5 to 7, TheFeedProtocol.decodeQuery(queryKey, single, "f.example.com"))

        val multi = TheFeedProtocol.encodeQuery(
            queryKey, channel = 5, block = 7, domain = "f.example.com",
            mode = TfQueryMode.MULTI_LABEL,
            random4 = byteArrayOf(1, 2, 3, 4), suffix = ByteArray(0), splitAt = 12
        )
        assertEquals("d06f6767ae18.43b810a5cf3667fba434.f.example.com", multi)
        assertEquals(5 to 7, TheFeedProtocol.decodeQuery(queryKey, multi, "f.example.com"))

        // Suffix bytes are ignored by the decoder (server parity).
        val withSuffix = TheFeedProtocol.encodeQuery(
            queryKey, 0, 0, "f.example.com", TfQueryMode.SINGLE_LABEL,
            random4 = byteArrayOf(9, 9, 9, 9), suffix = byteArrayOf(1, 2, 3)
        )
        assertEquals(0 to 0, TheFeedProtocol.decodeQuery(queryKey, withSuffix, "f.example.com"))

        // Deterministic mode is stable for the same seed.
        val seed = TheFeedProtocol.u32Bytes(1700000000)
        assertEquals(
            TheFeedProtocol.encodeQueryDeterministic(
                queryKey, 3, 2, "f.example.com", TfQueryMode.SINGLE_LABEL, seed),
            TheFeedProtocol.encodeQueryDeterministic(
                queryKey, 3, 2, "f.example.com", TfQueryMode.SINGLE_LABEL, seed)
        )
        assertTrue(TheFeedProtocol.channelEligibleForSharedCache(3))
        assertFalse(TheFeedProtocol.channelEligibleForSharedCache(0))
        assertFalse(TheFeedProtocol.channelEligibleForSharedCache(TheFeedProtocol.CHAT_CHANNEL))
    }

    @Test
    fun responseRoundTripAndTamperFails() {
        val (_, responseKey) = TheFeedProtocol.deriveKeys("test-passphrase")
        val data = ByteArray(300) { (it % 251).toByte() }
        val encoded = TheFeedProtocol.encodeResponse(responseKey, data, maxPadding = 32)
        assertTrue(TheFeedProtocol.decodeResponse(responseKey, encoded).contentEquals(data))
        val tampered = Base64.getDecoder().decode(encoded)
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 1).toByte()
        try {
            TheFeedProtocol.decodeResponse(
                responseKey, Base64.getEncoder().encodeToString(tampered))
            fail("tampered response must not decode")
        } catch (_: TfProtocolException) {
            // expected: GCM tag check
        }
        val (_, wrongKey) = TheFeedProtocol.deriveKeys("wrong-passphrase")
        try {
            TheFeedProtocol.decodeResponse(wrongKey, encoded)
            fail("wrong passphrase must not decode")
        } catch (_: TfProtocolException) {
            // expected
        }
    }

    @Test
    fun metadataExtendedVector() {
        val raw = hex(
            "feed000195a45e6553f100070002096e6574776f726b74690003000004d2deadbeef0000" +
                "05786368616e000100000009010203040201"
        )
        val header = TheFeedProtocol.peekExtendedHeader(raw)
        assertNotNull(header)
        assertEquals(1, header!!.second)
        assertTrue(TheFeedProtocol.verifyExtendedHash(header.third, raw.copyOfRange(7, raw.size)))
        val meta = TheFeedProtocol.parseMetadata(raw)
        assertTrue(meta.extended)
        assertEquals(1700000000L, meta.nextFetch)
        assertTrue(meta.telegramLoggedIn)
        assertTrue(meta.chatAvailable)
        assertTrue(meta.mtprotoAvailable)
        assertEquals(2, meta.channels.size)
        val first = meta.channels[0]
        assertEquals(1, first.index)
        assertEquals("networkti", first.name)
        assertEquals(3, first.blocks)
        assertEquals(1234L, first.lastMsgId)
        assertEquals(0xdeadbeefL, first.contentHash)
        assertEquals(0, first.chatType)
        assertFalse(first.canSend)
        val second = meta.channels[1]
        assertEquals("xchan", second.name)
        assertEquals(2, second.chatType)
        assertTrue(second.canSend)
        // Legacy metadata has no extended header.
        assertNull(TheFeedProtocol.peekExtendedHeader(ByteArray(20) { 1 }))
    }

    @Test
    fun messagesVectorAndCompression() {
        val raw = hex(
            "0000000a6553f100000568656c6c6f" +
                "0000000b6553f13c0008d8b3d984d8a7d985"
        )
        val messages = TheFeedProtocol.parseMessages(raw)
        assertEquals(2, messages.size)
        assertEquals(10L, messages[0].id)
        assertEquals(1700000000L, messages[0].timestamp)
        assertEquals("hello", messages[0].text)
        assertEquals("سلام", messages[1].text)
        assertEquals(0x6fe0cda6L, TheFeedProtocol.contentHashOf(messages))
        assertTrue(TheFeedProtocol.serializeMessages(messages).contentEquals(raw))

        val deflated = hex("01636060e04a0dfec8c0c09a919a9393cfc0c0c00de4da3070dcd87cb3e5c6f29bad00")
        assertTrue(TheFeedProtocol.decompressMessages(deflated).contentEquals(raw))
        val roundTrip = TheFeedProtocol.compressMessages(raw)
        assertTrue(TheFeedProtocol.decompressMessages(roundTrip).contentEquals(raw))
        // Inflate cap rejects bombs.
        try {
            TheFeedProtocol.decompressMessages(deflated, maxOut = 4)
            fail("cap must reject")
        } catch (_: TfProtocolException) {
            // expected
        }
    }

    @Test
    fun mediaTextParsing() {
        val (meta, caption) = TheFeedProtocol.parseMediaText(
            "[IMAGE]12345:1,1:10001:42:3610a686:photo.jpg\nسلام دنیا"
        )!!
        assertEquals("[IMAGE]", meta.tag)
        assertEquals(12345L, meta.size)
        assertEquals(listOf(true, true), meta.relays)
        assertEquals(10001, meta.channel)
        assertEquals(42, meta.blocks)
        assertEquals(0x3610a686L, meta.crc32)
        assertEquals("photo.jpg", meta.filename)
        assertEquals("سلام دنیا", caption)
        // DNS relay with an out-of-range channel is dropped, GitHub stays.
        val (bad, _) = TheFeedProtocol.parseMediaText("[VIDEO]10:1,1:5:1:00000001")!!
        assertFalse(bad.hasRelay(0))
        assertTrue(bad.hasRelay(1))
        // Legacy tag without metadata is not downloadable.
        val (legacy, legacyCaption) = TheFeedProtocol.parseMediaText("[IMAGE]\nold")!!
        assertFalse(legacy.hasAnyRelay)
        assertEquals("old", legacyCaption)
        assertNull(TheFeedProtocol.parseMediaText("plain text"))
        assertEquals("evil.jpg", TheFeedProtocol.sanitiseMediaFilename("../../evil.jpg"))
    }

    @Test
    fun mediaHeaderAndDecompress() {
        val block0 = ByteArray(16)
        TheFeedProtocol.putU16(block0, 0, 0x3610)
        block0[2] = 0x0a; block0[3] = 0x68.toByte()
        block0[4] = 1; block0[5] = 0
        val header = TheFeedProtocol.decodeMediaHeader(block0)
        assertEquals(0x36100a68L, header.crc32)
        assertEquals(1, header.version)
        assertEquals(0, header.compression)
        assertEquals(
            "hello",
            String(TheFeedProtocol.decompressMedia("hello".toByteArray(), 0))
        )
    }

    @Test
    fun ed25519Rfc8032Vector() {
        val pub = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val sig = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        assertTrue(Ed25519Verify.verify(pub, ByteArray(0), sig))
        assertFalse(Ed25519Verify.verify(pub, "x".toByteArray(), sig))
    }

    @Test
    fun extraBlockVerifyAndFailClosed() {
        val pub = hex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
        val extra = TheFeedProtocol.parseExtraBlock(
            hex(
                "5842010100010008000000006553f1000200103a389204a01c6dcbb9c1097d626e697b" +
                    "030040cf5f7e9fabd8b6c0f021f04acb01bb4a99b4d3675f7de181e9f8d1ced6c356b3ac" +
                    "9a958d61649d2fe8881eb58b3ebbd58562b98db3f500db5d80f5c46db54a0b00" +
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
        )
        assertEquals(1700000000L, extra.timestamp)
        val content = "canonical-channel-content".toByteArray()
        assertTrue(TheFeedProtocol.verifyExtraBlock(pub, 3, extra, content))
        // Wrong channel, wrong content and wrong key all fail closed.
        assertFalse(TheFeedProtocol.verifyExtraBlock(pub, 4, extra, content))
        assertFalse(TheFeedProtocol.verifyExtraBlock(pub, 3, extra, "tampered".toByteArray()))
        assertFalse(TheFeedProtocol.verifyExtraBlock(ByteArray(32) { 7 }, 3, extra, content))
    }

    @Test
    fun titlesVersionRelayInfo() {
        val titles = TheFeedProtocol.decodeTitles(
            hex("0001096e6574776f726b74690b") + "Network TI!".toByteArray()
        )
        assertEquals("Network TI!", titles["networkti"])
        assertEquals("1.2.3", TheFeedProtocol.decodeVersion(
            TheFeedProtocol.u16Bytes(5) + "1.2.3".toByteArray() + ByteArray(100) { 9 }))
        assertEquals(
            "owner/repo",
            TheFeedProtocol.parseRelayInfo("gh=owner/repo\nother=x\n".toByteArray())
        )
        assertEquals("", TheFeedProtocol.parseRelayInfo("other=x".toByteArray()))
    }

    @Test
    fun upstreamAndSendQueryShapes() {
        val (queryKey, _) = TheFeedProtocol.deriveKeys("test-passphrase")
        val init = TheFeedProtocol.encodeUpstreamInit(queryKey, 0x1234, 3, 1, 2, "f.example.com")
        assertTrue(init.endsWith(".f.example.com"))
        assertEquals(26, init.substringBefore('.').length) // 16 bytes base32
        val block = TheFeedProtocol.encodeUpstreamBlock(
            queryKey, 0x1234, 0, ByteArray(8) { it.toByte() }, "f.example.com")
        assertTrue(block.endsWith(".f.example.com"))
        val send = TheFeedProtocol.encodeSendQuery(
            queryKey, 2, "hi".toByteArray(), "f.example.com")
        assertTrue(send.endsWith(".f.example.com"))
        assertTrue(send.count { it == '.' } >= 3) // header.data.domain
    }

    @Test
    fun dnsPacketBuildAndParse() {
        val query = TheFeedDnsClient.buildDnsQuery(0x1234, "abc.f.example.com")
        assertEquals(0x1234, TheFeedProtocol.getU16(query, 0))
        // Hand-built response: header + question + TXT answer "aGVsbG8=".
        val response = ArrayList<Byte>()
        fun add(bytes: ByteArray) = bytes.forEach { response.add(it) }
        add(TheFeedProtocol.u16Bytes(0x1234))
        add(byteArrayOf(0x81.toByte(), 0x80.toByte())) // QR RD RA, rcode 0
        add(TheFeedProtocol.u16Bytes(1)); add(TheFeedProtocol.u16Bytes(1))
        add(TheFeedProtocol.u16Bytes(0)); add(TheFeedProtocol.u16Bytes(0))
        for (label in listOf("abc", "f", "example", "com")) {
            response.add(label.length.toByte()); add(label.toByteArray())
        }
        response.add(0)
        add(TheFeedProtocol.u16Bytes(16)); add(TheFeedProtocol.u16Bytes(1))
        add(byteArrayOf(0xC0.toByte(), 0x0C)) // name pointer
        add(TheFeedProtocol.u16Bytes(16)); add(TheFeedProtocol.u16Bytes(1))
        add(TheFeedProtocol.u32Bytes(60))
        val txt = "aGVsbG8="
        add(TheFeedProtocol.u16Bytes(txt.length + 1))
        response.add(txt.length.toByte()); add(txt.toByteArray())
        val packet = ByteArray(response.size) { response[it] }
        assertEquals(
            listOf("aGVsbG8="),
            TheFeedDnsClient.parseDnsTxtAnswers(packet, packet.size, 0x1234)
        )
        assertNull(TheFeedDnsClient.parseDnsTxtAnswers(packet, packet.size, 0x9999))
    }

    @Test
    fun resolverScoring() {
        assertEquals(0.2, TfResolverStat().score(), 0.0001)
        val good = TfResolverStat(success = 10, failure = 0, totalMs = 1000)
        val bad = TfResolverStat(success = 1, failure = 9, totalMs = 9000)
        assertTrue(good.score() > bad.score())
        // successRate^2 / (avgMs/5000 + 1) = 1 / (100/5000 + 1)
        assertEquals(1.0 / 1.02, good.score(), 0.0001)
        assertEquals("8.8.8.8:53", TheFeedDnsClient.normalizeResolver("8.8.8.8"))
        assertEquals("8.8.8.8:5353", TheFeedDnsClient.normalizeResolver("8.8.8.8:5353"))
    }
}
