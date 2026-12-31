package com.tirexnet.app.thefeed

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * End-to-end client test against an in-memory fake TheFeed server that
 * speaks the real wire protocol (query decode, metadata extended
 * header, deflate message stream, titles, media, upstream send).
 * UDP itself is covered by the packet build/parse vector test.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TheFeedClientTest {

    private class FakeServer(passphrase: String) {
        private val keys = TheFeedProtocol.deriveKeys(passphrase)
        val queries = ArrayList<Pair<Int, Int>>()
        var upstreamPayload: ByteArray? = null
        private var upstreamChunks = HashMap<Int, ByteArray>()
        private var upstreamTotal = 0

        val mediaBytes = "fake-jpeg-bytes".toByteArray() + ByteArray(500) { 120 }
        val mediaCrc = TheFeedProtocol.crc32(mediaBytes)
        private val mediaBlocks: List<ByteArray>
        private val channelBlocks: List<ByteArray>
        private val metaBlocks: List<ByteArray>
        private val titlesBlocks: List<ByteArray>
        val messages = listOf(
            TfMessage(1, 1700000000, "hello from dns feed"),
            TfMessage(
                2, 1700000060,
                "[IMAGE]${mediaBytes.size}:1,0:10001:2:%08x:pic.jpg\ncaption".format(mediaCrc)
            ),
            TfMessage(3, 1700000120, "third")
        )

        init {
            val mediaHeader = ByteArray(16)
            System.arraycopy(TheFeedProtocol.u32Bytes(mediaCrc), 0, mediaHeader, 0, 4)
            mediaHeader[4] = 1; mediaHeader[5] = 0
            mediaBlocks = split(mediaHeader + mediaBytes)
            val channelContent = TheFeedProtocol.compressMessages(
                TheFeedProtocol.serializeMessages(messages))
            channelBlocks = split(channelContent)
            val meta = TfMetadata(
                nextFetch = 1700003600, telegramLoggedIn = true,
                chatAvailable = true, mtprotoAvailable = true,
                channels = listOf(
                    TfChannelInfo(
                        index = 1, name = "networkti", blocks = channelBlocks.size,
                        lastMsgId = 3,
                        contentHash = TheFeedProtocol.contentHashOf(messages),
                        chatType = 0, canSend = true
                    )
                ),
                extended = true, blockCount = 0
            )
            var raw = TheFeedProtocol.serializeMetadata(meta)
            val blocks = split(raw)
            raw = raw.copyOf()
            raw[3] = blocks.size.toByte()
            val hash = TheFeedProtocol.sha256(raw.copyOfRange(7, raw.size)).copyOf(3)
            System.arraycopy(hash, 0, raw, 4, 3)
            metaBlocks = split(raw)
            val titleData = byteArrayOf(0, 1, 9) + "networkti".toByteArray() +
                byteArrayOf(11) + "Network TI!".toByteArray()
            titlesBlocks = split(byteArrayOf(0, 1) + titleData)
        }

        private fun split(data: ByteArray): List<ByteArray> {
            val out = ArrayList<ByteArray>()
            var off = 0
            while (off < data.size) {
                val size = minOf(400, data.size - off)
                out.add(data.copyOfRange(off, off + size))
                off += size
            }
            return if (out.isEmpty()) listOf(ByteArray(0)) else out
        }

        fun handle(qname: String): ByteArray {
            // Upstream block queries carry chunk bytes after the header,
            // so decode the label directly instead of decodeQuery.
            val label = qname.substringBefore(".f.example.com").replace(".", "")
            val rawLabel = TheFeedProtocol.base32Decode(label)
            val headerPlain = TheFeedProtocol.aesEcbDecryptBlock(keys.first, rawLabel.copyOf(16))
            val channel = TheFeedProtocol.getU16(headerPlain, 4)
            val block = TheFeedProtocol.getU16(headerPlain, 6)
            queries.add(channel to block)
            return when (channel) {
                TheFeedProtocol.UPSTREAM_INIT_CHANNEL -> {
                    upstreamTotal = headerPlain[2].toInt() and 0xFF
                    upstreamChunks = HashMap()
                    "READY".toByteArray()
                }
                TheFeedProtocol.UPSTREAM_DATA_CHANNEL -> {
                    val chunkLen = headerPlain[3].toInt() and 0xFF
                    val chunk = (headerPlain.copyOfRange(6, 8) +
                        rawLabel.copyOfRange(16, rawLabel.size)).copyOf(chunkLen)
                    upstreamChunks[headerPlain[2].toInt() and 0xFF] = chunk
                    if (upstreamChunks.size >= upstreamTotal) {
                        upstreamPayload = (0 until upstreamTotal)
                            .fold(ByteArray(0)) { acc, i -> acc + upstreamChunks[i]!! }
                        "OK".toByteArray()
                    } else "CONTINUE".toByteArray()
                }
                0 -> metaBlocks[block]
                1 -> channelBlocks[block]
                TheFeedProtocol.TITLES_CHANNEL -> titlesBlocks[block]
                10001 -> mediaBlocks[block]
                else -> throw TfDnsException("unknown channel $channel")
            }
        }
    }

    private fun client(server: FakeServer): TheFeedDnsClient {
        val cfg = TheFeedConfig.parse(
            "thefeed://f.example.com/e2e-passphrase?n=E2E&r=127.0.0.1:15353")!!
        return TheFeedDnsClient(
            cfg, cfg.resolvers, TfClientSettings(timeoutMs = 3000),
            transportOverride = { _, qname -> server.handle(qname) }
        )
    }

    @Test
    fun feedEndToEnd() {
        val server = FakeServer("e2e-passphrase")
        val client = client(server)
        val probe = client.probeAll(timeoutMs = 1000)
        assertTrue(probe.any { it.healthy == true })

        val meta = client.fetchMetadata()
        assertEquals(1, meta.channels.size)
        assertEquals("networkti", meta.channels[0].name)
        assertTrue(meta.chatAvailable)
        assertEquals("Network TI!", client.fetchTitles()["networkti"])

        val messages = client.fetchChannelMessages(meta.channels[0])
        assertEquals(3, messages.size)
        assertEquals("hello from dns feed", messages[0].text)

        val display = TheFeedMessages.toDisplay(messages)
        val media = display.first { it.media != null }.media!!
        val bytes = client.fetchMediaDns(media)
        assertTrue(bytes.contentEquals(server.mediaBytes))

        client.sendMessage(1, "hello upstream")
        assertEquals("hello upstream", String(server.upstreamPayload!!))
        assertTrue(client.scoreboard().first().success > 0)
    }

    @Test
    fun cacheServesUnchangedChannel() {
        val ctx = org.robolectric.RuntimeEnvironment.getApplication()
        val server = FakeServer("e2e-passphrase")
        val client = client(server)
        val meta = client.fetchMetadata()
        val info = meta.channels[0]
        val cache = TheFeedCache(ctx)
        cache.clear()
        val messages = client.fetchChannelMessages(info)
        cache.putMetadata("f.example.com", meta, mapOf("networkti" to "Network TI!"))
        cache.putChannel("f.example.com", info, messages)
        val cached = cache.isCurrent("f.example.com", info)
        assertTrue(cached != null)
        assertEquals(3, cached!!.messages.size)
        assertEquals(
            "Network TI!",
            cache.getMetadata("f.example.com")!!.first.channels[0].displayName
        )
        // A changed hash/lastMsgId is not current: refetch required.
        val changed = info.copy(lastMsgId = 99, contentHash = 12345)
        assertTrue(cache.isCurrent("f.example.com", changed) == null)
    }

    @Test
    fun wrongPassphraseFailsClosed() {
        val server = FakeServer("e2e-passphrase")
        val cfg = TheFeedConfig.parse(
            "thefeed://f.example.com/wrong-passphrase&r=127.0.0.1:15353")!!
        // Transport that goes through the real response encryption layer:
        // server answers are encrypted for the right passphrase only.
        val (_, rightResponseKey) = TheFeedProtocol.deriveKeys("e2e-passphrase")
        val client = TheFeedDnsClient(
            cfg, cfg.resolvers, TfClientSettings(timeoutMs = 500),
            transportOverride = { _, qname ->
                val data = server.handle(qname)
                val encoded = TheFeedProtocol.encodeResponse(rightResponseKey, data)
                // Client-side decode with the wrong key must throw here,
                // exactly as queryResolver does with a real TXT answer.
                val (_, wrongResponseKey) = TheFeedProtocol.deriveKeys("wrong-passphrase")
                TheFeedProtocol.decodeResponse(wrongResponseKey, encoded)
            }
        )
        try {
            client.fetchBlock(0, 0, maxAttempts = 1)
            fail("wrong passphrase must not yield metadata")
        } catch (_: TfDnsException) {
            // expected
        }
    }
}
