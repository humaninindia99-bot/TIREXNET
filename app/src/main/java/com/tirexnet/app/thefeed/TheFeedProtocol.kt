package com.tirexnet.app.thefeed

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * TheFeed wire protocol, ported to Kotlin for TirexNet.
 *
 * Protocol-compatible with TheFeed (https://github.com/sartoopjj/thefeed),
 * MIT License, Copyright (c) 2026 Sarto — see assets/thefeed-attribution.txt.
 * This is an independent Kotlin implementation of the documented wire
 * format (config thefeed://<domain>/<passphrase>?n=&sk=&d=&r=), so a config
 * issued by any TheFeed server works here exactly as in the upstream client:
 *
 *  - keys: master = SHA-256(passphrase); HKDF-SHA256(master, info=
 *    "thefeed-query" / "thefeed-response") -> AES-256 query/response keys.
 *  - query: payload random(4) || channel u16be || block u16be, zero-padded
 *    to one AES block, AES-256-ECB encrypted, 0-4 random suffix bytes;
 *    base32 (single label) or hex split over two labels, under the domain.
 *  - response: TXT strings joined -> base64 -> AES-256-GCM(responseKey)
 *    plaintext = length u16be || data || random padding.
 *  - channel 0 = metadata (extended FE ED header: flags, blockCount,
 *    3-byte content hash; then nextFetch, flags, channels with
 *    name/blocks/lastMsgId/contentHash/type/canSend).
 *  - data channels: blocks of 200-600 bytes concatenate to
 *    compressionByte || deflate(message stream); each message is
 *    id u32be || timestamp u32be || textLen u16be || text.
 *  - sk= pins an Ed25519 server key: the signed ExtraBlock after a
 *    channel's blocks must verify (fail-closed) for metadata, channel
 *    content, titles, relay-info and profile-pics.
 *  - media: message text "[TAG]<size>:<relayFlags>:<ch>:<blocks>:<crc32hex>
 *    [:<filename>]\n<caption>"; DNS media channels carry a 16-byte header
 *    (crc32, version, compression) + file bytes; the GitHub relay carries
 *    an AES-GCM blob under a passphrase-derived relay key at an HMAC path.
 */

enum class TfQueryMode { SINGLE_LABEL, MULTI_LABEL }

data class TfChannelInfo(
    val index: Int,                 // 1-based channel number on the wire
    val name: String,
    val displayName: String = "",
    val blocks: Int,
    val lastMsgId: Long,
    val contentHash: Long,          // CRC32 of serialized messages (u32)
    val chatType: Int,              // 0 telegram, 1 private, 2 X
    val canSend: Boolean
) {
    val title: String get() = displayName.ifBlank { name }
}

data class TfMetadata(
    val nextFetch: Long,
    val telegramLoggedIn: Boolean,
    val chatAvailable: Boolean,
    val mtprotoAvailable: Boolean,
    val channels: List<TfChannelInfo>,
    val extended: Boolean,
    val blockCount: Int
)

data class TfMessage(val id: Long, val timestamp: Long, val text: String)

data class TfMediaMeta(
    val tag: String,
    val size: Long,
    val relays: List<Boolean>,      // [0]=DNS, [1]=GitHub
    val channel: Int,
    val blocks: Int,
    val crc32: Long,
    val filename: String
) {
    fun hasRelay(idx: Int): Boolean = idx in relays.indices && relays[idx]
    val hasAnyRelay: Boolean get() = relays.any { it }
}

data class TfExtraBlock(
    val version: Int, val count: Int, val index: Int,
    val timestamp: Long, val digest: ByteArray, val signature: ByteArray
)

data class TfProfilePic(
    val username: String, val offset: Long, val size: Long, val crc32: Long,
    val mime: Int, val dnsChannel: Int, val dnsBlocks: Int
)

data class TfProfilePics(
    val bundleSize: Long, val bundleCrc32: Long, val relays: List<Boolean>,
    val entries: List<TfProfilePic>
)

class TfProtocolException(message: String) : Exception(message)

object TheFeedProtocol {
    const val METADATA_CHANNEL = 0
    const val MEDIA_CHANNEL_START = 10000
    const val MEDIA_CHANNEL_END = 60000
    const val SEND_CHANNEL = 0xFFFE
    const val ADMIN_CHANNEL = 0xFFFD
    const val UPSTREAM_INIT_CHANNEL = 0xFFFC
    const val UPSTREAM_DATA_CHANNEL = 0xFFFB
    const val VERSION_CHANNEL = 0xFFFA
    const val TITLES_CHANNEL = 0xFFF9
    const val RELAY_INFO_CHANNEL = 0xFFF8
    const val PROFILE_PICS_CHANNEL = 0xFFF7
    const val CHAT_CHANNEL = 0xFFF6
    const val CHAT_INFO_CHANNEL = 0xFFF5
    const val MAX_UPSTREAM_BLOCK_PAYLOAD = 8
    const val MAX_UPSTREAM_BLOCKS = 128
    const val MIN_BLOCK_PAYLOAD = 200
    const val MAX_BLOCK_PAYLOAD = 600

    private val random = SecureRandom()

    // ------------------------------------------------------------- keys
    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** HKDF-SHA256 (RFC 5869), salt = zeros when null, as in Go's hkdf.New. */
    fun hkdfSha256(ikm: ByteArray, info: ByteArray, length: Int, salt: ByteArray? = null): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt ?: ByteArray(32), "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        val out = ByteArrayOutputStream()
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t); mac.update(info); mac.update(counter.toByte())
            t = mac.doFinal()
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    /** Returns (queryKey, responseKey). */
    fun deriveKeys(passphrase: String): Pair<ByteArray, ByteArray> {
        val master = sha256(passphrase.toByteArray(StandardCharsets.UTF_8))
        return hkdfSha256(master, "thefeed-query".toByteArray(StandardCharsets.UTF_8), 32) to
            hkdfSha256(master, "thefeed-response".toByteArray(StandardCharsets.UTF_8), 32)
    }

    fun deriveRelayKey(passphrase: String): ByteArray {
        val master = sha256(passphrase.toByteArray(StandardCharsets.UTF_8))
        return hkdfSha256(master, "thefeed-relay".toByteArray(StandardCharsets.UTF_8), 32)
    }

    private fun relayHmacHex(passphrase: String, context: String, message: String): String {
        val master = sha256(passphrase.toByteArray(StandardCharsets.UTF_8))
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(master, "HmacSHA256"))
        mac.update(context.toByteArray(StandardCharsets.UTF_8))
        mac.update(0)
        return mac.doFinal(message.toByteArray(StandardCharsets.UTF_8)).toHex()
    }

    fun relayDomainSegment(domain: String, passphrase: String): String =
        relayHmacHex(passphrase, "thefeed-relay-domain", domain).take(16)

    fun relayObjectName(size: Long, crc32: Long, passphrase: String): String =
        relayHmacHex(passphrase, "thefeed-relay-object", "%d_%08x".format(size, crc32)).take(24)

    // ------------------------------------------------------------- AES
    fun aesEcbEncryptBlock(key: ByteArray, block16: ByteArray): ByteArray {
        require(block16.size == 16)
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(block16)
    }

    fun aesEcbDecryptBlock(key: ByteArray, block16: ByteArray): ByteArray {
        require(block16.size == 16)
        val cipher = Cipher.getInstance("AES/ECB/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(block16)
    }

    /** nonce || AES-256-GCM ciphertext+tag. */
    fun gcmEncrypt(key: ByteArray, plaintext: ByteArray, nonce: ByteArray? = null): ByteArray {
        val n = nonce ?: ByteArray(12).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, n))
        return n + cipher.doFinal(plaintext)
    }

    fun gcmDecrypt(key: ByteArray, blob: ByteArray): ByteArray {
        if (blob.size < 12 + 16) throw TfProtocolException("ciphertext too short: ${blob.size}")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"),
            GCMParameterSpec(128, blob.copyOfRange(0, 12))
        )
        return try {
            cipher.doFinal(blob.copyOfRange(12, blob.size))
        } catch (e: Exception) {
            throw TfProtocolException("decrypt failed (wrong key or tampered data)")
        }
    }

    // ------------------------------------------------------------- base32
    private const val B32 = "abcdefghijklmnopqrstuvwxyz234567"

    fun base32Encode(data: ByteArray): String {
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(B32[(buffer shr bits) and 31])
            }
        }
        if (bits > 0) sb.append(B32[(buffer shl (5 - bits)) and 31])
        return sb.toString()
    }

    fun base32Decode(text: String): ByteArray {
        val out = ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (ch in text.lowercase()) {
            val v = B32.indexOf(ch)
            if (v < 0) throw TfProtocolException("invalid base32 character '$ch'")
            buffer = (buffer shl 5) or v
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.write((buffer shr bits) and 0xFF)
            }
        }
        return out.toByteArray()
    }

    fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    fun hexDecode(text: String): ByteArray {
        if (text.length % 2 != 0) throw TfProtocolException("odd hex length")
        return ByteArray(text.length / 2) { i ->
            val hi = Character.digit(text[i * 2], 16)
            val lo = Character.digit(text[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) throw TfProtocolException("invalid hex")
            ((hi shl 4) or lo).toByte()
        }
    }

    // ------------------------------------------------------------- queries
    private fun joinQName(labels: List<String>, domain: String): String {
        for (label in labels) {
            if (label.isEmpty() || label.length > 63)
                throw TfProtocolException("DNS label too long (${label.length})")
        }
        val qname = (labels + domain.trimEnd('.')).joinToString(".")
        if (qname.length > 253) throw TfProtocolException("DNS query name too long (${qname.length})")
        return qname
    }

    private fun encryptQueryPayload(queryKey: ByteArray, payload8: ByteArray): ByteArray {
        require(payload8.size == 8)
        return aesEcbEncryptBlock(queryKey, payload8 + ByteArray(8))
    }

    private fun decryptQueryPayload(queryKey: ByteArray, ciphertext: ByteArray): ByteArray {
        if (ciphertext.size < 16) throw TfProtocolException("query ciphertext too short")
        val plain = aesEcbDecryptBlock(queryKey, ciphertext.copyOf(16))
        for (i in 8 until 16) {
            if (plain[i].toInt() != 0) throw TfProtocolException("query integrity check failed (wrong key?)")
        }
        return plain.copyOf(8)
    }

    /**
     * Encode a block query. [random4]/[suffix] are injectable for tests;
     * production callers leave them null (fresh randomness per query, which
     * also defeats resolver caching of stale answers).
     */
    fun encodeQuery(
        queryKey: ByteArray, channel: Int, block: Int, domain: String,
        mode: TfQueryMode, random4: ByteArray? = null, suffix: ByteArray? = null,
        splitAt: Int? = null
    ): String {
        val payload = ByteArray(8)
        val head = random4 ?: ByteArray(4).also { random.nextBytes(it) }
        System.arraycopy(head, 0, payload, 0, 4)
        putU16(payload, 4, channel)
        putU16(payload, 6, block)
        val suf = suffix ?: ByteArray(random.nextInt(5)).also { random.nextBytes(it) }
        val ciphertext = encryptQueryPayload(queryKey, payload) + suf
        return when (mode) {
            TfQueryMode.SINGLE_LABEL -> joinQName(listOf(base32Encode(ciphertext)), domain)
            TfQueryMode.MULTI_LABEL -> {
                val hex = ciphertext.toHex()
                val split = splitAt ?: run {
                    val minFirst = 8
                    val maxFirst = maxOf(minFirst + 1, hex.length - 4)
                    minFirst + random.nextInt(maxFirst - minFirst + 1)
                }
                joinQName(listOf(hex.substring(0, split), hex.substring(split)), domain)
            }
        }
    }

    /** Deterministic query for shared-resolver-cache mode (eligible channels only). */
    fun encodeQueryDeterministic(
        queryKey: ByteArray, channel: Int, block: Int, domain: String,
        mode: TfQueryMode, seed: ByteArray
    ): String {
        require(seed.isNotEmpty()) { "deterministic seed required" }
        val det = sha256(
            domain.trimEnd('.').toByteArray(StandardCharsets.UTF_8) + byteArrayOf(0) + seed +
                byteArrayOf(
                    (channel shr 8).toByte(), channel.toByte(),
                    (block shr 8).toByte(), block.toByte()
                )
        )
        val suffixLen = (det[4].toInt() and 0xFF) % 5
        val suffix = det.copyOfRange(5, 5 + suffixLen)
        val hexLen = (16 + suffixLen) * 2
        val split = if (mode == TfQueryMode.MULTI_LABEL) {
            val minFirst = 8
            val maxFirst = maxOf(minFirst + 1, hexLen - 4)
            minFirst + (det[16].toInt() and 0xFF) % (maxFirst - minFirst + 1)
        } else null
        return encodeQuery(queryKey, channel, block, domain, mode, det.copyOf(4), suffix, split)
    }

    fun channelEligibleForSharedCache(channel: Int): Boolean = channel !in setOf(
        METADATA_CHANNEL, SEND_CHANNEL, ADMIN_CHANNEL,
        UPSTREAM_INIT_CHANNEL, UPSTREAM_DATA_CHANNEL, CHAT_CHANNEL
    )

    /** Decode a query name back to (channel, block) — server-parity / tests. */
    fun decodeQuery(queryKey: ByteArray, qname: String, domain: String): Pair<Int, Int> {
        val suffix = "." + domain.trimEnd('.')
        val name = qname.trimEnd('.')
        if (!name.lowercase().endsWith(suffix.lowercase()))
            throw TfProtocolException("domain mismatch")
        val encoded = name.dropLast(suffix.length)
        val joined = encoded.replace(".", "")
        val candidates = listOf(joined, encoded.substringBefore('.'))
        for (candidate in candidates) {
            for (decode in listOf({ s: String -> base32Decode(s) }, { s: String -> hexDecode(s) })) {
                try {
                    val payload = decryptQueryPayload(queryKey, decode(candidate))
                    return getU16(payload, 4) to getU16(payload, 6)
                } catch (_: Exception) { /* try next form */ }
            }
        }
        throw TfProtocolException("decode query: invalid encoding")
    }

    // ------------------------------------------------------------- responses
    fun encodeResponse(responseKey: ByteArray, data: ByteArray, maxPadding: Int = 32): String {
        val padLen = if (maxPadding > 0) random.nextInt(maxPadding + 1) else 0
        val padded = ByteArray(2 + data.size + padLen)
        putU16(padded, 0, data.size)
        System.arraycopy(data, 0, padded, 2, data.size)
        if (padLen > 0) {
            val pad = ByteArray(padLen).also { random.nextBytes(it) }
            System.arraycopy(pad, 0, padded, 2 + data.size, padLen)
        }
        return Base64.getEncoder().encodeToString(gcmEncrypt(responseKey, padded))
    }

    fun decodeResponse(responseKey: ByteArray, encoded: String): ByteArray {
        val ciphertext = try {
            Base64.getDecoder().decode(encoded.trim())
        } catch (e: Exception) {
            throw TfProtocolException("base64 decode failed")
        }
        val padded = gcmDecrypt(responseKey, ciphertext)
        if (padded.size < 2) throw TfProtocolException("response too short")
        val dataLen = getU16(padded, 0)
        if (dataLen > padded.size - 2)
            throw TfProtocolException("invalid data length in response: $dataLen")
        return padded.copyOfRange(2, 2 + dataLen)
    }

    // ------------------------------------------------------------- metadata
    /** Returns (extended, blockCount, hash3) or null for legacy metadata. */
    fun peekExtendedHeader(block0: ByteArray): Triple<Boolean, Int, ByteArray>? {
        if (block0.size < 7) throw TfProtocolException("metadata block 0 too short: ${block0.size}")
        if ((block0[0].toInt() and 0xFF) != 0xFE || (block0[1].toInt() and 0xFF) != 0xED) return null
        val count = block0[3].toInt() and 0xFF
        if (count == 0) throw TfProtocolException("extended metadata block_count is 0")
        return Triple(true, count, block0.copyOfRange(4, 7))
    }

    fun verifyExtendedHash(hash3: ByteArray, bodyAfterHeader: ByteArray): Boolean =
        sha256(bodyAfterHeader).copyOf(3).contentEquals(hash3)

    fun parseMetadata(data: ByteArray): TfMetadata {
        if (data.size < 14) throw TfProtocolException("metadata too short: ${data.size}")
        val extended = data.size >= 7 &&
            (data[0].toInt() and 0xFF) == 0xFE && (data[1].toInt() and 0xFF) == 0xED
        val blockCount = if (extended) data[3].toInt() and 0xFF else 0
        var off = 3 + 4 // marker + timestamp/extended header
        val nextFetch = getU32(data, off); off += 4
        val flags = data[off].toInt() and 0xFF; off++
        val count = getU16(data, off); off += 2
        val channels = ArrayList<TfChannelInfo>(count)
        for (i in 0 until count) {
            if (off >= data.size) throw TfProtocolException("truncated metadata at channel $i")
            val nameLen = data[off].toInt() and 0xFF; off++
            if (off + nameLen > data.size) throw TfProtocolException("truncated channel name at $i")
            val name = String(data, off, nameLen, StandardCharsets.UTF_8); off += nameLen
            if (off + 12 > data.size) throw TfProtocolException("truncated channel info at $i")
            val blocks = getU16(data, off); off += 2
            val lastMsgId = getU32(data, off); off += 4
            val contentHash = getU32(data, off); off += 4
            val chatType = data[off].toInt() and 0xFF; off++
            val chFlags = data[off].toInt() and 0xFF; off++
            channels.add(
                TfChannelInfo(
                    index = i + 1, name = name, blocks = blocks, lastMsgId = lastMsgId,
                    contentHash = contentHash, chatType = chatType,
                    canSend = chFlags and 0x01 != 0
                )
            )
        }
        return TfMetadata(
            nextFetch = nextFetch,
            telegramLoggedIn = flags and 0x01 != 0,
            chatAvailable = flags and 0x02 != 0,
            mtprotoAvailable = flags and 0x04 != 0,
            channels = channels, extended = extended, blockCount = blockCount
        )
    }

    /** Serialize metadata (canonical bytes; used for tests and hashing). */
    fun serializeMetadata(meta: TfMetadata, marker: ByteArray = byteArrayOf(0xFE.toByte(), 0xED.toByte(), 0), timestamp: Long = 0): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(marker.copyOf(3))
        out.write(u32Bytes(timestamp))
        out.write(u32Bytes(meta.nextFetch))
        var flags = 0
        if (meta.telegramLoggedIn) flags = flags or 0x01
        if (meta.chatAvailable) flags = flags or 0x02
        if (meta.mtprotoAvailable) flags = flags or 0x04
        out.write(flags)
        out.write(u16Bytes(meta.channels.size))
        for (ch in meta.channels) {
            val name = truncateUtf8(ch.name, 255)
            out.write(name.size)
            out.write(name)
            out.write(u16Bytes(ch.blocks))
            out.write(u32Bytes(ch.lastMsgId))
            out.write(u32Bytes(ch.contentHash))
            out.write(ch.chatType)
            out.write(if (ch.canSend) 1 else 0)
        }
        return out.toByteArray()
    }

    fun truncateUtf8(text: String, maxBytes: Int): ByteArray {
        val bytes = text.toByteArray(StandardCharsets.UTF_8)
        if (bytes.size <= maxBytes) return bytes
        var end = maxBytes
        while (end > 0 && (bytes[end].toInt() and 0xC0) == 0x80) end--
        return bytes.copyOf(end)
    }

    // ------------------------------------------------------------- messages
    fun serializeMessages(messages: List<TfMessage>): ByteArray {
        val out = ByteArrayOutputStream()
        for (msg in messages) {
            val text = msg.text.toByteArray(StandardCharsets.UTF_8)
            out.write(u32Bytes(msg.id))
            out.write(u32Bytes(msg.timestamp))
            out.write(u16Bytes(text.size))
            out.write(text)
        }
        return out.toByteArray()
    }

    fun parseMessages(data: ByteArray): List<TfMessage> {
        val messages = ArrayList<TfMessage>()
        var off = 0
        while (off + 10 <= data.size) {
            val id = getU32(data, off); off += 4
            val ts = getU32(data, off); off += 4
            val textLen = getU16(data, off); off += 2
            if (off + textLen > data.size) break
            val textBytes = data.copyOfRange(off, off + textLen); off += textLen
            val text = try {
                StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(textBytes)).toString()
            } catch (_: Exception) {
                continue // corrupt artifact, not a real message
            }
            messages.add(TfMessage(id, ts, text))
        }
        return messages
    }

    fun contentHashOf(messages: List<TfMessage>): Long = crc32(serializeMessages(messages))

    fun crc32(data: ByteArray): Long {
        val crc = CRC32(); crc.update(data); return crc.value
    }

    fun inflateCap(compressedLen: Int): Int {
        val ratio = compressedLen.toLong() * 32
        val floor = 4L shl 20
        return if (ratio > floor) minOf(ratio, Int.MAX_VALUE.toLong()).toInt() else floor.toInt()
    }

    /** 1-byte compression header (0=raw, 1=deflate) + payload. */
    fun compressMessages(data: ByteArray): ByteArray {
        if (data.isEmpty()) return byteArrayOf(0) + data
        val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
        deflater.setInput(data)
        deflater.finish()
        val buf = ByteArray(data.size + 64)
        val n = deflater.deflate(buf)
        deflater.end()
        val compressed = buf.copyOf(n)
        return if (compressed.size >= data.size) byteArrayOf(0) + data
        else byteArrayOf(1) + compressed
    }

    fun decompressMessages(data: ByteArray, maxOut: Int = 0): ByteArray {
        if (data.isEmpty()) throw TfProtocolException("empty compressed data")
        return when (data[0].toInt()) {
            0 -> {
                val body = data.copyOfRange(1, data.size)
                if (maxOut > 0 && body.size > maxOut)
                    throw TfProtocolException("decompress: ${body.size} bytes over cap $maxOut")
                body
            }
            1 -> inflateRaw(data.copyOfRange(1, data.size), maxOut)
            else -> throw TfProtocolException("unknown compression type: 0x%02x".format(data[0]))
        }
    }

    fun inflateRaw(data: ByteArray, maxOut: Int = 0): ByteArray {
        val inflater = Inflater(true)
        inflater.setInput(data)
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        try {
            while (!inflater.finished()) {
                val n = inflater.inflate(buf)
                if (n == 0) {
                    if (inflater.needsInput() || inflater.needsDictionary())
                        throw TfProtocolException("deflate stream truncated")
                } else {
                    out.write(buf, 0, n)
                    if (maxOut > 0 && out.size() > maxOut)
                        throw TfProtocolException("decompress: output exceeds cap $maxOut")
                }
            }
        } catch (e: TfProtocolException) {
            throw e
        } catch (e: Exception) {
            throw TfProtocolException("deflate decompress: ${e.message}")
        } finally {
            inflater.end()
        }
        return out.toByteArray()
    }

    // ------------------------------------------------------------- titles / version / relay info
    fun decodeTitles(data: ByteArray): Map<String, String> {
        if (data.size < 2) throw TfProtocolException("titles data too short")
        val count = getU16(data, 0)
        var off = 2
        val titles = LinkedHashMap<String, String>()
        for (i in 0 until count) {
            if (off >= data.size) throw TfProtocolException("truncated titles at entry $i")
            val nameLen = data[off].toInt() and 0xFF; off++
            if (off + nameLen > data.size) throw TfProtocolException("truncated title name at $i")
            val name = String(data, off, nameLen, StandardCharsets.UTF_8); off += nameLen
            if (off >= data.size) throw TfProtocolException("truncated titles at title $i")
            val titleLen = data[off].toInt() and 0xFF; off++
            if (off + titleLen > data.size) throw TfProtocolException("truncated title value at $i")
            titles[name] = String(data, off, titleLen, StandardCharsets.UTF_8); off += titleLen
        }
        return titles
    }

    fun decodeVersion(block: ByteArray): String {
        if (block.size < 2) throw TfProtocolException("version block too short")
        val len = getU16(block, 0)
        if (2 + len > block.size) throw TfProtocolException("version block truncated")
        return String(block, 2, len, StandardCharsets.UTF_8)
    }

    /** Relay-info payload: "key=value" lines; gh=owner/repo. */
    fun parseRelayInfo(data: ByteArray): String {
        for (line in String(data, StandardCharsets.UTF_8).split("\n")) {
            val eq = line.indexOf('=')
            if (eq < 0) continue
            if (line.substring(0, eq).trim() == "gh") return line.substring(eq + 1).trim()
        }
        return ""
    }

    // ------------------------------------------------------------- media
    val MEDIA_TAGS = listOf("[AUDIO]", "[FILE]", "[GIF]", "[IMAGE]", "[STICKER]", "[VIDEO]")

    /** Returns (meta, caption) or null when the text is not media. */
    fun parseMediaText(body: String): Pair<TfMediaMeta, String>? {
        val tag = MEDIA_TAGS.firstOrNull { body.startsWith(it) } ?: return null
        val rest = body.substring(tag.length)
        val nl = rest.indexOf('\n')
        val metaLine = (if (nl < 0) rest else rest.substring(0, nl)).trim()
        val caption = if (nl < 0) "" else rest.substring(nl + 1)
        if (metaLine.isEmpty()) {
            return TfMediaMeta(tag, 0, emptyList(), 0, 0, 0, "") to caption
        }
        val parts = metaLine.split(":")
        if (parts.size < 5) return TfMediaMeta(tag, 0, emptyList(), 0, 0, 0, "") to rest
        val size = parts[0].toLongOrNull()
        val relays = parseRelayFlags(parts[1])
        val channel = parts[2].toIntOrNull()
        val blocks = parts[3].toIntOrNull()
        val crc = parts[4].toLongOrNull(16)
        if (size == null || size < 0 || relays == null || channel == null ||
            blocks == null || crc == null
        ) {
            return TfMediaMeta(tag, 0, emptyList(), 0, 0, 0, "") to rest
        }
        val fixedRelays = relays.toMutableList()
        if (fixedRelays.isNotEmpty() && fixedRelays[0] &&
            (channel !in MEDIA_CHANNEL_START..MEDIA_CHANNEL_END || blocks == 0)
        ) {
            fixedRelays[0] = false
        }
        val filename = if (parts.size >= 6) sanitiseMediaFilename(parts[5]) else ""
        return TfMediaMeta(tag, size, fixedRelays, channel, blocks, crc, filename) to caption
    }

    private fun parseRelayFlags(text: String): List<Boolean>? {
        if (text.isEmpty()) return null
        val out = ArrayList<Boolean>()
        for (part in text.split(",")) {
            when (part.trim()) {
                "0" -> out.add(false)
                "1" -> out.add(true)
                else -> return null
            }
        }
        return out
    }

    fun sanitiseMediaFilename(raw: String): String {
        var s = raw.trim()
        if (s.isEmpty()) return ""
        val slash = maxOf(s.lastIndexOf('/'), s.lastIndexOf('\\'))
        if (slash >= 0) s = s.substring(slash + 1)
        val cleaned = s.filter { it.isLetterOrDigit() && it.code < 128 || it == '.' || it == '_' || it == '-' }
        if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") return ""
        val dot = cleaned.lastIndexOf('.')
        var base = if (dot > 0) cleaned.substring(0, dot) else cleaned
        var ext = if (dot > 0 && dot < cleaned.length - 1) cleaned.substring(dot + 1) else ""
        if (ext.length > 8) ext = ext.take(8)
        if (base.length > 64) {
            // FNV-1a 64, same fallback shape as upstream.
            var h = -3750763034362895579L // 14695981039346656037 unsigned
            for (b in cleaned.toByteArray(StandardCharsets.UTF_8)) {
                h = h xor (b.toLong() and 0xFF)
                h *= 1099511628211L
            }
            base = "media-" + "%016x".format(h).take(8)
        }
        if (base.isEmpty() || base == ".") base = "media"
        return if (ext.isNotEmpty()) "$base.$ext" else base
    }

    data class TfMediaHeader(val crc32: Long, val version: Int, val compression: Int)

    fun decodeMediaHeader(block0: ByteArray): TfMediaHeader {
        if (block0.size < 16) throw TfProtocolException("media block header truncated")
        val header = TfMediaHeader(getU32(block0, 0), block0[4].toInt() and 0xFF, block0[5].toInt() and 0xFF)
        if (header.version != 1)
            throw TfProtocolException("media block header version ${header.version} not supported")
        if (header.compression !in 0..2)
            throw TfProtocolException("media block header: unknown compression ${header.compression}")
        return header
    }

    fun decompressMedia(body: ByteArray, compression: Int): ByteArray {
        val limit = inflateCap(body.size)
        val out = when (compression) {
            0 -> body
            1 -> GZIPInputStream(ByteArrayInputStream(body)).use { it.readBytes() }
            2 -> inflateRaw(body, limit)
            else -> throw TfProtocolException("unsupported media compression: $compression")
        }
        if (out.size > limit)
            throw TfProtocolException("media expands past $limit bytes from ${body.size} on the wire")
        return out
    }

    // ------------------------------------------------------------- profile pics
    fun decodeProfilePics(data: ByteArray): TfProfilePics {
        if (data.size < 9) throw TfProtocolException("profile pics bundle too short")
        var off = 0
        val bundleSize = getU32(data, off); off += 4
        val bundleCrc = getU32(data, off); off += 4
        val relayCount = data[off].toInt() and 0xFF; off++
        if (off + relayCount + 2 > data.size) throw TfProtocolException("truncated profile pics header")
        val relays = (0 until relayCount).map { data[off + it].toInt() != 0 }
        off += relayCount
        val count = getU16(data, off); off += 2
        val entries = ArrayList<TfProfilePic>(count)
        for (i in 0 until count) {
            if (off >= data.size) throw TfProtocolException("truncated profile pic entry $i")
            val nameLen = data[off].toInt() and 0xFF; off++
            if (off + nameLen + 17 > data.size) throw TfProtocolException("truncated profile pic entry $i")
            val username = String(data, off, nameLen, StandardCharsets.UTF_8); off += nameLen
            val offset = getU32(data, off); off += 4
            val size = getU32(data, off); off += 4
            val crc = getU32(data, off); off += 4
            val mime = data[off].toInt() and 0xFF; off++
            val dnsChannel = getU16(data, off); off += 2
            val dnsBlocks = getU16(data, off); off += 2
            entries.add(TfProfilePic(username, offset, size, crc, mime, dnsChannel, dnsBlocks))
        }
        return TfProfilePics(bundleSize, bundleCrc, relays, entries)
    }

    // ------------------------------------------------------------- ExtraBlock / Ed25519
    fun parseExtraBlock(data: ByteArray): TfExtraBlock {
        if (data.size < 5) throw TfProtocolException("extrablock: too short")
        if ((data[0].toInt() and 0xFF) != 0x58 || (data[1].toInt() and 0xFF) != 0x42)
            throw TfProtocolException("extrablock: bad magic")
        val version = data[2].toInt() and 0xFF
        if (version != 1) throw TfProtocolException("extrablock: unsupported version $version")
        val count = data[3].toInt() and 0xFF
        val index = data[4].toInt() and 0xFF
        var off = 5
        var timestamp = 0L
        var digest: ByteArray? = null
        var signature: ByteArray? = null
        while (off < data.size) {
            val type = data[off].toInt() and 0xFF; off++
            if (type == 0) break
            if (off + 2 > data.size) throw TfProtocolException("extrablock: truncated TLV length")
            val len = getU16(data, off); off += 2
            if (off + len > data.size) throw TfProtocolException("extrablock: truncated TLV value")
            val value = data.copyOfRange(off, off + len); off += len
            when (type) {
                0x01 -> {
                    if (len != 8) throw TfProtocolException("extrablock: bad timestamp length $len")
                    timestamp = getU64(value, 0)
                }
                0x02 -> {
                    if (len != 16) throw TfProtocolException("extrablock: bad digest length $len")
                    digest = value
                }
                0x03 -> {
                    if (len != 64) throw TfProtocolException("extrablock: bad signature length $len")
                    signature = value
                }
                else -> { /* unknown TLV: skip for forward compatibility */ }
            }
        }
        if (digest == null || signature == null)
            throw TfProtocolException("extrablock: missing digest or signature")
        return TfExtraBlock(version, count, index, timestamp, digest, signature)
    }

    fun extraSignedData(channelId: Int, count: Int, timestamp: Long, digest: ByteArray): ByteArray =
        "thefeed-extrablock-v1".toByteArray(StandardCharsets.UTF_8) +
            u16Bytes(channelId) + byteArrayOf(count.toByte()) +
            u64Bytes(timestamp) + digest

    fun contentDigest(canonical: ByteArray): ByteArray = sha256(canonical).copyOf(16)

    /** Full check: signature over (channel, count, ts, digest) + content digest. */
    fun verifyExtraBlock(
        serverPublicKey: ByteArray, channelId: Int, extra: TfExtraBlock, canonicalContent: ByteArray
    ): Boolean {
        if (serverPublicKey.size != 32) return false
        val signed = extraSignedData(channelId, extra.count, extra.timestamp, extra.digest)
        if (!Ed25519Verify.verify(serverPublicKey, signed, extra.signature)) return false
        return MessageDigest.isEqual(contentDigest(canonicalContent), extra.digest)
    }

    // ------------------------------------------------------------- send / admin / upstream
    private fun encodeDataQuery(
        queryKey: ByteArray, specialChannel: Int, block: Int, data: ByteArray, domain: String
    ): String {
        if (data.isEmpty()) throw TfProtocolException("empty payload")
        val header = ByteArray(8)
        val head = ByteArray(4).also { random.nextBytes(it) }
        System.arraycopy(head, 0, header, 0, 4)
        putU16(header, 4, specialChannel)
        putU16(header, 6, block)
        val headerStr = base32Encode(encryptQueryPayload(queryKey, header))
        val dataStr = gcmEncrypt(queryKey, data).toHex()
        val labels = ArrayList<String>()
        labels.add(headerStr)
        var rest = dataStr
        while (rest.length > 63) {
            labels.add(rest.substring(0, 63))
            rest = rest.substring(63)
        }
        if (rest.isNotEmpty()) labels.add(rest)
        return joinQName(labels, domain)
    }

    fun encodeSendQuery(queryKey: ByteArray, targetChannel: Int, message: ByteArray, domain: String): String =
        encodeDataQuery(queryKey, SEND_CHANNEL, targetChannel, message, domain)

    fun encodeAdminQuery(queryKey: ByteArray, cmd: Int, arg: ByteArray, domain: String): String =
        encodeDataQuery(queryKey, ADMIN_CHANNEL, 0, byteArrayOf(cmd.toByte()) + arg, domain)

    fun encodeUpstreamInit(
        queryKey: ByteArray, sessionId: Int, totalBlocks: Int, kind: Int,
        targetChannel: Int, domain: String
    ): String {
        require(sessionId != 0) { "session id is required" }
        require(totalBlocks in 1..MAX_UPSTREAM_BLOCKS) { "invalid block count: $totalBlocks" }
        val payload = ByteArray(8)
        putU16(payload, 0, sessionId)
        payload[2] = totalBlocks.toByte()
        payload[3] = kind.toByte()
        putU16(payload, 4, UPSTREAM_INIT_CHANNEL)
        payload[6] = targetChannel.toByte()
        return joinQName(listOf(base32Encode(encryptQueryPayload(queryKey, payload))), domain)
    }

    fun encodeUpstreamBlock(
        queryKey: ByteArray, sessionId: Int, index: Int, chunk: ByteArray, domain: String
    ): String {
        require(sessionId != 0) { "session id is required" }
        require(chunk.isNotEmpty()) { "empty upstream block" }
        require(chunk.size <= MAX_UPSTREAM_BLOCK_PAYLOAD) { "upstream block too large" }
        val header = ByteArray(8)
        putU16(header, 0, sessionId)
        header[2] = index.toByte()
        header[3] = chunk.size.toByte()
        putU16(header, 4, UPSTREAM_DATA_CHANNEL)
        val inHeader = minOf(2, chunk.size)
        System.arraycopy(chunk, 0, header, 6, inHeader)
        var combined = encryptQueryPayload(queryKey, header)
        if (chunk.size > 2) combined += chunk.copyOfRange(2, chunk.size)
        return joinQName(listOf(base32Encode(combined)), domain)
    }

    // ------------------------------------------------------------- byte helpers
    fun putU16(buf: ByteArray, off: Int, value: Int) {
        buf[off] = (value shr 8).toByte()
        buf[off + 1] = value.toByte()
    }

    fun getU16(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    fun getU32(buf: ByteArray, off: Int): Long =
        ((buf[off].toLong() and 0xFF) shl 24) or ((buf[off + 1].toLong() and 0xFF) shl 16) or
            ((buf[off + 2].toLong() and 0xFF) shl 8) or (buf[off + 3].toLong() and 0xFF)

    fun getU64(buf: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 8) v = (v shl 8) or (buf[off + i].toLong() and 0xFF)
        return v
    }

    fun u16Bytes(value: Int): ByteArray = byteArrayOf((value shr 8).toByte(), value.toByte())

    fun u32Bytes(value: Long): ByteArray = byteArrayOf(
        (value shr 24).toByte(), (value shr 16).toByte(), (value shr 8).toByte(), value.toByte()
    )

    fun u64Bytes(value: Long): ByteArray =
        ByteArray(8) { i -> (value shr (56 - i * 8)).toByte() }
}

/**
 * Pure-Kotlin Ed25519 verification (RFC 8032), cofactorless equation
 * [S]B = R + [k]A — the same check Go's ed25519.Verify performs.
 * BigInteger arithmetic: a few ms per verify, no native dependency.
 */
object Ed25519Verify {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    private val D: BigInteger = BigInteger(
        "37095705934669439343138083508754565189542113879843219016388785533085940283555"
    )
    // BigInteger.TWO does not exist on older Android runtimes (e.g. Galaxy M10).
    private val I: BigInteger = BigInteger.valueOf(2).modPow(
        P.subtract(BigInteger.ONE).divide(BigInteger.valueOf(4)), P
    )
    private val BX = BigInteger(
        "15112221349535400772501151409588531511454012693041857206046113283949847762202"
    )
    private val BY = BigInteger(
        "46316835694926478169428394003475163141307993866256225615783033603165251855960"
    )

    private data class Point(val x: BigInteger, val y: BigInteger)

    private fun mod(v: BigInteger): BigInteger = v.mod(P)

    private fun decodeIntLE(bytes: ByteArray): BigInteger {
        val rev = ByteArray(bytes.size)
        for (i in bytes.indices) rev[i] = bytes[bytes.size - 1 - i]
        return BigInteger(1, rev)
    }

    private fun decodePoint(bytes: ByteArray): Point? {
        if (bytes.size != 32) return null
        val masked = bytes.copyOf()
        val xSign = (masked[31].toInt() and 0x80) != 0
        masked[31] = (masked[31].toInt() and 0x7F).toByte()
        val y = decodeIntLE(masked)
        if (y >= P) return null
        // x^2 = (y^2 - 1) / (d*y^2 + 1)
        val y2 = mod(y.multiply(y))
        val numerator = mod(y2.subtract(BigInteger.ONE))
        val denominator = mod(D.multiply(y2).add(BigInteger.ONE))
        val xx = mod(numerator.multiply(denominator.modInverse(P)))
        var x = xx.modPow(P.add(BigInteger.valueOf(3)).divide(BigInteger.valueOf(8)), P)
        if (mod(x.multiply(x)) != xx) {
            x = mod(x.multiply(I))
            if (mod(x.multiply(x)) != xx) return null
        }
        if (x == BigInteger.ZERO && xSign) return null
        if (x.testBit(0) != xSign) x = P.subtract(x)
        return Point(x, y)
    }

    private fun add(p: Point, q: Point): Point {
        val x1x2 = mod(p.x.multiply(q.x))
        val y1y2 = mod(p.y.multiply(q.y))
        val dxxyy = mod(D.multiply(x1x2).multiply(y1y2))
        val x = mod(
            mod(p.x.multiply(q.y).add(q.x.multiply(p.y)))
                .multiply(BigInteger.ONE.add(dxxyy).modInverse(P))
        )
        val y = mod(
            mod(y1y2.add(x1x2))
                .multiply(BigInteger.ONE.subtract(dxxyy).modInverse(P))
        )
        return Point(x, y)
    }

    private fun scalarMult(point: Point, scalar: BigInteger): Point {
        var result = Point(BigInteger.ZERO, BigInteger.ONE)
        var addend = point
        var s = scalar
        while (s > BigInteger.ZERO) {
            if (s.testBit(0)) result = add(result, addend)
            addend = add(addend, addend)
            s = s.shiftRight(1)
        }
        return result
    }

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val a = decodePoint(publicKey) ?: return false
        val rBytes = signature.copyOfRange(0, 32)
        val r = decodePoint(rBytes) ?: return false
        val s = decodeIntLE(signature.copyOfRange(32, 64))
        if (s >= L) return false
        val digest = MessageDigest.getInstance("SHA-512")
        digest.update(rBytes)
        digest.update(publicKey)
        val k = decodeIntLE(digest.digest(message)).mod(L)
        val left = scalarMult(Point(BX, BY), s)
        val right = add(r, scalarMult(a, k))
        return left.x == right.x && left.y == right.y
    }
}
