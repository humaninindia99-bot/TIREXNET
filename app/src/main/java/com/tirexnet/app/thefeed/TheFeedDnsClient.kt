package com.tirexnet.app.thefeed

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * Real TheFeed client over DNS TXT, bound to the imported config.
 *
 * Resolvers come from the config's r= list when present (upstream rule:
 * empty r= means "bring your own resolvers" — never a silent 8.8.8.8
 * fallback for a config feed); the shared bank in Settings is only used
 * when the config carries none, and the UI says which source is active.
 * Feed reads spread across domain + d= extra domains; chat (c=) and
 * MTProto (m=) domains are never used for feed reads.
 *
 * Resolver bank behaviour mirrors upstream: score =
 * successRate^2 / (avgLatencyMs/5000 + 1), weighted-random scatter
 * (default 4, staggered 50-300 ms, fastest decodable answer wins),
 * 20 attempts per block with attempt*500 ms back-off, optional rate
 * limit, probe = metadata channel 0 block 0 must return a decodable TXT.
 */

data class TfResolverStat(
    var success: Long = 0, var failure: Long = 0, var totalMs: Long = 0
) {
    fun score(): Double {
        val total = success + failure
        if (total == 0L) return 0.2
        val successRate = success.toDouble() / total
        val avgMs = if (success > 0) totalMs.toDouble() / success else 30000.0
        val score = successRate * successRate / (avgMs / 5000.0 + 1.0)
        return maxOf(score, 0.001)
    }

    val avgLatencyMs: Long? get() = if (success > 0) totalMs / success else null
}

data class TfResolverInfo(
    val address: String, val score: Double, val success: Long,
    val failure: Long, val avgLatencyMs: Long?, val healthy: Boolean?
)

class TfDnsException(message: String) : Exception(message)

class TheFeedDnsClient(
    val config: TheFeedConfig,
    resolvers: List<String>,
    private val settings: TfClientSettings,
    private val onStats: ((Map<String, TfResolverStat>) -> Unit)? = null,
    private val log: ((String) -> Unit)? = null,
    /** Called with every completed scan so the result can be persisted/shown. */
    private val onScan: ((TfPersistedScan) -> Unit)? = null,
    /** Test hook: replaces UDP transport (resolver, qname) -> block bytes. */
    private val transportOverride: ((String, String) -> ByteArray)? = null
) {
    private val keys = TheFeedProtocol.deriveKeys(config.key)
    private val queryKey get() = keys.first
    private val responseKey get() = keys.second

    /** Main domain first, then d= extras (deduped) — feed reads spread here. */
    val domains: List<String> = (listOf(config.domain) + config.extraDomains)
        .map { it.trim().lowercase().trimEnd('.') }.filter { it.isNotEmpty() }.distinct()

    private val allResolvers: List<String> = resolvers.map { normalizeResolver(it) }.distinct()
    /**
     * Scan-first rule: nothing is usable until a resolver scan has run,
     * and afterwards only the resolvers that scan proved healthy are
     * used — never the whole list, never unscanned ones. Starts empty.
     */
    @Volatile private var activeResolvers: List<String> = emptyList()
    @Volatile private var scanned: Boolean = false
    @Volatile private var lastScan: TfPersistedScan? = null
    private val scanLock = Object()
    private val stats = ConcurrentHashMap<String, TfResolverStat>()
    private val lastExtraTs = ConcurrentHashMap<Int, Long>()
    private val random = SecureRandom()
    // Bounded pool: unbounded threads + parallel profiles crashed weak phones.
    private val pool = Executors.newFixedThreadPool(4)
    private val rateLock = Object()
    private var nextRateSlotMs = 0L
    @Volatile var cacheEpoch: Long = 0
    val queryCount = AtomicLong(0)
    val queryErrors = AtomicLong(0)

    val serverPublicKey: ByteArray? = decodeServerKey(config.serverKey)
    val pinned: Boolean get() = serverPublicKey != null

    fun close() { pool.shutdownNow() }

    fun importStats(saved: Map<String, TfResolverStat>) {
        for ((addr, stat) in saved) stats[normalizeResolver(addr)] = stat
    }

    fun exportStats(): Map<String, TfResolverStat> = HashMap(stats)

    fun scoreboard(): List<TfResolverInfo> = allResolvers.map { addr ->
        val stat = stats[addr] ?: TfResolverStat()
        val scan = lastScan
        TfResolverInfo(
            address = addr, score = stat.score(), success = stat.success,
            failure = stat.failure, avgLatencyMs = stat.avgLatencyMs,
            // From the last scan only: healthy / scanned-dead / untested.
            healthy = when {
                scan == null -> null
                addr in scan.healthy -> true
                addr in scan.probed -> false
                else -> null
            }
        )
    }.sortedByDescending { it.score }

    fun activeCount(): Int = activeResolvers.size
    fun resolverCount(): Int = allResolvers.size
    fun hasScanned(): Boolean = scanned
    fun lastScanResult(): TfPersistedScan? = lastScan
    fun healthyResolvers(): List<String> = activeResolvers

    private fun recordSuccess(resolver: String, latencyMs: Long) {
        val stat = stats.getOrPut(resolver) { TfResolverStat() }
        synchronized(stat) { stat.success++; stat.totalMs += latencyMs }
        onStats?.invoke(exportStats())
    }

    private fun recordFailure(resolver: String) {
        val stat = stats.getOrPut(resolver) { TfResolverStat() }
        synchronized(stat) { stat.failure++ }
        queryErrors.incrementAndGet()
        onStats?.invoke(exportStats())
    }

    private fun resolverScore(resolver: String): Double = stats[resolver]?.score() ?: 1.0

    private fun pickWeighted(n: Int): List<String> {
        // Only scan-proven healthy resolvers; no fallback to the full list.
        val poolList = activeResolvers
        if (poolList.isEmpty()) return emptyList()
        if (n >= poolList.size) return poolList.sortedByDescending { resolverScore(it) }
        val weights = poolList.map { maxOf(resolverScore(it), 0.001) }.toMutableList()
        var total = weights.sum()
        val picked = ArrayList<String>()
        while (picked.size < n && total > 0) {
            var r = random.nextDouble() * total
            var chosen = -1
            for (i in weights.indices) {
                if (weights[i] == 0.0) continue
                r -= weights[i]
                if (r < 0) { chosen = i; break }
            }
            if (chosen < 0) chosen = weights.indices.lastOrNull { weights[it] > 0 } ?: break
            picked.add(poolList[chosen])
            total -= weights[chosen]
            weights[chosen] = 0.0
        }
        return picked
    }

    private fun pickDomain(channel: Int, block: Int, attempt: Int): String {
        if (domains.size <= 1) return domains.first()
        val base = (channel.toLong() * 2654435761L + block.toLong() * 40503L)
        val idx = (((base shr 16) + attempt) % domains.size).toInt()
        return domains[idx]
    }

    private fun rateWait() {
        val qps = settings.rateLimitQps
        if (qps <= 0) return
        synchronized(rateLock) {
            val now = System.currentTimeMillis()
            val slot = maxOf(now, nextRateSlotMs)
            nextRateSlotMs = slot + (1000.0 / qps).toLong()
            val wait = slot - now
            if (wait > 0) Thread.sleep(wait)
        }
    }

    private fun encodeBlockQuery(channel: Int, block: Int, attempt: Int): String {
        val share = settings.cacheShare && TheFeedProtocol.channelEligibleForSharedCache(channel) &&
            cacheEpoch != 0L
        return if (share) {
            val seed = TheFeedProtocol.u32Bytes(cacheEpoch)
            TheFeedProtocol.encodeQueryDeterministic(
                queryKey, channel, block, pickDomain(channel, block, 0), settings.queryMode, seed
            )
        } else {
            TheFeedProtocol.encodeQuery(
                queryKey, channel, block, pickDomain(channel, block, attempt), settings.queryMode
            )
        }
    }

    // ---------------------------------------------------------- DNS transport
    /** One TXT query to one resolver; returns decrypted block bytes. */
    fun queryResolver(resolver: String, qname: String, timeoutMs: Int = settings.timeoutMs): ByteArray {
        if (transportOverride != null) {
            val started = System.currentTimeMillis()
            queryCount.incrementAndGet()
            return try {
                val data = transportOverride.invoke(resolver, qname)
                recordSuccess(resolver, System.currentTimeMillis() - started)
                data
            } catch (e: Exception) {
                recordFailure(resolver)
                throw TfDnsException(e.message ?: "transport failed")
            }
        }
        val (host, port) = splitResolver(resolver)
        val qid = random.nextInt(65536)
        val packet = buildDnsQuery(qid, qname)
        val started = System.currentTimeMillis()
        queryCount.incrementAndGet()
        try {
            DatagramSocket().use { socket ->
                socket.soTimeout = timeoutMs
                socket.send(DatagramPacket(packet, packet.size, InetAddress.getByName(host), port))
                while (true) {
                    val buf = ByteArray(65535)
                    val resp = DatagramPacket(buf, buf.size)
                    socket.receive(resp)
                    val txts = parseDnsTxtAnswers(buf, resp.length, qid)
                        ?: continue // not our answer / truncated: keep waiting
                    val latency = System.currentTimeMillis() - started
                    for (txt in txts) {
                        try {
                            val data = TheFeedProtocol.decodeResponse(responseKey, txt)
                            recordSuccess(resolver, latency)
                            return data
                        } catch (_: Exception) { /* try next TXT */ }
                    }
                    throw TfDnsException("TXT answer from $resolver did not decrypt")
                }
            }
        } catch (e: TfDnsException) {
            recordFailure(resolver); throw e
        } catch (e: Exception) {
            recordFailure(resolver)
            throw TfDnsException("${e.javaClass.simpleName} from $resolver: ${e.message}")
        }
        recordFailure(resolver)
        throw TfDnsException("no TXT record in response from $resolver")
    }

    private fun scatterQuery(qname: String): ByteArray {
        val picked = pickWeighted(settings.scatter)
        if (picked.isEmpty()) throw TfDnsException("no healthy resolvers after scan")
        if (picked.size == 1) return queryResolver(picked[0], qname)
        val futures = picked.mapIndexed { idx, resolver ->
            pool.submit(Callable<ByteArray> {
                if (idx > 0) Thread.sleep(50L + random.nextInt(250))
                queryResolver(resolver, qname)
            })
        }
        var lastError: Exception? = null
        val deadline = System.currentTimeMillis() + settings.timeoutMs + 2000
        val pending = futures.toMutableList()
        while (pending.isNotEmpty() && System.currentTimeMillis() < deadline) {
            val done = pending.filter { it.isDone }
            if (done.isEmpty()) { Thread.sleep(10); continue }
            for (future in done) {
                pending.remove(future)
                try {
                    val data = future.get()
                    pending.forEach { it.cancel(true) }
                    return data
                } catch (e: Exception) {
                    lastError = e.cause as? Exception ?: e
                }
            }
        }
        pending.forEach { it.cancel(true) }
        throw lastError ?: TfDnsException("scatter query timed out")
    }

    /**
     * Fetch one block with the upstream retry budget (20 attempts).
     * Scan-first: the first read on this client scans the resolvers and
     * afterwards only scan-proven healthy ones are queried.
     */
    fun fetchBlock(channel: Int, block: Int, maxAttempts: Int = 20): ByteArray {
        ensureScanned()
        var lastError: Exception? = null
        for (attempt in 0 until maxAttempts) {
            if (attempt > 0) Thread.sleep(attempt * 500L)
            rateWait()
            val qname = encodeBlockQuery(channel, block, attempt)
            try {
                return scatterQuery(qname)
            } catch (e: Exception) {
                lastError = e
                log?.invoke("block ch=$channel blk=$block attempt ${attempt + 1}/$maxAttempts failed: ${e.message}")
            }
        }
        throw TfDnsException(
            "channel $channel block $block failed after $maxAttempts attempts: ${lastError?.message}"
        )
    }

    /** Probe one resolver exactly like upstream: metadata 0/0 must decrypt. */
    fun probeResolver(resolver: String, timeoutMs: Int = 6000): TfResolverInfo {
        val addr = normalizeResolver(resolver)
        val qname = TheFeedProtocol.encodeQuery(
            queryKey, TheFeedProtocol.METADATA_CHANNEL, 0, domains.first(), settings.queryMode
        )
        val ok = try {
            queryResolver(addr, qname, timeoutMs); true
        } catch (_: Exception) { false }
        val stat = stats[addr] ?: TfResolverStat()
        return TfResolverInfo(addr, stat.score(), stat.success, stat.failure, stat.avgLatencyMs, ok)
    }

    /**
     * Scan this config's resolvers first, then work only with the ones
     * that answered healthy. Light by default (weak phones): at most
     * [TfResolverScanPolicy.MAX_CONCURRENCY] probes at once, short
     * timeout, batch by batch, stopping once enough healthy resolvers
     * are known and never probing more than
     * [TfResolverScanPolicy.MAX_PROBED] in one automatic scan.
     * [fullScan] probes every resolver (explicit user action).
     * The result replaces the usable set: unscanned and dead resolvers
     * are not used afterwards. Returns per-resolver info for the probed
     * ones, healthy first.
     */
    fun scanResolvers(
        fullScan: Boolean = false,
        timeoutMs: Int = TfResolverScanPolicy.timeoutMs(settings.timeoutMs),
        onProgress: ((done: Int, total: Int, healthy: Int) -> Unit)? = null,
        onFirstHealthy: (() -> Unit)? = null
    ): List<TfResolverInfo> {
        synchronized(scanLock) {
            val ordered = TfResolverScanPolicy.order(allResolvers, HashMap(stats))
            val probeTimeout = timeoutMs.coerceIn(300, TfResolverScanPolicy.TIMEOUT_MS)
            val results = ArrayList<TfResolverInfo>()
            val healthy = ArrayList<String>()
            val exec = Executors.newFixedThreadPool(TfResolverScanPolicy.MAX_CONCURRENCY)
            try {
                var index = 0
                while (TfResolverScanPolicy.shouldContinue(
                        results.size, healthy.size, ordered.size, fullScan)) {
                    val batch = ordered.subList(
                        index, minOf(index + TfResolverScanPolicy.BATCH_SIZE, ordered.size))
                    index += batch.size
                    val futures = batch.map { resolver ->
                        exec.submit(Callable { probeResolver(resolver, probeTimeout) })
                    }
                    for (future in futures) {
                        val info = runCatching { future.get() }.getOrNull() ?: continue
                        results.add(info)
                        if (info.healthy == true) {
                            healthy.add(info.address)
                            if (healthy.size == 1) onFirstHealthy?.invoke()
                        }
                        onProgress?.invoke(results.size, ordered.size, healthy.size)
                    }
                }
            } finally {
                exec.shutdown()
            }
            activeResolvers = healthy.distinct()
            scanned = true
            val scan = TfPersistedScan(
                healthy = activeResolvers,
                probed = results.map { it.address },
                total = ordered.size,
                atMs = System.currentTimeMillis()
            )
            lastScan = scan
            log?.invoke(
                "resolver scan ${config.displayName}: ${scan.healthyCount} healthy / " +
                    "${scan.probedCount} probed / ${scan.total} total")
            runCatching { onScan?.invoke(scan) }
            return results.sortedWith(
                compareByDescending<TfResolverInfo> { it.healthy == true }
                    .thenByDescending { it.score })
        }
    }

    /** Probe every resolver (explicit full scan); same bounded pool. */
    fun probeAll(
        timeoutMs: Int = TfResolverScanPolicy.TIMEOUT_MS, concurrency: Int = 6,
        onProgress: ((done: Int, total: Int, healthy: Int) -> Unit)? = null,
        onFirstHealthy: (() -> Unit)? = null
    ): List<TfResolverInfo> = scanResolvers(
        fullScan = true, timeoutMs = timeoutMs,
        onProgress = onProgress, onFirstHealthy = onFirstHealthy
    )

    /**
     * Scan-first gate for every DNS read/send: scan once, then require
     * at least one proven-healthy resolver. Never falls back to the
     * unscanned/full list.
     */
    fun ensureScanned() {
        if (!scanned) scanResolvers()
        if (activeResolvers.isEmpty()) {
            val scan = lastScan
            throw TfDnsException(
                "no healthy resolvers after scan" +
                    if (scan != null) " (0/${scan.probedCount} probed of ${scan.total})" else ""
            )
        }
    }

    fun setActiveResolvers(list: List<String>) {
        synchronized(scanLock) {
            activeResolvers = list.map { normalizeResolver(it) }.distinct()
            scanned = true
        }
    }

    // ---------------------------------------------------------- verification
    private fun verifyExtra(channelId: Int, content: ByteArray, extraRaw: ByteArray?) {
        val pub = serverPublicKey ?: return
        if (extraRaw == null || extraRaw.isEmpty())
            throw TfDnsException("channel $channelId: no signature block (sk= is pinned, fail-closed)")
        val extra = try {
            TheFeedProtocol.parseExtraBlock(extraRaw)
        } catch (e: Exception) {
            throw TfDnsException("channel $channelId: signature block unparseable (fail-closed)")
        }
        val prev = lastExtraTs[channelId]
        if (prev != null && extra.timestamp < prev)
            throw TfDnsException("channel $channelId: signed block rolled back (ts ${extra.timestamp} < $prev)")
        if (!TheFeedProtocol.verifyExtraBlock(pub, channelId, extra, content))
            throw TfDnsException("channel $channelId: content signature invalid — rejecting")
        lastExtraTs[channelId] = extra.timestamp
    }

    private fun fetchBlocksParallel(channel: Int, count: Int, includeExtra: Boolean): Pair<ByteArray, ByteArray?> {
        if (count <= 0) throw TfDnsException("invalid block count $count")
        val blocks = arrayOfNulls<ByteArray>(count)
        var extraRaw: ByteArray? = null
        val exec = Executors.newFixedThreadPool(3)
        try {
            val futures = (0 until count).map { idx ->
                exec.submit(Callable { blocks[idx] = fetchBlock(channel, idx); idx })
            }
            val extraFuture = if (includeExtra) exec.submit(Callable {
                extraRaw = try { fetchBlock(channel, count) } catch (_: Exception) { null }
                count
            }) else null
            futures.forEach { it.get() }
            extraFuture?.get()
        } catch (e: Exception) {
            throw TfDnsException(e.cause?.message ?: e.message ?: "block fetch failed")
        } finally {
            exec.shutdown()
        }
        val out = ByteArrayOutputStream()
        for (block in blocks) out.write(block ?: throw TfDnsException("missing block"))
        return out.toByteArray() to extraRaw
    }

    private fun fetchRawAndVerify(channel: Int, count: Int, block0: ByteArray?): ByteArray {
        if (block0 == null) {
            val (raw, extra) = fetchBlocksParallel(channel, count, pinned)
            if (pinned) verifyExtra(channel, raw, extra)
            return raw
        }
        if (count == 1 && !pinned) return block0
        val blocks = arrayOfNulls<ByteArray>(count)
        blocks[0] = block0
        var extraRaw: ByteArray? = null
        val exec = Executors.newFixedThreadPool(3)
        try {
            val futures = (1 until count).map { idx ->
                exec.submit(Callable { blocks[idx] = fetchBlock(channel, idx); idx })
            }
            val extraFuture = if (pinned) exec.submit(Callable {
                extraRaw = try { fetchBlock(channel, count) } catch (_: Exception) { null }
                count
            }) else null
            futures.forEach { it.get() }
            extraFuture?.get()
        } catch (e: Exception) {
            throw TfDnsException(e.cause?.message ?: e.message ?: "block fetch failed")
        } finally {
            exec.shutdown()
        }
        val out = ByteArrayOutputStream()
        for (block in blocks) out.write(block ?: throw TfDnsException("missing block"))
        val raw = out.toByteArray()
        if (pinned) verifyExtra(channel, raw, extraRaw)
        return raw
    }

    // ---------------------------------------------------------- feed reads
    fun fetchMetadata(): TfMetadata {
        val block0 = fetchBlock(TheFeedProtocol.METADATA_CHANNEL, 0)
        val header = try {
            TheFeedProtocol.peekExtendedHeader(block0)
        } catch (_: Exception) { null }
        if (header != null) {
            var lastError: Exception? = null
            var current = block0
            var count = header.second
            var hash = header.third
            for (attempt in 0 until 10) {
                if (attempt > 0) {
                    current = fetchBlock(TheFeedProtocol.METADATA_CHANNEL, 0)
                    val again = TheFeedProtocol.peekExtendedHeader(current)
                        ?: throw TfDnsException("metadata retry lost extended header")
                    count = again.second; hash = again.third
                }
                try {
                    val raw = fetchRawAndVerify(TheFeedProtocol.METADATA_CHANNEL, count, current)
                    if (raw.size < 7 || !TheFeedProtocol.verifyExtendedHash(hash, raw.copyOfRange(7, raw.size))) {
                        lastError = TfDnsException("metadata hash mismatch (snapshot drift)")
                        continue
                    }
                    val meta = TheFeedProtocol.parseMetadata(raw)
                    cacheEpoch = meta.nextFetch
                    return meta
                } catch (e: TfDnsException) {
                    if (e.message?.contains("signature") == true ||
                        e.message?.contains("fail-closed") == true ||
                        e.message?.contains("rolled back") == true
                    ) throw e
                    lastError = e
                }
            }
            throw TfDnsException("extended metadata failed: ${lastError?.message}")
        }
        if (pinned) throw TfDnsException(
            "metadata: server offered only the unsigned legacy path (sk= pinned, fail-closed)"
        )
        // Legacy: fetch blocks until the metadata parses (cap 64).
        var all = block0
        try {
            val meta = TheFeedProtocol.parseMetadata(all)
            cacheEpoch = meta.nextFetch
            return meta
        } catch (_: Exception) { /* need more blocks */ }
        for (blk in 1 until 64) {
            val block = try { fetchBlock(TheFeedProtocol.METADATA_CHANNEL, blk) } catch (_: Exception) { break }
            all += block
            try {
                val meta = TheFeedProtocol.parseMetadata(all)
                cacheEpoch = meta.nextFetch
                return meta
            } catch (_: Exception) { /* keep fetching */ }
        }
        throw TfDnsException("could not parse metadata from ${config.domain}")
    }

    /** Optional display titles; empty map when the server has none. */
    fun fetchTitles(): Map<String, String> = try {
        val block0 = fetchBlock(TheFeedProtocol.TITLES_CHANNEL, 0)
        if (block0.size < 2) emptyMap()
        else {
            val total = maxOf(1, TheFeedProtocol.getU16(block0, 0))
            val raw = fetchRawAndVerify(TheFeedProtocol.TITLES_CHANNEL, total, block0)
            TheFeedProtocol.decodeTitles(raw.copyOfRange(2, raw.size))
        }
    } catch (_: Exception) {
        emptyMap()
    }

    /** Optional GitHub relay discovery (gh=owner/repo); "" when unconfigured. */
    fun fetchRelayRepo(): String = try {
        val block0 = fetchBlock(TheFeedProtocol.RELAY_INFO_CHANNEL, 0)
        if (block0.size < 2) ""
        else {
            val total = maxOf(1, TheFeedProtocol.getU16(block0, 0))
            val raw = fetchRawAndVerify(TheFeedProtocol.RELAY_INFO_CHANNEL, total, block0)
            TheFeedProtocol.parseRelayInfo(raw.copyOfRange(2, raw.size))
        }
    } catch (_: Exception) {
        ""
    }

    fun fetchVersion(): String = try {
        val raw = fetchRawAndVerify(TheFeedProtocol.VERSION_CHANNEL, 1, null)
        TheFeedProtocol.decodeVersion(raw)
    } catch (_: Exception) {
        ""
    }

    fun fetchProfilePics(): TfProfilePics? = try {
        val block0 = fetchBlock(TheFeedProtocol.PROFILE_PICS_CHANNEL, 0)
        if (block0.size < 2) null
        else {
            val total = maxOf(1, TheFeedProtocol.getU16(block0, 0))
            val raw = fetchRawAndVerify(TheFeedProtocol.PROFILE_PICS_CHANNEL, total, block0)
            TheFeedProtocol.decodeProfilePics(raw.copyOfRange(2, raw.size))
        }
    } catch (_: Exception) {
        null
    }

    /**
     * Fetch one channel's messages. Verifies the ExtraBlock when sk= is
     * pinned and the metadata content hash when provided; a hash mismatch
     * means the server rotated blocks mid-fetch (caller refetches metadata).
     */
    fun fetchChannelMessages(info: TfChannelInfo): List<TfMessage> {
        if (info.blocks <= 0) return emptyList()
        val (raw, extra) = fetchBlocksParallel(info.index, info.blocks, pinned)
        if (pinned) verifyExtra(info.index, raw, extra)
        val decompressed = try {
            TheFeedProtocol.decompressMessages(raw, TheFeedProtocol.inflateCap(raw.size))
        } catch (e: Exception) {
            if (raw.isNotEmpty() && (raw[0].toInt() == 0 || raw[0].toInt() == 1))
                throw TfDnsException("decompress channel ${info.name}: ${e.message}")
            return TheFeedProtocol.parseMessages(raw) // pre-compression era
        }
        val messages = TheFeedProtocol.parseMessages(decompressed)
        if (info.contentHash != 0L) {
            val got = TheFeedProtocol.contentHashOf(messages)
            if (got != info.contentHash) throw TfDnsException(
                "content hash mismatch for ${info.name} (got %08x, want %08x) — refetch metadata"
                    .format(got, info.contentHash)
            )
        }
        return messages
    }

    // ---------------------------------------------------------- media
    fun fetchMediaDns(meta: TfMediaMeta, onProgress: ((Int, Int) -> Unit)? = null): ByteArray {
        if (meta.channel !in TheFeedProtocol.MEDIA_CHANNEL_START..TheFeedProtocol.MEDIA_CHANNEL_END)
            throw TfDnsException("media channel ${meta.channel} out of range")
        if (meta.blocks <= 0) throw TfDnsException("media has no DNS blocks")
        val blocks = arrayOfNulls<ByteArray>(meta.blocks)
        val exec = Executors.newFixedThreadPool(3)
        var completed = 0
        try {
            val futures = (0 until meta.blocks).map { idx ->
                exec.submit(Callable {
                    var last: Exception? = null
                    for (attempt in 0 until 5) {
                        try {
                            blocks[idx] = fetchBlock(meta.channel, idx)
                            synchronized(this) { completed++; onProgress?.invoke(completed, meta.blocks) }
                            return@Callable idx
                        } catch (e: Exception) { last = e }
                    }
                    throw last ?: TfDnsException("media block $idx failed")
                })
            }
            futures.forEach { it.get() }
        } catch (e: Exception) {
            throw TfDnsException(e.cause?.message ?: e.message ?: "media fetch failed")
        } finally {
            exec.shutdown()
        }
        val first = blocks[0] ?: throw TfDnsException("media block 0 missing")
        val header = TheFeedProtocol.decodeMediaHeader(first)
        if (meta.crc32 != 0L && header.crc32 != meta.crc32)
            throw TfDnsException("media content hash mismatch")
        val body = ByteArrayOutputStream()
        body.write(first, 16, first.size - 16)
        for (i in 1 until blocks.size) body.write(blocks[i]!!)
        val out = TheFeedProtocol.decompressMedia(body.toByteArray(), header.compression)
        if (meta.crc32 != 0L && TheFeedProtocol.crc32(out) != meta.crc32)
            throw TfDnsException("media content hash mismatch")
        if (meta.size > 0 && out.size.toLong() != meta.size)
            log?.invoke("media size differs: got ${out.size}, meta says ${meta.size}")
        return out
    }

    /**
     * GitHub relay: HTTPS GET of the encrypted blob at the HMAC path,
     * decrypted with the relay key, CRC-verified. This is the only feed
     * path that leaves DNS, and only when the message advertises it and
     * the user enabled the relay in Settings.
     */
    fun fetchMediaGitHub(meta: TfMediaMeta, repo: String): ByteArray {
        if (!repo.matches(Regex("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")))
            throw TfDnsException("relay repo not configured")
        val segment = TheFeedProtocol.relayDomainSegment(config.domain, config.key)
        val name = TheFeedProtocol.relayObjectName(meta.size, meta.crc32, config.key)
        val url = "https://raw.githubusercontent.com/$repo/main/$segment/$name"
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15000
        conn.readTimeout = 60000
        conn.setRequestProperty("User-Agent", "TirexNet")
        val blob = conn.inputStream.use { it.readBytes() }
        conn.disconnect()
        val out = TheFeedProtocol.gcmDecrypt(TheFeedProtocol.deriveRelayKey(config.key), blob)
        if (meta.crc32 != 0L && TheFeedProtocol.crc32(out) != meta.crc32)
            throw TfDnsException("media content hash mismatch (GitHub relay)")
        return out
    }

    /** Profile-pic bundle via GitHub relay (same blob framing as media). */
    fun fetchProfileBundleGitHub(pics: TfProfilePics, repo: String): ByteArray {
        val meta = TfMediaMeta("[IMAGE]", pics.bundleSize, pics.relays, 0, 0, pics.bundleCrc32, "")
        return fetchMediaGitHub(meta, repo)
    }

    // ---------------------------------------------------------- send / admin
    private fun queryUpload(qname: String): ByteArray {
        ensureScanned()
        rateWait()
        // Only scan-proven healthy resolvers; no fallback to the full list.
        val resolvers = activeResolvers.shuffled()
        if (resolvers.isEmpty()) throw TfDnsException("no healthy resolvers after scan")
        var last: Exception? = null
        for (resolver in resolvers) {
            try {
                return queryResolver(resolver, qname)
            } catch (e: Exception) { last = e }
        }
        throw last ?: TfDnsException("upload failed")
    }

    private fun sendUpstream(kind: Int, targetChannel: Int, payload: ByteArray): ByteArray {
        val chunks = payload.toList().chunked(TheFeedProtocol.MAX_UPSTREAM_BLOCK_PAYLOAD)
            .map { chunk -> ByteArray(chunk.size) { chunk[it] } }
        if (chunks.isEmpty()) throw TfDnsException("empty payload")
        if (chunks.size > TheFeedProtocol.MAX_UPSTREAM_BLOCKS)
            throw TfDnsException("payload needs ${chunks.size} DNS blocks (max ${TheFeedProtocol.MAX_UPSTREAM_BLOCKS})")
        var sessionId = 0
        while (sessionId == 0) sessionId = random.nextInt(65536)
        val initQname = TheFeedProtocol.encodeUpstreamInit(
            queryKey, sessionId, chunks.size, kind, targetChannel, config.domain
        )
        val ready = queryUpload(initQname)
        if (String(ready, StandardCharsets.UTF_8) != "READY")
            throw TfDnsException("unexpected upstream init response")
        var data = ByteArray(0)
        for ((idx, chunk) in chunks.withIndex()) {
            val qname = TheFeedProtocol.encodeUpstreamBlock(queryKey, sessionId, idx, chunk, config.domain)
            data = queryUpload(qname)
            if (idx + 1 < chunks.size && String(data, StandardCharsets.UTF_8) != "CONTINUE")
                throw TfDnsException("unexpected upstream block response")
        }
        return data
    }

    /** Send a text message to a canSend channel (operator account posts it). */
    fun sendMessage(channelIndex: Int, text: String) {
        val data = sendUpstream(1, channelIndex, text.toByteArray(StandardCharsets.UTF_8))
        if (String(data, StandardCharsets.UTF_8) != "OK")
            throw TfDnsException("send rejected by server")
    }

    /** Admin command (1=add channel, 2=remove, 3=list, 4=refresh). */
    fun sendAdmin(cmd: Int, arg: String): String {
        val payload = byteArrayOf(cmd.toByte()) + arg.toByteArray(StandardCharsets.UTF_8)
        return String(sendUpstream(2, 0, payload), StandardCharsets.UTF_8)
    }

    companion object {
        fun normalizeResolver(entry: String): String {
            val trimmed = entry.trim()
            return if (trimmed.contains(':') && !trimmed.startsWith("[")) trimmed else "$trimmed:53"
        }

        fun splitResolver(entry: String): Pair<String, Int> {
            val normalized = normalizeResolver(entry)
            val host = normalized.substringBeforeLast(':')
            val port = normalized.substringAfterLast(':').toIntOrNull() ?: 53
            return host to port
        }

        fun decodeServerKey(sk: String): ByteArray? {
            if (sk.isBlank()) return null
            val raw = try {
                Base64.getUrlDecoder().decode(sk.padEnd((sk.length + 3) / 4 * 4, '='))
            } catch (_: Exception) {
                try { Base64.getDecoder().decode(sk) } catch (_: Exception) { return null }
            }
            return if (raw.size == 32) raw else null
        }

        /** Recursive TXT query with EDNS0 4096, like the upstream client. */
        fun buildDnsQuery(qid: Int, qname: String): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(TheFeedProtocol.u16Bytes(qid))
            out.write(byteArrayOf(0x01, 0x00)) // RD
            out.write(TheFeedProtocol.u16Bytes(1)) // QDCOUNT
            out.write(TheFeedProtocol.u16Bytes(0))
            out.write(TheFeedProtocol.u16Bytes(0))
            out.write(TheFeedProtocol.u16Bytes(1)) // ARCOUNT (EDNS0)
            for (label in qname.trimEnd('.').split('.')) {
                val bytes = label.toByteArray(StandardCharsets.UTF_8)
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0)
            out.write(TheFeedProtocol.u16Bytes(16)) // TXT
            out.write(TheFeedProtocol.u16Bytes(1))  // IN
            // OPT: root name, type 41, UDP size 4096, ttl 0, rdlen 0
            out.write(0)
            out.write(TheFeedProtocol.u16Bytes(41))
            out.write(TheFeedProtocol.u16Bytes(4096))
            out.write(TheFeedProtocol.u32Bytes(0))
            out.write(TheFeedProtocol.u16Bytes(0))
            return out.toByteArray()
        }

        /**
         * Parse TXT answers; returns joined character-strings per record,
         * or null when the packet is not the answer to [qid].
         */
        fun parseDnsTxtAnswers(packet: ByteArray, length: Int, qid: Int): List<String>? {
            if (length < 12) return null
            if (TheFeedProtocol.getU16(packet, 0) != qid) return null
            val flags = TheFeedProtocol.getU16(packet, 2)
            if (flags and 0x8000 == 0) return null // not a response
            val rcode = flags and 0x000F
            if (rcode != 0) throw TfDnsException("DNS error rcode=$rcode")
            val qd = TheFeedProtocol.getU16(packet, 4)
            val an = TheFeedProtocol.getU16(packet, 6)
            var off = 12
            fun skipName(start: Int): Int {
                var pos = start
                while (pos < length) {
                    val len = packet[pos].toInt() and 0xFF
                    if (len == 0) return pos + 1
                    if (len and 0xC0 == 0xC0) return pos + 2
                    pos += 1 + len
                }
                return length
            }
            repeat(qd) {
                off = skipName(off)
                off += 4
            }
            val answers = ArrayList<String>()
            repeat(an) {
                off = skipName(off)
                if (off + 10 > length) return answers
                val type = TheFeedProtocol.getU16(packet, off)
                val rdlen = TheFeedProtocol.getU16(packet, off + 8)
                val rdata = off + 10
                if (type == 16 && rdata + rdlen <= length) {
                    val sb = StringBuilder()
                    var pos = rdata
                    val end = rdata + rdlen
                    while (pos < end) {
                        val chunkLen = packet[pos].toInt() and 0xFF
                        pos++
                        if (pos + chunkLen > end) break
                        sb.append(String(packet, pos, chunkLen, StandardCharsets.UTF_8))
                        pos += chunkLen
                    }
                    answers.add(sb.toString())
                }
                off = rdata + rdlen
            }
            return answers
        }
    }
}

data class TfClientSettings(
    val queryMode: TfQueryMode = TfQueryMode.SINGLE_LABEL,
    val scatter: Int = 4,
    val rateLimitQps: Double = 0.0,
    val timeoutMs: Int = 10000,
    val cacheShare: Boolean = false,
    val mediaDnsRelay: Boolean = true,
    val mediaGitHubRelay: Boolean = false,
    val cacheCapMb: Int = 64
)

/**
 * On-disk cache keyed by config domain + channel, validated by the
 * metadata content hash / last message id: an unchanged channel is
 * served from disk with zero DNS queries; a changed one is refetched
 * and merged (newer copy wins per message id, capped like upstream).
 */
class TheFeedCache(private val ctx: Context) {
    private val dir: File get() = File(ctx.filesDir, "thefeed-cache").apply { mkdirs() }
    private val mediaDir: File get() = File(ctx.filesDir, "thefeed-media").apply { mkdirs() }

    private fun keyHash(domain: String, channel: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$domain\u0000$channel".toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it.toInt() and 0xFF) }.take(32)
    }

    data class CachedChannel(
        val contentHash: Long, val lastMsgId: Long, val fetchedAt: Long,
        val messages: List<TfMessage>,
        /** Total messages the channel holds; [messages] may be only the loaded window. */
        val totalCount: Int = messages.size
    )

    fun getChannel(domain: String, info: TfChannelInfo): CachedChannel? {
        val file = File(dir, keyHash(domain, info.name) + ".json")
        if (!file.exists()) return null
        return try {
            val json = JSONObject(file.readText())
            val arr = json.optJSONArray("messages") ?: JSONArray()
            val messages = ArrayList<TfMessage>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                messages.add(TfMessage(o.optLong("id"), o.optLong("ts"), o.optString("text")))
            }
            CachedChannel(
                json.optLong("content_hash"), json.optLong("last_msg_id"),
                json.optLong("fetched_at"), messages,
                json.optInt("total_count", messages.size).coerceAtLeast(messages.size)
            )
        } catch (_: Exception) {
            null
        }
    }

    /** True when the cache already holds exactly what metadata advertises. */
    fun isCurrent(domain: String, info: TfChannelInfo): CachedChannel? {
        val cached = getChannel(domain, info) ?: return null
        val sameHash = info.contentHash == 0L || cached.contentHash == info.contentHash
        val sameLast = cached.lastMsgId == info.lastMsgId
        return if (sameHash && sameLast) cached else null
    }

    fun putChannel(domain: String, info: TfChannelInfo, fresh: List<TfMessage>): List<TfMessage> {
        val existing = getChannel(domain, info)?.messages ?: emptyList()
        val byId = LinkedHashMap<Long, TfMessage>()
        for (msg in existing) byId[msg.id] = msg
        for (msg in fresh) byId[msg.id] = msg // fresh copy wins (edits)
        val merged = byId.values.sortedBy { it.id }.takeLast(MAX_CACHED_MESSAGES)
        val arr = JSONArray()
        for (msg in merged) {
            arr.put(JSONObject().put("id", msg.id).put("ts", msg.timestamp).put("text", msg.text))
        }
        val json = JSONObject()
            .put("domain", domain).put("channel", info.name)
            .put("content_hash", info.contentHash).put("last_msg_id", info.lastMsgId)
            .put("fetched_at", System.currentTimeMillis() / 1000)
            .put("messages", arr)
        File(dir, keyHash(domain, info.name) + ".json").writeText(json.toString())
        return merged
    }

    /**
     * Cache only the messages the user has actually loaded (newest 20,
     * then +20 per load-older tap) — never the whole channel. The total
     * count is kept so the load-older button survives a reopen.
     */
    fun putLoadedChannel(
        domain: String, info: TfChannelInfo, loaded: List<TfMessage>, totalCount: Int
    ): List<TfMessage> {
        val window = loaded.sortedBy { it.id }
        val arr = JSONArray()
        for (msg in window) {
            arr.put(JSONObject().put("id", msg.id).put("ts", msg.timestamp).put("text", msg.text))
        }
        val json = JSONObject()
            .put("domain", domain).put("channel", info.name)
            .put("content_hash", info.contentHash).put("last_msg_id", info.lastMsgId)
            .put("fetched_at", System.currentTimeMillis() / 1000)
            .put("total_count", maxOf(totalCount, window.size))
            .put("messages", arr)
        File(dir, keyHash(domain, info.name) + ".json").writeText(json.toString())
        return window
    }

    fun putMetadata(domain: String, meta: TfMetadata, titles: Map<String, String>) {
        val channels = JSONArray()
        for (ch in meta.channels) {
            channels.put(
                JSONObject().put("index", ch.index).put("name", ch.name)
                    .put("title", titles[ch.name] ?: ch.displayName)
                    .put("blocks", ch.blocks).put("last_msg_id", ch.lastMsgId)
                    .put("content_hash", ch.contentHash).put("chat_type", ch.chatType)
                    .put("can_send", ch.canSend)
            )
        }
        val json = JSONObject()
            .put("domain", domain).put("next_fetch", meta.nextFetch)
            .put("telegram_logged_in", meta.telegramLoggedIn)
            .put("chat_available", meta.chatAvailable)
            .put("mtproto_available", meta.mtprotoAvailable)
            .put("fetched_at", System.currentTimeMillis() / 1000)
            .put("channels", channels)
        File(dir, keyHash(domain, "@metadata") + ".json").writeText(json.toString())
    }

    fun getMetadata(domain: String): Pair<TfMetadata, Long>? {
        val file = File(dir, keyHash(domain, "@metadata") + ".json")
        if (!file.exists()) return null
        return try {
            val json = JSONObject(file.readText())
            val arr = json.optJSONArray("channels") ?: JSONArray()
            val channels = ArrayList<TfChannelInfo>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                channels.add(
                    TfChannelInfo(
                        index = o.optInt("index", i + 1), name = o.optString("name"),
                        displayName = o.optString("title"), blocks = o.optInt("blocks"),
                        lastMsgId = o.optLong("last_msg_id"),
                        contentHash = o.optLong("content_hash"),
                        chatType = o.optInt("chat_type"), canSend = o.optBoolean("can_send")
                    )
                )
            }
            TfMetadata(
                nextFetch = json.optLong("next_fetch"),
                telegramLoggedIn = json.optBoolean("telegram_logged_in"),
                chatAvailable = json.optBoolean("chat_available"),
                mtprotoAvailable = json.optBoolean("mtproto_available"),
                channels = channels, extended = true, blockCount = 0
            ) to json.optLong("fetched_at")
        } catch (_: Exception) {
            null
        }
    }

    // ---------------------------------------------------------- media cache
    private fun mediaFile(domain: String, meta: TfMediaMeta): File =
        File(mediaDir, keyHash(domain, "media:${meta.size}:${meta.crc32}") + ".bin")

    fun getMedia(domain: String, meta: TfMediaMeta): ByteArray? {
        val file = mediaFile(domain, meta)
        if (!file.exists()) return null
        val bytes = try { file.readBytes() } catch (_: Exception) { return null }
        if (meta.crc32 != 0L && TheFeedProtocol.crc32(bytes) != meta.crc32) {
            file.delete()
            return null
        }
        file.setLastModified(System.currentTimeMillis())
        return bytes
    }

    fun putMedia(domain: String, meta: TfMediaMeta, bytes: ByteArray, capMb: Int) {
        mediaFile(domain, meta).writeBytes(bytes)
        enforceCap(capMb)
    }

    fun cacheSizeBytes(): Long =
        (dir.listFiles()?.sumOf { it.length() } ?: 0) +
            (mediaDir.listFiles()?.sumOf { it.length() } ?: 0)

    fun clear() {
        dir.listFiles()?.forEach { it.delete() }
        mediaDir.listFiles()?.forEach { it.delete() }
    }

    /**
     * Drop one profile's cached metadata + channel messages (profile
     * deletion). Media blobs are keyed without the domain and age out
     * through the cache cap. Call off the main thread.
     */
    fun deleteDomain(domain: String) {
        runCatching { File(dir, keyHash(domain, "@metadata") + ".json").delete() }
        val files = dir.listFiles()?.filter { it.name.endsWith(".json") } ?: return
        for (file in files) {
            val owner = runCatching {
                JSONObject(file.readText()).optString("domain")
            }.getOrNull()
            if (owner == domain) runCatching { file.delete() }
        }
    }

    /** LRU eviction down to the configured cap (media first, then channels). */
    fun enforceCap(capMb: Int) {
        val cap = capMb.toLong() * 1024 * 1024
        if (cacheSizeBytes() <= cap) return
        val files = ((mediaDir.listFiles()?.toList() ?: emptyList()) +
            (dir.listFiles()?.toList() ?: emptyList()))
            .sortedBy { it.lastModified() }
        for (file in files) {
            if (cacheSizeBytes() <= cap) break
            file.delete()
        }
    }

    companion object {
        const val MAX_CACHED_MESSAGES = 200
    }
}
