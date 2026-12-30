// TirexNetDnsEngine.kt - TIREXNET DNS tunnel client engine (Android / Kotlin).
//
// Self-contained single file: no external dependencies, only java.* + the Kotlin
// standard library. Implements the client side of the protocol defined by the
// Python reference in tirexnet_dns/{crypto,engine,client,server}.py:
//
//   config     tirexnet://<base64url(JSON)>#tirexnet   (tag must be "tirexnet")
//              v2 fields (optional, v1 configs keep working): mtu_min/mtu_max,
//              parallel, hedge_ms, fec, keepalive_ms, doh[]
//   handshake  TX1H + ephPub32 + seal(helloKey, token), qtype fallback loop
//              TX1A + ephPub32 + seal(helloKey, {sid,quota,used,expiry,...})
//   crypto     X25519, HKDF-SHA256, ChaCha20-Poly1305, wire = ctr32BE||seal
//   frames     [type u8][stream u16BE][seq u32BE][ack u32BE][ackBits u32BE]
//              reliable ordered delivery, adaptive RTO, fast retransmit,
//              XOR FEC parity groups (0xF0) recovering one lost wire/group,
//              ACK/PING use sentinel seq so a lost ACK never deadlocks.
//   transport  scored multipath resolvers (EWMA RTT/jitter, quality,
//              cooldown), parallel poll workers, UDP -> TCP/53 -> DoH
//              fallback, big-capacity qtypes preferred, adaptive MTU,
//              backpressure (bounded queue + unacked window), keepalive,
//              paced empty polls, fast reconnect with jitter, status().
//   local      SOCKS5 (no-auth, CONNECT, IPv4/domain/IPv6) on 127.0.0.1:1080.
//
// Android notes:
//   * Needs <uses-permission android:name="android.permission.INTERNET"/>.
//   * connect()/startSocks() block on network I/O: call off the main thread,
//     or use startAsync().
//   * Inside a VpnService set protectSocket/protectDatagramSocket to
//     { vpnService.protect(it) } BEFORE starting. DoH is skipped while a
//     protect hook is set (HttpURLConnection sockets cannot be protected,
//     they would loop into the TUN); UDP/TCP paths are protected.
//   * Honest limit: if DNS is fully walled and HTTPS is too, no DNS tunnel
//     works. Realistic speed is tens to hundreds of KB/s.

package tirexnet.dns

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

class TirexNetDnsConfig(
    val name: String = "",
    val domain: String,
    val pubkey: ByteArray,
    val token: String,
    val resolvers: List<String> = TirexNetDnsEngine.DEFAULT_RESOLVERS,
    val queryTypes: List<String> = TirexNetDnsEngine.DEFAULT_QUERY_TYPES,
    val mtu: Int = 110,
    val dnsTcp: String = "auto",
    val mode: String = "nin",
    val version: Int = 1,
    val quota: Long = 0,
    val expiry: Long = 0,
    // v2 optional fields
    val mtuMin: Int = 70,
    val mtuMax: Int = 180,
    val parallel: Int = 2,
    val hedgeMs: Int = 350,
    val fec: Int = 4,
    val keepaliveMs: Long = 15000,
    val doh: List<String> = TirexNetDnsEngine.DEFAULT_DOH
)

class TirexNetDnsEngine(private val config: TirexNetDnsConfig) : Closeable {

    constructor(uri: String) : this(parseUri(uri))

    data class SessionInfo(
        val sidHex: String, val quota: Long, val used: Long, val expiry: Long
    )

    data class ScanResult(
        val resolver: String, val ok: Boolean, val rttMs: Long, val note: String
    )

    data class ResolverStatus(
        val address: String, val rttMs: Long, val quality: Double,
        val fails: Int, val ok: Long
    )

    /** Real live status for the UI: state/resolver/transport/speed/error. */
    data class Status(
        val state: String, val connected: Boolean, val domain: String,
        val resolver: String, val transport: String, val qtype: String,
        val rttMs: Long, val mtu: Int, val mtuMin: Int, val mtuMax: Int,
        val parallel: Int, val fec: Int,
        val bytesUp: Long, val bytesDown: Long,
        val upBps: Long, val downBps: Long,
        val queries: Long, val errors: Long, val reconnects: Long,
        val streams: Int, val queuedBytes: Long, val unacked: Int,
        val rtoMs: Long, val lastError: String,
        val fecRecovered: Long, val retransmits: Long,
        val resolvers: List<ResolverStatus>
    )

    @Volatile var onLog: ((String) -> Unit)? = null
    @Volatile var protectSocket: ((Socket) -> Boolean)? = null
    @Volatile var protectDatagramSocket: ((DatagramSocket) -> Boolean)? = null

    val bytesUp = AtomicLong(0)
    val bytesDown = AtomicLong(0)
    val queries = AtomicLong(0)
    private val errors = AtomicLong(0)
    private val reconnects = AtomicLong(0)

    @Volatile var sessionInfo: SessionInfo? = null
        private set
    @Volatile var state: String = "idle"
        private set
    @Volatile var lastError: String = ""
        private set
    @Volatile private var lastResolver = ""
    @Volatile private var lastTransport = ""
    @Volatile private var lastQtype = ""
    @Volatile private var lastRttMs = 0L
    @Volatile private var lastActivityMs = 0L

    val isConnected: Boolean get() = peer != null && alive && !reconnecting

    private val random = SecureRandom()
    private val resolvers: List<Resolver> =
        config.resolvers.filter { it.isNotBlank() }.map { Resolver(it.trim()) }
            .ifEmpty { DEFAULT_RESOLVERS.map { Resolver(it) } }
    private val dohEndpoints: List<DohEndpoint> =
        config.doh.filter { it.startsWith("https://") }.map { DohEndpoint(it) }
    private val qtypeCodes: List<Int> =
        config.queryTypes.mapNotNull { QTYPES[it.trim().uppercase()] }
            .ifEmpty { DEFAULT_QUERY_TYPES.mapNotNull { QTYPES[it] } }
    private val qquality = ConcurrentHashMap<Int, Double>().apply {
        qtypeCodes.forEach { put(it, 0.7) }
    }

    private val qnameCap: Int =
        max(50, (240 - config.domain.length - 1) * 5 / 8 - 2)
    private val mtuMaxEff: Int = min(config.mtuMax.coerceIn(50, 220), qnameCap)
    private val mtuMinEff: Int = min(config.mtuMin.coerceIn(50, 220), mtuMaxEff)
    @Volatile private var mtuCur: Int =
        config.mtu.coerceIn(mtuMinEff, mtuMaxEff)
    private var mtuStreak = 0
    private val dataChunk: Int get() = max(16, mtuCur - 41)
    private val parallel: Int = config.parallel.coerceIn(1, 4)
    private val fecN: Int = config.fec.coerceIn(0, 16)
    private val keepaliveMs: Long = config.keepaliveMs.coerceIn(2000, 120000)

    private val stateLock = Any()
    private val deliverLock = Any()
    private val pollLock = Any()
    @Volatile private var lastEmptyPollMs = 0L
    @Volatile private var peer: Peer? = null
    @Volatile private var sid: ByteArray? = null
    private val outQueue = mutableListOf<ByteArray>()
    private var outBytes = 0L
    private val outCap = 512L * 1024
    private var nextStreamId = 1
    @Volatile private var qi = 0
    @Volatile private var generation = 0
    @Volatile private var reconnecting = false

    private val streams = ConcurrentHashMap<Int, Socket>()
    private val activeSockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    private val activeDatagrams: MutableSet<DatagramSocket> =
        Collections.newSetFromMap(ConcurrentHashMap<DatagramSocket, Boolean>())

    @Volatile private var alive = false
    @Volatile private var stopping = false
    private val pumpThreads = mutableListOf<Thread>()
    private var socksServer: ServerSocket? = null
    private var acceptThread: Thread? = null

    private var bpsT = System.currentTimeMillis()
    private var bpsUp0 = 0L
    private var bpsDown0 = 0L
    private var bpsUp = 0L
    private var bpsDown = 0L

    init {
        require(config.domain.isNotBlank()) { "config domain is empty" }
        require(config.token.isNotEmpty()) { "config token is empty" }
        require(config.pubkey.size == 32) { "config pubkey must be 32 bytes" }
        require(qtypeCodes.isNotEmpty()) { "no usable query_types in config" }
    }

    private fun log(msg: String) {
        try { onLog?.invoke(msg) } catch (_: Exception) {}
    }

    @Synchronized
    fun connect(): SessionInfo {
        sessionInfo?.let { if (isConnected) return it }
        stopping = false
        state = "connecting"
        val info = try {
            handshake()
        } catch (e: Exception) {
            state = "error"; lastError = e.message ?: e.toString(); throw e
        }
        alive = true
        state = "connected"
        startWorkers()
        return info
    }

    @Synchronized
    fun startSocks(port: Int = 1080, host: String = "127.0.0.1"): Int {
        if (!isConnected) connect()
        socksServer?.let { if (!it.isClosed) return it.localPort }
        val server = ServerSocket()
        server.reuseAddress = true
        server.bind(InetSocketAddress(host, port))
        socksServer = server
        acceptThread = Thread({ acceptLoop(server) }, "tirexnet-dns-socks").apply {
            isDaemon = true; start()
        }
        log("TIREXNET DNS SOCKS5 $host:${server.localPort}")
        return server.localPort
    }

    fun startAsync(
        port: Int = 1080, host: String = "127.0.0.1",
        onReady: ((Int) -> Unit)? = null,
        onError: ((Exception) -> Unit)? = null
    ): Thread {
        val t = Thread({
            try {
                val bound = startSocks(port, host)
                onReady?.invoke(bound)
            } catch (e: Exception) {
                log("start failed: ${e.message}"); onError?.invoke(e)
            }
        }, "tirexnet-dns-start")
        t.isDaemon = true; t.start(); return t
    }

    fun stop() {
        stopping = true
        alive = false
        state = "stopped"
        try { socksServer?.close() } catch (_: Exception) {}
        socksServer = null
        for (s in streams.values) try { s.close() } catch (_: Exception) {}
        streams.clear()
        for (s in activeSockets) try { s.close() } catch (_: Exception) {}
        for (d in activeDatagrams) try { d.close() } catch (_: Exception) {}
        synchronized(stateLock) {
            peer = null; sid = null; outQueue.clear(); outBytes = 0
            @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
            (stateLock as Object).notifyAll()
        }
        sessionInfo = null
        val pumps = synchronized(pumpThreads) { pumpThreads.toList() }
        for (pump in pumps) {
            if (pump !== Thread.currentThread()) {
                pump.interrupt()
                try { pump.join(500) } catch (_: InterruptedException) {}
            }
        }
        synchronized(pumpThreads) { pumpThreads.clear() }
        acceptThread = null
    }

    override fun close() = stop()

    private fun startWorkers() {
        synchronized(pumpThreads) {
            pumpThreads.removeAll { !it.isAlive }
            while (pumpThreads.size < parallel) {
                val t = Thread({ pumpLoop() },
                    "tirexnet-dns-pump-${pumpThreads.size}")
                t.isDaemon = true; t.start(); pumpThreads.add(t)
            }
        }
    }

    fun status(): Status {
        val now = System.currentTimeMillis()
        synchronized(stateLock) {
            val dt = now - bpsT
            if (dt >= 1000) {
                bpsUp = (bytesUp.get() - bpsUp0) * 1000 / dt
                bpsDown = (bytesDown.get() - bpsDown0) * 1000 / dt
                bpsT = now; bpsUp0 = bytesUp.get(); bpsDown0 = bytesDown.get()
            }
        }
        val p = peer
        return Status(
            state = state, connected = isConnected, domain = config.domain,
            resolver = lastResolver, transport = lastTransport,
            qtype = lastQtype, rttMs = lastRttMs,
            mtu = mtuCur, mtuMin = mtuMinEff, mtuMax = mtuMaxEff,
            parallel = parallel, fec = fecN,
            bytesUp = bytesUp.get(), bytesDown = bytesDown.get(),
            upBps = bpsUp, downBps = bpsDown,
            queries = queries.get(), errors = errors.get(),
            reconnects = reconnects.get(), streams = streams.size,
            queuedBytes = synchronized(stateLock) { outBytes },
            unacked = p?.unackedCount() ?: 0,
            rtoMs = p?.rtoMs() ?: 0, lastError = lastError,
            fecRecovered = p?.fecRecovered ?: 0,
            retransmits = p?.retransmitCount ?: 0,
            resolvers = resolvers.sortedByDescending { it.score }.take(5).map {
                ResolverStatus(it.address, it.rttMs, it.quality, it.fails, it.ok)
            }
        )
    }

    // -- handshake -----------------------------------------------------------
    private fun handshake(): SessionInfo {
        var last: Exception? = null
        for (qtName in listOf("TXT", "HTTPS", "AAAA", "TXT", "HTTPS",
                              "CNAME", "MX", "SRV", "A", "TXT")) {
            val priv = ByteArray(32).also { random.nextBytes(it) }
            try {
                val pub = x25519(priv, BASEPOINT)
                val shared = x25519(priv, config.pubkey)
                if (shared.all { it == 0.toByte() }) {
                    throw IOException("bad server pubkey (all-zero X25519 output)")
                }
                val helloKey = hkdfSha256(shared,
                    info = "hello".toByteArray(Charsets.UTF_8), n = 32)
                val wire = ByteArrayOutputStream().apply {
                    write("TX1H".toByteArray(Charsets.US_ASCII))
                    write(pub)
                    write(chachaPolySeal(helloKey, ByteArray(12),
                        config.token.toByteArray(Charsets.UTF_8), AAD_HELLO))
                }.toByteArray()
                val down = exchange(wire, QTYPES.getValue(qtName),
                    maxResolvers = resolvers.size, retrySame = true) {
                    it.startsWithAscii("TX1A") || it.startsWithAscii("TX1E")
                }
                if (down.startsWithAscii("TX1E")) {
                    throw IOException("server rejected handshake: " +
                        String(down, Charsets.UTF_8))
                }
                if (!down.startsWithAscii("TX1A") || down.size < 4 + 32 + 16) {
                    throw IOException("bad handshake response (${down.size} bytes)")
                }
                val serverEphPub = down.copyOfRange(4, 36)
                val replyNonce = ByteArray(12).also { it[0] = 1 }
                val infoJson = String(
                    chachaPolyOpen(helloKey, replyNonce,
                        down.copyOfRange(36, down.size), AAD_HELLO),
                    Charsets.UTF_8)
                val info = JsonParser(infoJson).parse() as? Map<*, *>
                    ?: throw IOException("bad handshake info JSON")
                val sidHex = info["sid"] as? String
                    ?: throw IOException("handshake info missing sid")
                val newSid = hexDecode(sidHex)
                if (newSid.size != 4) throw IOException("bad sid length ${newSid.size}")
                val sessionShared = x25519(priv, serverEphPub)
                if (sessionShared.all { it == 0.toByte() }) {
                    throw IOException("bad server ephemeral key")
                }
                val tokenBytes = config.token.toByteArray(Charsets.UTF_8)
                val sessionInfoBytes = ByteArrayOutputStream().apply {
                    write("session-".toByteArray(Charsets.US_ASCII))
                    write(tokenBytes, 0, min(8, tokenBytes.size))
                }.toByteArray()
                val keys = hkdfSha256(sessionShared,
                    info = sessionInfoBytes, n = 64)
                val newPeer = Peer(keys.copyOfRange(0, 32),
                    keys.copyOfRange(32, 64), dirSend = 0, fecN = fecN)
                keys.fill(0)
                val result = SessionInfo(
                    sidHex = sidHex,
                    quota = (info["quota"] as? Number)?.toLong() ?: 0,
                    used = (info["used"] as? Number)?.toLong() ?: 0,
                    expiry = (info["expiry"] as? Number)?.toLong() ?: 0
                )
                synchronized(stateLock) {
                    peer = newPeer; sid = newSid
                    outQueue.clear(); outBytes = 0; generation++
                    @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
                    (stateLock as Object).notifyAll()
                }
                sessionInfo = result
                log("handshake ok sid=$sidHex quota=${result.quota} used=${result.used}")
                return result
            } catch (e: IOException) {
                if (e.message?.startsWith("server rejected") == true) throw e
                last = e
            } finally {
                priv.fill(0)
            }
        }
        throw IOException("handshake failed: ${last?.message}", last)
    }

    private fun reconnect(gen: Int) {
        synchronized(stateLock) {
            if (reconnecting || gen != generation || stopping) return
            reconnecting = true
        }
        state = "reconnecting"
        for (s in streams.values) try { s.close() } catch (_: Exception) {}
        streams.clear()
        var delay = 200L
        try {
            while (!stopping) {
                try {
                    handshake()
                    reconnects.incrementAndGet()
                    state = "connected"
                    return
                } catch (e: Exception) {
                    lastError = e.message ?: e.toString()
                    sleepQuiet(delay + (random.nextDouble() * delay).toLong())
                    delay = min(8000L, delay * 2)
                }
            }
        } finally {
            reconnecting = false
        }
    }

    // -- DNS exchange ---------------------------------------------------------
    private fun qcap(qtype: Int): Int = when (qtype) {
        16, 10 -> 880; 65 -> 290; 28 -> 240; 5, 15, 33 -> 88; 1 -> 60
        else -> 100
    }

    private fun pickQtype(forced: Int?): Int {
        if (forced != null) return forced
        qi++
        val big = qtypeCodes.filter { qcap(it) >= 240 }
        val pool0 = if (qi % 16 == 0 || big.isEmpty()) qtypeCodes else big
        val healthy = pool0.filter { (qquality[it] ?: 0.7) > 0.35 }
        val pool = healthy.ifEmpty { pool0 }
        val weighted = if (pool.contains(16)) pool + listOf(16, 16, 16) else pool
        return weighted[qi % weighted.size]
    }

    private fun mtuGood(wireLen: Int) {
        synchronized(stateLock) {
            if (wireLen >= mtuCur - 8 && mtuCur < mtuMaxEff) {
                if (++mtuStreak >= 8) {
                    mtuCur = min(mtuMaxEff, mtuCur + 10); mtuStreak = 0
                }
            } else mtuStreak = 0
        }
    }

    private fun mtuBad() {
        synchronized(stateLock) {
            mtuStreak = 0
            if (mtuCur > mtuMinEff) mtuCur = max(mtuMinEff, (mtuCur * 0.8).toInt())
        }
    }

    private sealed class Attempt(val transport: String) {
        abstract val address: String
        abstract val score: Double
    }
    private inner class ResolverAttempt(val r: Resolver, transport: String) :
        Attempt(transport) {
        override val address: String get() = r.address
        override val score: Double get() = r.score
    }
    private inner class DohAttempt(val d: DohEndpoint) : Attempt("doh") {
        override val address: String get() = d.address
        override val score: Double get() = d.score
    }

    private fun attempts(maxResolvers: Int): List<Attempt> {
        val ranked = resolvers.sortedByDescending { it.score }
        val plan = mutableListOf<Attempt>()
        val mode = config.dnsTcp.lowercase()
        if (mode != "only" && mode != "doh") {
            ranked.take(maxResolvers).forEach { plan.add(ResolverAttempt(it, "udp")) }
        }
        if (mode != "off" && mode != "doh") {
            ranked.take(maxResolvers).forEach { plan.add(ResolverAttempt(it, "tcp")) }
        }
        // DoH skipped under VpnService protect (cannot protect its sockets)
        if ((mode == "doh" || mode == "auto" || mode == "on") &&
            protectSocket == null && protectDatagramSocket == null) {
            dohEndpoints.sortedByDescending { it.score }
                .forEach { plan.add(DohAttempt(it)) }
        }
        if (plan.isEmpty()) {
            ranked.take(maxResolvers).forEach { plan.add(ResolverAttempt(it, "udp")) }
        }
        return plan
    }

    private fun exchange(
        wire: ByteArray, forcedQtype: Int? = null,
        maxResolvers: Int = 4, retrySame: Boolean = false,
        accept: ((ByteArray) -> Boolean)? = null
    ): ByteArray {
        val qtype = pickQtype(forcedQtype)
        val name = labels(wire, config.domain)
        if (name.length > 240) {
            mtuBad()
            throw IOException("qname too long (${name.length}), lower mtu")
        }
        val txid = random.nextInt(65536)
        val msg = dnsQuery(name, qtype, txid)
        var last: Exception? = null
        for (attempt in attempts(maxResolvers)) {
            if (stopping) throw IOException("engine stopping")
            val started = System.currentTimeMillis()
            val resp: ByteArray = try {
                when (attempt) {
                    is ResolverAttempt -> queryResolver(
                        attempt.r, msg, attempt.transport == "tcp", 2500)
                    is DohAttempt -> attempt.d.query(msg, 4000)
                }
            } catch (e: Exception) {
                last = e; continue
            }
            if (resp.size < 2 || u16be(resp, 0) != txid) {
                last = IOException("txid mismatch from ${attempt.address}")
                continue
            }
            val down = try { decodeAnswers(resp) } catch (e: Exception) {
                last = e; continue
            }
            if (down.isNotEmpty() && (accept == null || accept(down))) {
                queries.incrementAndGet()
                lastResolver = attempt.address
                lastTransport = attempt.transport
                lastQtype = QTYPES.entries.firstOrNull { it.value == qtype }?.key
                    ?: qtype.toString()
                lastRttMs = System.currentTimeMillis() - started
                lastActivityMs = System.currentTimeMillis()
                val q = qquality[qtype] ?: 0.7
                qquality[qtype] = q + 0.12 * (1 - q)
                mtuGood(wire.size)
                return down
            }
            qquality[qtype] = (qquality[qtype] ?: 0.7) * 0.6
            val tc = resp.size >= 4 && (u16be(resp, 2) and 0x0200) != 0
            if (tc && attempt.transport == "udp") continue
            last = IOException(
                "empty downstream via ${attempt.address} qtype=$qtype")
            if (retrySame) continue
            mtuBad()
            throw last
        }
        mtuBad()
        throw IOException("all resolvers failed: ${last?.message}", last)
    }

    private fun queryResolver(
        resolver: Resolver, msg: ByteArray, tcp: Boolean, timeoutMs: Int
    ): ByteArray {
        val started = System.currentTimeMillis()
        try {
            val data: ByteArray
            if (tcp) {
                val socket = Socket()
                activeSockets.add(socket)
                try {
                    protectSocket?.let {
                        if (!it(socket)) log("protect() failed for TCP socket")
                    }
                    socket.connect(
                        InetSocketAddress(
                            InetAddress.getByName(resolver.host), resolver.port),
                        timeoutMs)
                    socket.soTimeout = timeoutMs
                    socket.tcpNoDelay = true
                    val out = socket.getOutputStream()
                    out.write(byteArrayOf(
                        (msg.size ushr 8).toByte(), msg.size.toByte()))
                    out.write(msg); out.flush()
                    val input = socket.getInputStream()
                    val hdr = readExact(input, 2)
                    data = readExact(input, u16be(hdr, 0))
                } finally {
                    activeSockets.remove(socket)
                    try { socket.close() } catch (_: Exception) {}
                }
            } else {
                val socket = DatagramSocket()
                activeDatagrams.add(socket)
                try {
                    protectDatagramSocket?.let {
                        if (!it(socket)) log("protect() failed for UDP socket")
                    }
                    socket.soTimeout = timeoutMs
                    socket.connect(InetSocketAddress(
                        InetAddress.getByName(resolver.host), resolver.port))
                    socket.send(DatagramPacket(msg, msg.size))
                    val buf = ByteArray(8192)
                    val packet = DatagramPacket(buf, buf.size)
                    val deadline = started + timeoutMs
                    var found: ByteArray? = null
                    while (System.currentTimeMillis() < deadline) {
                        socket.soTimeout = max(50,
                            (deadline - System.currentTimeMillis()).toInt())
                        socket.receive(packet)
                        val chunk = buf.copyOf(packet.length)
                        if (chunk.size >= 2 && chunk[0] == msg[0] &&
                            chunk[1] == msg[1]) {
                            found = chunk; break
                        }
                    }
                    data = found ?: throw IOException("dns udp timeout")
                } finally {
                    activeDatagrams.remove(socket)
                    try { socket.close() } catch (_: Exception) {}
                }
            }
            resolver.good(if (tcp) "tcp" else "udp",
                System.currentTimeMillis() - started)
            return data
        } catch (e: Exception) {
            resolver.bad(if (tcp) "tcp" else "udp", e)
            throw e
        }
    }

    fun scanResolvers(timeoutMs: Int = 2000): List<ScanResult> {
        val results = Collections.synchronizedList(mutableListOf<ScanResult>())
        val threads = mutableListOf<Thread>()
        for (resolver in resolvers) {
            threads.add(Thread({
                val started = System.currentTimeMillis()
                try {
                    val txid = random.nextInt(65536)
                    val msg = dnsQuery("txprobe." + config.domain,
                        QTYPES.getValue("TXT"), txid)
                    val resp = queryResolver(resolver, msg, false, timeoutMs)
                    val down = decodeAnswers(resp)
                    results.add(ScanResult(resolver.address, down.isNotEmpty(),
                        System.currentTimeMillis() - started,
                        if (down.isNotEmpty()) "ok" else "no-answer"))
                } catch (e: Exception) {
                    results.add(ScanResult(resolver.address, false,
                        System.currentTimeMillis() - started,
                        (e.message ?: e.javaClass.simpleName).take(60)))
                }
            }).apply { isDaemon = true; start() })
        }
        if (protectSocket == null) {
            for (d in dohEndpoints) {
                threads.add(Thread({
                    val started = System.currentTimeMillis()
                    try {
                        val txid = random.nextInt(65536)
                        val msg = dnsQuery("txprobe." + config.domain,
                            QTYPES.getValue("TXT"), txid)
                        val down = decodeAnswers(d.query(msg, timeoutMs))
                        results.add(ScanResult(d.address, down.isNotEmpty(),
                            System.currentTimeMillis() - started,
                            if (down.isNotEmpty()) "ok" else "no-answer"))
                    } catch (e: Exception) {
                        results.add(ScanResult(d.address, false,
                            System.currentTimeMillis() - started,
                            (e.message ?: e.javaClass.simpleName).take(60)))
                    }
                }).apply { isDaemon = true; start() })
            }
        }
        threads.forEach { it.join(timeoutMs + 2000L) }
        return results.sortedWith(
            compareByDescending<ScanResult> { it.ok }.thenBy { it.rttMs })
    }

    private class Resolver(val address: String) {
        val host: String
        val port: Int
        @Volatile var rttMs: Long = 300
        @Volatile var jitterMs: Double = 50.0
        @Volatile var quality: Double = 0.7
        @Volatile var fails: Int = 0
        @Volatile var ok: Long = 0
        @Volatile var cooldownUntilMs: Long = 0
        @Volatile var lastError: String = ""
        val transportQuality = ConcurrentHashMap<String, Double>().apply {
            put("udp", 0.7); put("tcp", 0.7); put("doh", 0.7)
        }
        val score: Double
            get() {
                var s = quality / (0.05 + rttMs / 1000.0 + jitterMs / 1000.0)
                if (System.currentTimeMillis() < cooldownUntilMs) s *= 0.05
                return s
            }

        init {
            val a = address.trim()
            when {
                a.startsWith("[") && a.contains("]") -> {
                    host = a.substring(1, a.indexOf(']'))
                    val rest = a.substring(a.indexOf(']') + 1)
                    port = if (rest.startsWith(":"))
                        rest.substring(1).toIntOrNull() ?: 53 else 53
                }
                a.count { it == ':' } == 1 -> {
                    host = a.substringBefore(':')
                    port = a.substringAfter(':').toIntOrNull() ?: 53
                }
                else -> { host = a; port = 53 }
            }
        }

        fun good(transport: String, dtMs: Long) {
            jitterMs = 0.8 * jitterMs + 0.2 * abs(dtMs - rttMs)
            rttMs = (0.8 * rttMs + 0.2 * dtMs).toLong()
            quality += 0.12 * (1 - quality)
            val q = transportQuality[transport] ?: 0.7
            transportQuality[transport] = q + 0.15 * (1 - q)
            fails = 0; ok++; cooldownUntilMs = 0
        }

        fun bad(transport: String, e: Exception) {
            quality *= 0.62
            val q = transportQuality[transport] ?: 0.7
            transportQuality[transport] = q * 0.55
            fails++
            lastError = (e.message ?: e.toString()).take(120)
            cooldownUntilMs = System.currentTimeMillis() +
                min(30000L, 500L * (1L shl min(fails, 6)))
        }
    }

    private class DohEndpoint(val address: String) {
        @Volatile var rttMs: Long = 400
        @Volatile var quality: Double = 0.6
        @Volatile var fails: Int = 0
        @Volatile var cooldownUntilMs: Long = 0
        val score: Double
            get() {
                var s = quality / (0.05 + rttMs / 1000.0)
                if (System.currentTimeMillis() < cooldownUntilMs) s *= 0.05
                return s
            }

        fun query(msg: ByteArray, timeoutMs: Int): ByteArray {
            val started = System.currentTimeMillis()
            try {
                val conn = URL(address).openConnection() as HttpURLConnection
                conn.requestMethod = "POST"
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/dns-message")
                conn.setRequestProperty("Accept", "application/dns-message")
                conn.outputStream.use { it.write(msg) }
                val data = conn.inputStream.use { it.readBytes() }
                if (data.size < 12 || data[0] != msg[0] || data[1] != msg[1]) {
                    throw IOException("doh bad response")
                }
                rttMs = (0.8 * rttMs +
                    0.2 * (System.currentTimeMillis() - started)).toLong()
                quality += 0.12 * (1 - quality)
                fails = 0; cooldownUntilMs = 0
                return data
            } catch (e: Exception) {
                quality *= 0.62; fails++
                cooldownUntilMs = System.currentTimeMillis() +
                    min(30000L, 500L * (1L shl min(fails, 6)))
                throw e
            }
        }
    }

    // -- frame layer ---------------------------------------------------------
    fun sendFrame(ftype: Int, stream: Int, payload: ByteArray = ByteArray(0)) {
        val cap = dataChunk // capture once: adaptive MTU mid-split corrupts
        if (ftype == T_DATA && payload.size > cap) {
            var off = 0
            while (off < payload.size) {
                val end = min(payload.size, off + cap)
                sendFrame(ftype, stream, payload.copyOfRange(off, end))
                off = end
            }
            return
        }
        val deadline = System.currentTimeMillis() + 60000
        synchronized(stateLock) {
            while (ftype == T_DATA && alive && !stopping &&
                (outBytes > outCap || (peer?.unackedCount() ?: 0) > 64)) {
                if (System.currentTimeMillis() > deadline) {
                    throw IOException("send queue full (backpressure timeout)")
                }
                @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
                (stateLock as Object).wait(500)
            }
            val p = peer ?: throw IOException("not connected")
            val wire = p.make(ftype, stream, payload)
            outQueue.add(wire); outBytes += wire.size
            for (parity in p.drainParity()) {
                outQueue.add(parity); outBytes += parity.size
            }
        }
    }

    private fun openStream(host: String, port: Int, local: Socket): Int {
        val id: Int
        synchronized(stateLock) {
            var candidate = nextStreamId
            while (candidate == 0 || streams.containsKey(candidate)) {
                candidate = (candidate + 1) and 0xFFFF
            }
            id = candidate
            nextStreamId = (candidate + 1) and 0xFFFF
            streams[id] = local
        }
        try {
            sendFrame(T_OPEN, id, "$host:$port".toByteArray(Charsets.UTF_8))
        } catch (e: Exception) {
            streams.remove(id); throw e
        }
        return id
    }

    private fun closeStream(id: Int) {
        streams.remove(id)?.let { try { it.close() } catch (_: Exception) {} }
    }

    private fun handleFrame(ftype: Int, stream: Int, data: ByteArray) {
        when (ftype) {
            T_DATA -> {
                val local = streams[stream] ?: return
                try {
                    val out = local.getOutputStream()
                    out.write(data); out.flush()
                } catch (_: Exception) { closeStream(stream) }
            }
            T_CLOSE, T_ERR -> closeStream(stream)
            else -> {}
        }
    }

    private fun pumpLoop() {
        var idleStreak = 0
        var downFull = false
        while (alive && !stopping) {
            val currentPeer = peer
            val currentSid = sid
            val gen = generation
            if (currentPeer == null || currentSid == null || reconnecting) {
                sleepQuiet(50); continue
            }
            val queued: List<ByteArray>
            synchronized(stateLock) {
                queued = outQueue.toList(); outQueue.clear(); outBytes = 0
                @Suppress("PLATFORM_CLASS_MAPPED_TO_KOTLIN")
                (stateLock as Object).notifyAll()
            }
            val wires = mutableListOf<ByteArray>()
            val seen = HashSet<ByteArray>()
            for (w in queued + currentPeer.retransmits()) {
                if (seen.add(w)) wires.add(w)
            }
            val payload = ByteArrayOutputStream()
            payload.write(currentSid)
            val rest = mutableListOf<ByteArray>()
            val packed = mutableListOf<ByteArray>()
            for (w in wires) {
                if (payload.size() == 4 && 4 + 2 + w.size > qnameCap) {
                    if (w.isNotEmpty() && w[0] == 0xF0.toByte()) {
                        continue // oversized parity: drop, ARQ still delivers
                    }
                    rest.add(w); continue
                }
                if (payload.size() + 2 + w.size <= mtuCur ||
                    payload.size() == 4) {
                    payload.write((w.size ushr 8) and 0xFF)
                    payload.write(w.size and 0xFF)
                    payload.write(w); packed.add(w)
                } else if (queued.contains(w)) {
                    rest.add(w)
                }
            }
            if (rest.isNotEmpty()) {
                synchronized(stateLock) {
                    outQueue.addAll(0, rest)
                    outBytes += rest.sumOf { it.size }
                }
            }
            if (payload.size() == 4) {
                idleStreak++
                val interval = if (streams.isNotEmpty() ||
                    currentPeer.unackedCount() > 0) {
                    if (downFull) 0L
                    else max(10L, min(50L, lastRttMs / 2))
                } else {
                    min(keepaliveMs, 100L * (1L shl min(idleStreak, 6)))
                }
                var wait = 0L
                synchronized(pollLock) {
                    wait = lastEmptyPollMs + interval -
                        System.currentTimeMillis()
                    if (wait <= 0) lastEmptyPollMs = System.currentTimeMillis()
                }
                if (wait > 0) {
                    synchronized(stateLock) {
                        outQueue.addAll(0, queued)
                        outBytes += queued.sumOf { it.size }
                    }
                    sleepQuiet(min(wait, 250))
                    continue
                }
            } else {
                idleStreak = 0
            }
            val ackWire = currentPeer.ackOnly()
            if (payload.size() + 2 + ackWire.size <= mtuCur) {
                payload.write((ackWire.size ushr 8) and 0xFF)
                payload.write(ackWire.size and 0xFF)
                payload.write(ackWire)
            }
            if (payload.size() + 6 <= mtuCur) {
                payload.write(0xFF); payload.write(0xFF)
                val nonce = ByteArray(4).also { random.nextBytes(it) }
                payload.write(nonce)
            }
            val up = payload.toByteArray()
            val down: ByteArray
            try {
                down = exchange(up)
            } catch (e: Exception) {
                if (stopping) break
                errors.incrementAndGet()
                lastError = e.message ?: e.toString()
                synchronized(stateLock) {
                    val back = packed.filter { queued.contains(it) }
                    outQueue.addAll(0, back)
                    outBytes += back.sumOf { it.size }
                }
                sleepQuiet(150 + (random.nextDouble() * 150).toLong())
                continue
            }
            bytesUp.addAndGet(up.size.toLong())
            bytesDown.addAndGet(down.size.toLong())
            when {
                down.startsWithAscii("TX1E") -> {
                    val text = String(down, Charsets.UTF_8)
                    lastError = text
                    if (text.contains("unknown-session")) reconnect(gen)
                    else sleepQuiet(400)
                }
                down.startsWithAscii("TX1.") -> {}
                else -> {
                    var deliveredAny = false
                    var off = 0
                    while (off + 2 <= down.size) {
                        val len = u16be(down, off); off += 2
                        if (off + len > down.size) break
                        val w = down.copyOfRange(off, off + len); off += len
                        if (w.isEmpty()) continue
                        // serialize receive+dispatch across parallel
                        // workers or stream bytes reach the socket unordered
                        synchronized(deliverLock) {
                            val delivered = try {
                                currentPeer.receive(w)
                            } catch (_: Exception) {
                                emptyList()
                            }
                            for (frame in delivered) {
                                deliveredAny = true
                                handleFrame(frame.ftype, frame.stream,
                                    frame.payload)
                            }
                        }
                    }
                    downFull = down.size > 400
                    if (deliveredAny) idleStreak = 0
                }
            }
        }
    }

    private fun sleepQuiet(ms: Long) {
        try { Thread.sleep(ms) } catch (_: InterruptedException) {}
    }

    // -- SOCKS5 --------------------------------------------------------------
    private fun acceptLoop(server: ServerSocket) {
        while (!server.isClosed && !stopping) {
            try {
                val client = server.accept()
                Thread({ socksConn(client) }, "tirexnet-dns-socks-conn").apply {
                    isDaemon = true; start()
                }
            } catch (_: Exception) {
                if (server.isClosed || stopping) break
                sleepQuiet(50)
            }
        }
    }

    private fun socksConn(client: Socket) {
        var streamId = 0
        var handedOff = false
        try {
            client.tcpNoDelay = true
            val input = client.getInputStream()
            val output = client.getOutputStream()
            val greeting = readExact(input, 2)
            if (greeting[0] != 5.toByte()) return
            val methods = readExact(input, greeting[1].toInt() and 0xFF)
            if (methods.none { it == 0.toByte() }) {
                output.write(byteArrayOf(5, 0xFF.toByte())); output.flush()
                return
            }
            output.write(byteArrayOf(5, 0)); output.flush()
            val req = readExact(input, 4)
            if (req[0] != 5.toByte()) return
            if (req[1] != 1.toByte()) {
                output.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
                output.flush(); return
            }
            val host: String = when (req[3].toInt() and 0xFF) {
                1 -> readExact(input, 4)
                    .joinToString(".") { (it.toInt() and 0xFF).toString() }
                3 -> {
                    val len = readExact(input, 1)[0].toInt() and 0xFF
                    String(readExact(input, len), Charsets.UTF_8)
                }
                4 -> InetAddress.getByAddress(readExact(input, 16)).hostAddress
                else -> {
                    output.write(byteArrayOf(5, 8, 0, 1, 0, 0, 0, 0, 0, 0))
                    output.flush(); return
                }
            }
            val port = u16be(readExact(input, 2), 0)
            streamId = openStream(host, port, client)
            output.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            output.flush()
            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (n > 0) sendFrame(T_DATA, streamId, buf.copyOf(n))
            }
            try { sendFrame(T_CLOSE, streamId) } catch (_: Exception) {}
            try { client.shutdownOutput() } catch (_: Exception) {}
            handedOff = streams.containsKey(streamId)
            if (handedOff) {
                val id = streamId
                Thread({
                    sleepQuiet(30000); closeStream(id)
                }, "tirexnet-dns-stream-watchdog").apply {
                    isDaemon = true; start()
                }
            }
        } catch (_: Exception) {
            if (streamId != 0) {
                try { sendFrame(T_CLOSE, streamId) } catch (_: Exception) {}
                closeStream(streamId)
            }
        } finally {
            if (!handedOff) try { client.close() } catch (_: Exception) {}
        }
    }

    companion object {
        val DEFAULT_RESOLVERS: List<String> = listOf(
            "217.218.127.127", "217.218.155.155", "185.51.200.2", "178.22.122.100",
            "185.55.226.26", "5.202.100.100", "85.15.1.14", "2.188.21.20",
            "8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.4.4", "1.0.0.1"
        )
        val DEFAULT_QUERY_TYPES: List<String> =
            listOf("TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A")
        val DEFAULT_DOH: List<String> = listOf(
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query"
        )

        fun parseUri(uri: String): TirexNetDnsConfig {
            val trimmed = uri.trim()
            require(trimmed.startsWith("tirexnet://")) { "not a tirexnet config" }
            val body = trimmed.removePrefix("tirexnet://").substringBefore('#')
            val json = String(base64UrlDecode(body), Charsets.UTF_8)
            val root = JsonParser(json).parse() as? Map<*, *>
                ?: throw IllegalArgumentException("config is not a JSON object")
            require(root["tag"] == "tirexnet") { "bad config tag" }
            fun str(key: String, default: String = ""): String =
                (root[key] as? String) ?: default
            fun long(key: String, default: Long = 0): Long =
                (root[key] as? Number)?.toLong()
                    ?: (root[key] as? String)?.toLongOrNull() ?: default
            fun strList(key: String): List<String> =
                (root[key] as? List<*>)?.mapNotNull { it as? String }
                    ?: emptyList()
            val pubkey = base64UrlDecode(str("pubkey"))
            require(pubkey.size == 32) { "config pubkey must decode to 32 bytes" }
            val domain = str("domain").trim().trim('.').lowercase()
            require(domain.isNotEmpty() && !domain.contains(' ') &&
                !domain.contains("..")) { "config domain is invalid" }
            require(str("token").isNotEmpty()) { "config token is empty" }
            val doh = if (root.containsKey("doh")) strList("doh")
                .filter { it.startsWith("https://") } else DEFAULT_DOH
            return TirexNetDnsConfig(
                name = str("name"), domain = domain, pubkey = pubkey,
                token = str("token"),
                resolvers = strList("resolvers").ifEmpty { DEFAULT_RESOLVERS },
                queryTypes = strList("query_types")
                    .filter { QTYPES.containsKey(it.uppercase()) }
                    .ifEmpty { DEFAULT_QUERY_TYPES },
                mtu = long("mtu", 110).toInt().coerceIn(50, 220),
                dnsTcp = str("dns_tcp", "auto").ifEmpty { "auto" },
                mode = str("mode", "nin"),
                version = long("v", 1).toInt(),
                quota = long("quota"), expiry = long("expiry"),
                mtuMin = long("mtu_min", 70).toInt().coerceIn(50, 220),
                mtuMax = long("mtu_max", 180).toInt().coerceIn(50, 220),
                parallel = long("parallel", 2).toInt().coerceIn(1, 4),
                hedgeMs = long("hedge_ms", 350).toInt().coerceIn(50, 3000),
                fec = long("fec", 4).toInt().coerceIn(0, 16),
                keepaliveMs = long("keepalive_ms", 15000).coerceIn(2000, 120000),
                doh = doh
            )
        }

        fun toUri(config: TirexNetDnsConfig): String {
            fun q(s: String) = "\"" + jsonEscape(s) + "\""
            fun arr(items: List<String>) =
                items.joinToString(",", "[", "]") { q(it) }
            val json = "{" +
                "\"v\":${config.version},\"tag\":\"tirexnet\"," +
                "\"name\":${q(config.name)},\"domain\":${q(config.domain)}," +
                "\"pubkey\":${q(base64UrlEncode(config.pubkey))}," +
                "\"token\":${q(config.token)}," +
                "\"resolvers\":${arr(config.resolvers)}," +
                "\"query_types\":${arr(config.queryTypes)}," +
                "\"mtu\":${config.mtu},\"mtu_min\":${config.mtuMin}," +
                "\"mtu_max\":${config.mtuMax},\"parallel\":${config.parallel}," +
                "\"hedge_ms\":${config.hedgeMs},\"fec\":${config.fec}," +
                "\"keepalive_ms\":${config.keepaliveMs}," +
                "\"doh\":${arr(config.doh)}," +
                "\"dns_tcp\":${q(config.dnsTcp)}," +
                "\"mode\":${q(config.mode)},\"quota\":${config.quota}," +
                "\"expiry\":${config.expiry}}"
            return "tirexnet://" +
                base64UrlEncode(json.toByteArray(Charsets.UTF_8)) + "#tirexnet"
        }

        fun selfTest(): Boolean {
            fun check(name: String, actual: ByteArray, expectedHex: String) {
                if (!actual.contentEquals(hexDecode(expectedHex))) {
                    throw AssertionError(
                        "selfTest $name mismatch: ${hexEncode(actual)}")
                }
            }
            val alicePriv = hexDecode(
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            check("x25519-pub", x25519(alicePriv, BASEPOINT),
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
            check("x25519-shared", x25519(alicePriv, hexDecode(
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")),
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
            val key = ByteArray(32) { it.toByte() }
            val nonce = ByteArray(12) { it.toByte() }
            check("chacha20-poly1305-seal",
                chachaPolySeal(key, nonce,
                    "hello tirexnet".toByteArray(Charsets.UTF_8), AAD_FRAME),
                "e19e646c4637d129c5e6479dfd69511b219ab4034729320ca5400ba462e8")
            check("hkdf-hello",
                hkdfSha256(key, info = "hello".toByteArray(Charsets.UTF_8), n = 32),
                "32b6383e517864cc458610b4ca5aaca095b961f0834c23c2653b5c3112eb130a")
            if (labels(byteArrayOf(0, 1, 2, 3) +
                    "hello".toByteArray(Charsets.US_ASCII), "t.test")
                != "000g40r8clm6oro.t.test") {
                throw AssertionError("selfTest labels mismatch")
            }
            val roundTrip = unlabels(
                labels("TX1H".toByteArray(Charsets.US_ASCII) + key, "t.test"),
                "t.test")
            if (!roundTrip.contentEquals(
                    "TX1H".toByteArray(Charsets.US_ASCII) + key)) {
                throw AssertionError("selfTest labels round-trip mismatch")
            }
            val cfg = TirexNetDnsConfig(
                name = "alice", domain = "t.test", pubkey = key,
                token = "tx_abc", version = 2, parallel = 3, fec = 6)
            val parsed = parseUri(toUri(cfg))
            if (parsed.domain != "t.test" || parsed.token != "tx_abc" ||
                !parsed.pubkey.contentEquals(key) ||
                parsed.parallel != 3 || parsed.fec != 6) {
                throw AssertionError("selfTest URI round-trip mismatch")
            }
            // FEC: lose 1 of 4 wires, parity recovers it in order
            val a = Peer(ByteArray(32) { 65 }, ByteArray(32) { 66 }, 0, fecN = 4)
            val b = Peer(ByteArray(32) { 66 }, ByteArray(32) { 65 }, 1, fecN = 4)
            val wires = (0 until 4).map {
                a.make(T_DATA, 1, "m$it".toByteArray(Charsets.US_ASCII))
            }
            val parity = a.drainParity()
            if (parity.size != 1) throw AssertionError("selfTest fec parity")
            var out = listOf<Peer.Frame>()
            for (w in wires.drop(1)) out = out + b.receive(w)
            if (out.isNotEmpty()) throw AssertionError("selfTest fec early")
            out = out + b.receive(parity[0])
            if (out.map { String(it.payload, Charsets.US_ASCII) } !=
                listOf("m0", "m1", "m2", "m3") || b.fecRecovered != 1L) {
                throw AssertionError("selfTest fec recovery mismatch")
            }
            // ACK sentinel does not consume ordered sequence space
            val ack = b.ackOnly()
            val got = a.receive(ack)
            if (a.unackedCount() != 0 || got.isEmpty() || got[0].ftype != T_ACK) {
                throw AssertionError("selfTest ack sentinel mismatch")
            }
            return true
        }
    }
}

// ---------------------------------------------------------------------------
// Reliable ordered frame layer (mirrors engine.Peer v2)
// ---------------------------------------------------------------------------

private class Peer(
    private val keySend: ByteArray,
    private val keyRecv: ByteArray,
    private val dirSend: Int,
    private val fecN: Int = 4
) {
    class Frame(val ftype: Int, val stream: Int, val payload: ByteArray)
    private class Unacked(
        val wire: ByteArray, var sentAtMs: Long, var retries: Int,
        var fast: Boolean = false, var dupAcks: Int = 0
    )

    private val lock = Any()
    private var seq: Long = 0
    private var recvNext: Long = 0
    private var counter: Long = 0
    private val recvBuf = HashMap<Long, Frame>()
    private val unacked = HashMap<Long, Unacked>()
    private val group = mutableListOf<Pair<Long, ByteArray>>()
    private val parityOut = mutableListOf<ByteArray>()
    private val rawCache = HashMap<Long, ByteArray>()
    private var srttMs: Double = -1.0
    private var rttvarMs: Double = 0.0
    @Volatile var fecRecovered: Long = 0
        private set
    @Volatile var retransmitCount: Long = 0
        private set
    @Volatile var dupCount: Long = 0
        private set

    private fun nonce(dir: Int, ctr: Long): ByteArray {
        val n = ByteArray(12)
        n[0] = dir.toByte()
        for (i in 0 until 8) n[1 + i] = (ctr ushr (8 * i)).toByte()
        return n
    }

    private fun ackBits(): Int {
        var bits = 0
        for (i in 0 until 32) {
            if (recvBuf.containsKey(recvNext + i)) bits = bits or (1 shl i)
        }
        return bits
    }

    fun rtoMs(): Long =
        if (srttMs < 0) 1200
        else max(350L, min(4000L, (srttMs + 4 * rttvarMs).toLong()))

    fun unackedCount(): Int = synchronized(lock) { unacked.size }

    fun make(
        ftype: Int, stream: Int, payload: ByteArray,
        reliable: Boolean = true
    ): ByteArray {
        synchronized(lock) {
            val mySeq = if (reliable) {
                val s = seq; seq = (seq + 1) and 0xFFFFFFFFL; s
            } else 0xFFFFFFFFL
            counter++
            val ctr = counter
            val plain = ByteArrayOutputStream().apply {
                write(ftype); writeU16(stream); writeU32(mySeq)
                writeU32(recvNext)
                writeU32(ackBits().toLong() and 0xFFFFFFFFL)
                write(payload)
            }.toByteArray()
            val wire = ByteArrayOutputStream().apply {
                writeU32(ctr)
                write(chachaPolySeal(keySend, nonce(dirSend, ctr),
                    plain, AAD_FRAME))
            }.toByteArray()
            if (reliable) {
                unacked[mySeq] =
                    Unacked(wire, System.currentTimeMillis(), 0)
                if (fecN > 0) {
                    group.add(mySeq to wire)
                    if (group.size >= fecN) {
                        parityOut.add(parityWire(group)); group.clear()
                    }
                }
            }
            return wire
        }
    }

    private fun parityWire(g: List<Pair<Long, ByteArray>>): ByteArray {
        val m = g.maxOf { it.second.size }
        val acc = ByteArray(m)
        for ((_, w) in g) for (i in w.indices) {
            acc[i] = (acc[i].toInt() xor w[i].toInt()).toByte()
        }
        return ByteArrayOutputStream().apply {
            write(0xF0); writeU32(g[0].first); write(g.size)
            for ((_, w) in g) writeU16(w.size)
            write(acc)
        }.toByteArray()
    }

    fun drainParity(): List<ByteArray> = synchronized(lock) {
        val out = parityOut.toList(); parityOut.clear(); out
    }

    fun ackOnly(): ByteArray = make(T_ACK, 0, ByteArray(0), reliable = false)
    fun ping(): ByteArray = make(T_PING, 0, ByteArray(0), reliable = false)

    private fun ackLocked(ack: Long, ackBits: Long) {
        val now = System.currentTimeMillis()
        val done = unacked.keys.filter { s ->
            s < ack || (s in ack until ack + 32 &&
                ((ackBits ushr (s - ack).toInt()) and 1L) == 1L)
        }
        for (s in done) {
            val u = unacked.remove(s) ?: continue
            if (u.retries == 0) {
                val r = max(1L, now - u.sentAtMs).toDouble()
                if (srttMs < 0) { srttMs = r; rttvarMs = r / 2 } else {
                    rttvarMs = 0.75 * rttvarMs + 0.25 * abs(srttMs - r)
                    srttMs = 0.875 * srttMs + 0.125 * r
                }
            }
        }
        for ((s, u) in unacked) {
            if (s in ack until ack + 32 &&
                (ackBits ushr max(0L, s - ack + 1).toInt()) != 0L) {
                u.dupAcks++
                if (u.dupAcks >= 4 &&
                    now - u.sentAtMs > max(80L, (srttMs.coerceAtLeast(0.0) / 2).toLong())) {
                    u.fast = true
                }
            }
        }
    }

    fun receive(wire: ByteArray): List<Frame> {
        if (wire.isNotEmpty() && wire[0] == 0xF0.toByte()) {
            return receiveParity(wire)
        }
        if (wire.size < 4 + 16 + 15) throw IOException("short frame wire")
        val ctr = u32be(wire, 0)
        val plain = chachaPolyOpen(
            keyRecv, nonce(1 - dirSend, ctr),
            wire.copyOfRange(4, wire.size), AAD_FRAME)
        if (plain.size < 15) throw IOException("short frame")
        val ftype = plain[0].toInt() and 0xFF
        val stream = u16be(plain, 1)
        val frameSeq = u32be(plain, 3)
        val ack = u32be(plain, 7)
        val ackBits = u32be(plain, 11)
        val payload = plain.copyOfRange(15, plain.size)
        synchronized(lock) {
            ackLocked(ack, ackBits)
            if (frameSeq == 0xFFFFFFFFL) {
                return listOf(Frame(ftype, stream, payload))
            }
            if (frameSeq < recvNext || recvBuf.containsKey(frameSeq)) {
                dupCount++; return emptyList()
            }
            if (frameSeq - recvNext > 4096) return emptyList()
            recvBuf[frameSeq] = Frame(ftype, stream, payload)
            rawCache[frameSeq] = wire
            val out = mutableListOf<Frame>()
            while (true) {
                val next = recvBuf.remove(recvNext) ?: break
                out.add(next); recvNext++
            }
            rawCache.keys.removeAll { it < recvNext - 128 }
            return out
        }
    }

    private fun receiveParity(wire: ByteArray): List<Frame> {
        val recovered: ByteArray
        synchronized(lock) {
            try {
                if (wire.size < 6) return emptyList()
                val base = u32be(wire, 1)
                val count = wire[5].toInt() and 0xFF
                if (count < 2 || count > 16) return emptyList()
                val lens = (0 until count).map { u16be(wire, 6 + 2 * it) }
                val body = wire.copyOfRange(6 + 2 * count, wire.size)
                if (body.size < (lens.maxOrNull() ?: 0)) return emptyList()
                val missing = (0 until count).map { base + it }
                    .filter { it >= recvNext && !rawCache.containsKey(it) }
                val have = (0 until count).map { base + it }
                    .filter { rawCache.containsKey(it) }
                if (missing.size != 1 || have.size != count - 1) {
                    return emptyList()
                }
                val acc = body.copyOf(lens.max())
                for (s in have) {
                    val w = rawCache.getValue(s)
                    for (i in w.indices) {
                        acc[i] = (acc[i].toInt() xor w[i].toInt()).toByte()
                    }
                }
                recovered = acc.copyOf(lens[(missing[0] - base).toInt()])
                fecRecovered++
            } catch (_: Exception) {
                return emptyList()
            }
        }
        return try { receive(recovered) } catch (_: Exception) { emptyList() }
    }

    fun retransmits(cap: Int = 3): List<ByteArray> {
        val now = System.currentTimeMillis()
        val base = rtoMs()
        synchronized(lock) {
            val out = mutableListOf<ByteArray>()
            for (s in unacked.keys.sorted()) {
                val u = unacked.getValue(s)
                val backoff = base * Math.pow(1.5, min(u.retries, 4).toDouble())
                if ((u.fast || now - u.sentAtMs > backoff) && out.size < cap) {
                    u.sentAtMs = now; u.retries++; u.fast = false
                    u.dupAcks = 0; out.add(u.wire); retransmitCount++
                }
            }
            return out
        }
    }
}

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

private val QTYPES: Map<String, Int> = mapOf(
    "A" to 1, "CNAME" to 5, "NULL" to 10, "MX" to 15, "TXT" to 16,
    "AAAA" to 28, "SRV" to 33, "HTTPS" to 65
)
private const val T_HELLO = 1
private const val T_HACK = 2
private const val T_OPEN = 3
private const val T_DATA = 4
private const val T_CLOSE = 5
private const val T_PING = 6
private const val T_ACK = 7
private const val T_ERR = 8
private val AAD_FRAME: ByteArray = "tirexnet".toByteArray(Charsets.US_ASCII)
private val AAD_HELLO: ByteArray = "tirexnet-hello".toByteArray(Charsets.US_ASCII)
private val BASEPOINT: ByteArray = ByteArray(32).also { it[0] = 9 }

// ---------------------------------------------------------------------------
// Crypto: X25519 + HKDF-SHA256 + ChaCha20-Poly1305 (mirrors crypto.py)
// ---------------------------------------------------------------------------

private val X25519_P: BigInteger =
    BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
private val POLY_P: BigInteger =
    BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5))
private val POLY_R_MASK: BigInteger =
    BigInteger("0ffffffc0ffffffc0ffffffc0fffffff", 16)

private fun leToBigInt(bytes: ByteArray, off: Int = 0, len: Int = bytes.size): BigInteger {
    val be = ByteArray(len)
    for (i in 0 until len) be[i] = bytes[off + len - 1 - i]
    return BigInteger(1, be)
}

private fun bigIntToLe(value: BigInteger, len: Int): ByteArray {
    val be = value.toByteArray() // big-endian, may carry a sign byte
    val out = ByteArray(len)
    var i = 0
    while (i < len && i < be.size) {
        out[i] = be[be.size - 1 - i]
        i++
    }
    return out
}

/** RFC 7748 X25519. Returns 32 zero bytes for small-order inputs. */
private fun x25519(priv: ByteArray, pub: ByteArray): ByteArray {
    require(priv.size == 32 && pub.size == 32) { "X25519 keys must be 32 bytes" }
    val k = priv.copyOf()
    k[0] = (k[0].toInt() and 248).toByte()
    k[31] = ((k[31].toInt() and 127) or 64).toByte()
    val n = leToBigInt(k)
    val uBytes = pub.copyOf()
    uBytes[31] = (uBytes[31].toInt() and 127).toByte() // mask top bit
    val x1 = leToBigInt(uBytes)
    var x2 = BigInteger.ONE
    var z2 = BigInteger.ZERO
    var x3 = x1
    var z3 = BigInteger.ONE
    var swap = 0
    val a24 = BigInteger.valueOf(121665)
    for (t in 254 downTo 0) {
        val kt = if (n.testBit(t)) 1 else 0
        swap = swap xor kt
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        swap = kt
        val a = x2.add(z2).mod(X25519_P)
        val aa = a.multiply(a).mod(X25519_P)
        val b = x2.subtract(z2).mod(X25519_P)
        val bb = b.multiply(b).mod(X25519_P)
        val e = aa.subtract(bb).mod(X25519_P)
        val c = x3.add(z3).mod(X25519_P)
        val d = x3.subtract(z3).mod(X25519_P)
        val da = d.multiply(a).mod(X25519_P)
        val cb = c.multiply(b).mod(X25519_P)
        val daPlusCb = da.add(cb)
        val daMinusCb = da.subtract(cb)
        x3 = daPlusCb.multiply(daPlusCb).mod(X25519_P)
        z3 = x1.multiply(daMinusCb.multiply(daMinusCb)).mod(X25519_P)
        x2 = aa.multiply(bb).mod(X25519_P)
        z2 = e.multiply(aa.add(a24.multiply(e))).mod(X25519_P)
    }
    if (swap == 1) {
        val tmp = x2; x2 = x3; x3 = tmp
        val tmpZ = z2; z2 = z3; z3 = tmpZ
    }
    if (z2.signum() == 0) return ByteArray(32)
    val result = x2.multiply(z2.modInverse(X25519_P)).mod(X25519_P)
    return bigIntToLe(result, 32)
}

private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    return mac.doFinal(data)
}

/** RFC 5869 HKDF-SHA256 with the protocol's default salt. */
private fun hkdfSha256(
    ikm: ByteArray,
    salt: ByteArray = "tirexnet-dns-v1".toByteArray(Charsets.US_ASCII),
    info: ByteArray,
    n: Int
): ByteArray {
    val prk = hmacSha256(salt, ikm)
    val out = ByteArrayOutputStream()
    var t = ByteArray(0)
    var counter = 1
    while (out.size() < n) {
        val input = ByteArrayOutputStream().apply {
            write(t); write(info); write(counter)
        }.toByteArray()
        t = hmacSha256(prk, input)
        out.write(t)
        counter++
    }
    return out.toByteArray().copyOf(n)
}

private fun rotl32(v: Int, c: Int): Int = (v shl c) or (v ushr (32 - c))

private fun quarterRound(x: IntArray, a: Int, b: Int, c: Int, d: Int) {
    x[a] += x[b]; x[d] = rotl32(x[d] xor x[a], 16)
    x[c] += x[d]; x[b] = rotl32(x[b] xor x[c], 12)
    x[a] += x[b]; x[d] = rotl32(x[d] xor x[a], 8)
    x[c] += x[d]; x[b] = rotl32(x[b] xor x[c], 7)
}

private fun leInt(bytes: ByteArray, off: Int): Int =
    (bytes[off].toInt() and 0xFF) or
        ((bytes[off + 1].toInt() and 0xFF) shl 8) or
        ((bytes[off + 2].toInt() and 0xFF) shl 16) or
        ((bytes[off + 3].toInt() and 0xFF) shl 24)

private fun chachaBlock(key: ByteArray, nonce: ByteArray, counter: Int): ByteArray {
    val state = IntArray(16)
    state[0] = 0x61707865
    state[1] = 0x3320646e
    state[2] = 0x79622d32
    state[3] = 0x6b206574
    for (i in 0 until 8) state[4 + i] = leInt(key, i * 4)
    state[12] = counter
    for (i in 0 until 3) state[13 + i] = leInt(nonce, i * 4)
    val w = state.copyOf()
    repeat(10) {
        quarterRound(w, 0, 4, 8, 12); quarterRound(w, 1, 5, 9, 13)
        quarterRound(w, 2, 6, 10, 14); quarterRound(w, 3, 7, 11, 15)
        quarterRound(w, 0, 5, 10, 15); quarterRound(w, 1, 6, 11, 12)
        quarterRound(w, 2, 7, 8, 13); quarterRound(w, 3, 4, 9, 14)
    }
    val out = ByteArray(64)
    for (i in 0 until 16) {
        val v = w[i] + state[i]
        out[i * 4] = v.toByte()
        out[i * 4 + 1] = (v ushr 8).toByte()
        out[i * 4 + 2] = (v ushr 16).toByte()
        out[i * 4 + 3] = (v ushr 24).toByte()
    }
    return out
}

private fun chachaXor(
    key: ByteArray, nonce: ByteArray, data: ByteArray, counterStart: Int = 1
): ByteArray {
    val out = ByteArray(data.size)
    var counter = counterStart
    var off = 0
    while (off < data.size) {
        val ks = chachaBlock(key, nonce, counter)
        counter++
        val take = min(64, data.size - off)
        for (i in 0 until take) {
            out[off + i] = (data[off + i].toInt() xor ks[i].toInt()).toByte()
        }
        off += take
    }
    return out
}

private fun poly1305(msg: ByteArray, key: ByteArray): ByteArray {
    val r = leToBigInt(key, 0, 16).and(POLY_R_MASK)
    val s = leToBigInt(key, 16, 16)
    var acc = BigInteger.ZERO
    var off = 0
    while (off < msg.size) {
        val len = min(16, msg.size - off)
        val block = leToBigInt(msg, off, len)
            .add(BigInteger.ONE.shiftLeft(8 * len))
        acc = acc.add(block).multiply(r).mod(POLY_P)
        off += len
    }
    val tag = acc.add(s).mod(BigInteger.ONE.shiftLeft(128))
    return bigIntToLe(tag, 16)
}

private fun polyMacData(aad: ByteArray, ct: ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(aad)
    if (aad.size % 16 != 0) out.write(ByteArray(16 - aad.size % 16))
    out.write(ct)
    if (ct.size % 16 != 0) out.write(ByteArray(16 - ct.size % 16))
    for (i in 0 until 8) out.write((aad.size.toLong() ushr (8 * i)).toInt() and 0xFF)
    for (i in 0 until 8) out.write((ct.size.toLong() ushr (8 * i)).toInt() and 0xFF)
    return out.toByteArray()
}

/** RFC 8439 AEAD seal: returns ciphertext || 16-byte tag. */
private fun chachaPolySeal(
    key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray
): ByteArray {
    val otk = chachaBlock(key, nonce, 0).copyOf(32)
    val ct = chachaXor(key, nonce, plain)
    val tag = poly1305(polyMacData(aad, ct), otk)
    return ct + tag
}

/** RFC 8439 AEAD open. Throws IOException on authentication failure. */
private fun chachaPolyOpen(
    key: ByteArray, nonce: ByteArray, data: ByteArray, aad: ByteArray
): ByteArray {
    if (data.size < 16) throw IOException("sealed data too short")
    val ct = data.copyOfRange(0, data.size - 16)
    val tag = data.copyOfRange(data.size - 16, data.size)
    val otk = chachaBlock(key, nonce, 0).copyOf(32)
    val expected = poly1305(polyMacData(aad, ct), otk)
    if (!MessageDigest.isEqual(tag, expected)) {
        throw IOException("ChaCha20-Poly1305 authentication failed")
    }
    return chachaXor(key, nonce, ct)
}

// ---------------------------------------------------------------------------
// DNS wire + base32hex labels (mirrors engine.py)
// ---------------------------------------------------------------------------

private const val B32_ALPHABET = "0123456789abcdefghijklmnopqrstuv"

private fun b32Encode(data: ByteArray): String {
    val sb = StringBuilder()
    var bits = 0
    var value = 0
    for (b in data) {
        value = (value shl 8) or (b.toInt() and 0xFF)
        bits += 8
        while (bits >= 5) {
            bits -= 5
            sb.append(B32_ALPHABET[(value ushr bits) and 31])
        }
        value = if (bits == 0) 0 else value and ((1 shl bits) - 1)
    }
    if (bits > 0) sb.append(B32_ALPHABET[(value shl (5 - bits)) and 31])
    return sb.toString()
}

private fun b32Decode(s: String): ByteArray {
    val out = ByteArrayOutputStream()
    var bits = 0
    var value = 0
    for (ch in s.lowercase()) {
        val idx = B32_ALPHABET.indexOf(ch)
        if (idx < 0) continue // reference decoder skips non-alphabet chars
        value = (value shl 5) or idx
        bits += 5
        if (bits >= 8) {
            bits -= 8
            out.write((value ushr bits) and 0xFF)
            value = if (bits == 0) 0 else value and ((1 shl bits) - 1)
        }
    }
    return out.toByteArray()
}

/** Upstream payload -> "<base32hex labels>.<domain>", labels <= 50 chars. */
private fun labels(data: ByteArray, domain: String): String {
    val enc = b32Encode(data)
    val parts = if (enc.isEmpty()) listOf("x") else enc.chunked(50)
    return (parts + domain.trim('.')).joinToString(".")
}

private fun unlabels(name: String, domain: String): ByteArray {
    var n = name.trimEnd('.')
    val dom = domain.trim('.')
    when {
        n.lowercase().endsWith("." + dom.lowercase()) ->
            n = n.substring(0, n.length - dom.length - 1)
        n.equals(dom, ignoreCase = true) -> return ByteArray(0)
    }
    return b32Decode(n.replace(".", ""))
}

private fun ByteArrayOutputStream.writeU16(v: Int) {
    write((v ushr 8) and 0xFF)
    write(v and 0xFF)
}

private fun ByteArrayOutputStream.writeU32(v: Long) {
    write(((v ushr 24) and 0xFF).toInt())
    write(((v ushr 16) and 0xFF).toInt())
    write(((v ushr 8) and 0xFF).toInt())
    write((v and 0xFF).toInt())
}

private fun u16be(bytes: ByteArray, off: Int): Int =
    ((bytes[off].toInt() and 0xFF) shl 8) or (bytes[off + 1].toInt() and 0xFF)

private fun u32be(bytes: ByteArray, off: Int): Long =
    ((bytes[off].toLong() and 0xFF) shl 24) or
        ((bytes[off + 1].toLong() and 0xFF) shl 16) or
        ((bytes[off + 2].toLong() and 0xFF) shl 8) or
        (bytes[off + 3].toLong() and 0xFF)

/** RD query with EDNS0 OPT advertising a 1232-byte UDP payload. */
private fun dnsQuery(name: String, qtype: Int, txid: Int): ByteArray {
    val out = ByteArrayOutputStream()
    out.writeU16(txid)
    out.writeU16(0x0100) // RD
    out.writeU16(1)      // QDCOUNT
    out.writeU16(0)      // ANCOUNT
    out.writeU16(0)      // NSCOUNT
    out.writeU16(1)      // ARCOUNT (OPT)
    for (part in name.split('.')) {
        val bytes = part.toByteArray(Charsets.US_ASCII)
        out.write(bytes.size)
        out.write(bytes)
    }
    out.write(0)
    out.writeU16(qtype)
    out.writeU16(1) // IN
    out.write(0)    // OPT root name
    out.writeU16(41)
    out.writeU16(1232)
    out.writeU32(0) // TTL
    out.writeU16(0) // RDLEN
    return out.toByteArray()
}

private class DnsAnswer(
    val name: String,
    val type: Int,
    val rdata: ByteArray,
    val rdataOffset: Int // offset of rdata inside the full message
)

private fun readDnsName(msg: ByteArray, start: Int): Pair<String, Int> {
    val labels = mutableListOf<String>()
    var off = start
    var end = -1
    var jumps = 0
    while (true) {
        if (off >= msg.size) throw IOException("dns name out of bounds")
        val len = msg[off].toInt() and 0xFF
        when {
            len == 0 -> {
                off++
                break
            }
            len and 0xC0 == 0xC0 -> {
                if (off + 1 >= msg.size) throw IOException("dns pointer out of bounds")
                val ptr = u16be(msg, off) and 0x3FFF
                if (end < 0) end = off + 2
                off = ptr
                if (++jumps > 16) throw IOException("dns pointer loop")
            }
            else -> {
                if (off + 1 + len > msg.size) throw IOException("dns label out of bounds")
                labels.add(String(msg, off + 1, len, Charsets.US_ASCII))
                off += 1 + len
            }
        }
    }
    return Pair(labels.joinToString("."), if (end >= 0) end else off)
}

/**
 * Decode downstream bytes from a DNS response, per answer record type.
 * Mirrors engine.decode_answers(), including A/AAAA zero padding (the
 * length-prefixed frame parser in the pump skips the trailing pad).
 */
private fun decodeAnswers(msg: ByteArray): ByteArray {
    if (msg.size < 12) throw IOException("short dns message")
    val qd = u16be(msg, 4)
    val an = u16be(msg, 6)
    val ns = u16be(msg, 8)
    val ar = u16be(msg, 10)
    var off = 12
    repeat(qd) {
        val (_, next) = readDnsName(msg, off)
        off = next + 4
        if (off > msg.size) throw IOException("dns question out of bounds")
    }
    val answers = mutableListOf<DnsAnswer>()
    repeat(an + ns + ar) {
        if (off >= msg.size) return@repeat // truncated: stop, like reference break
        val (name, next) = readDnsName(msg, off)
        off = next
        if (off + 10 > msg.size) { off = msg.size; return@repeat }
        val type = u16be(msg, off)
        val rdlen = u16be(msg, off + 8)
        off += 10
        if (off + rdlen > msg.size) { off = msg.size; return@repeat }
        answers.add(DnsAnswer(name, type, msg.copyOfRange(off, off + rdlen), off))
        off += rdlen
    }

    val out = ByteArrayOutputStream()
    for (ans in answers) {
        when (ans.type) {
            16 -> { // TXT: concatenated character-strings of base32hex
                val text = StringBuilder()
                var i = 0
                while (i < ans.rdata.size) {
                    val len = ans.rdata[i].toInt() and 0xFF
                    val take = min(len, ans.rdata.size - i - 1)
                    if (take > 0) {
                        text.append(String(ans.rdata, i + 1, take, Charsets.US_ASCII))
                    }
                    i += 1 + len
                }
                out.write(b32Decode(text.toString()))
            }
            1, 28 -> out.write(ans.rdata) // A / AAAA raw bytes
            5, 15, 33 -> { // CNAME / MX / SRV: base32hex labels
                val start = ans.rdataOffset + when (ans.type) {
                    15 -> 2
                    33 -> 6
                    else -> 0
                }
                val (target, _) = readDnsName(msg, start)
                out.write(unlabels(target, "tirexnet.invalid"))
            }
            65 -> { // HTTPS: priority2 + root1 + key2 + len2 + data
                if (ans.rdata.size > 7) {
                    out.write(ans.rdata, 7, ans.rdata.size - 7)
                }
            }
            else -> { /* OPT and anything else: ignore */ }
        }
    }
    return out.toByteArray()
}

// ---------------------------------------------------------------------------
// Small helpers: base64url, hex, exact reads, JSON
// ---------------------------------------------------------------------------

private fun ByteArray.startsWithAscii(prefix: String): Boolean {
    if (size < prefix.length) return false
    for (i in prefix.indices) {
        if (this[i] != prefix[i].code.toByte()) return false
    }
    return true
}

private fun readExact(input: InputStream, n: Int): ByteArray {
    val buf = ByteArray(n)
    var off = 0
    while (off < n) {
        val read = input.read(buf, off, n - off)
        if (read < 0) throw EOFException("unexpected EOF ($off/$n bytes)")
        off += read
    }
    return buf
}

private const val B64_ALPHABET =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

private fun base64UrlEncode(data: ByteArray): String {
    val sb = StringBuilder()
    var i = 0
    while (i + 3 <= data.size) {
        val v = ((data[i].toInt() and 0xFF) shl 16) or
            ((data[i + 1].toInt() and 0xFF) shl 8) or
            (data[i + 2].toInt() and 0xFF)
        sb.append(B64_ALPHABET[(v ushr 18) and 63])
        sb.append(B64_ALPHABET[(v ushr 12) and 63])
        sb.append(B64_ALPHABET[(v ushr 6) and 63])
        sb.append(B64_ALPHABET[v and 63])
        i += 3
    }
    when (data.size - i) {
        1 -> {
            val v = (data[i].toInt() and 0xFF) shl 16
            sb.append(B64_ALPHABET[(v ushr 18) and 63])
            sb.append(B64_ALPHABET[(v ushr 12) and 63])
        }
        2 -> {
            val v = ((data[i].toInt() and 0xFF) shl 16) or
                ((data[i + 1].toInt() and 0xFF) shl 8)
            sb.append(B64_ALPHABET[(v ushr 18) and 63])
            sb.append(B64_ALPHABET[(v ushr 12) and 63])
            sb.append(B64_ALPHABET[(v ushr 6) and 63])
        }
    }
    return sb.toString()
}

private fun base64UrlDecode(s: String): ByteArray {
    val out = ByteArrayOutputStream()
    var value = 0
    var bits = 0
    for (ch in s) {
        if (ch == '=' || ch.isWhitespace()) continue
        val idx = when (ch) {
            '+' -> 62
            '/' -> 63
            else -> B64_ALPHABET.indexOf(ch)
        }
        require(idx >= 0) { "invalid base64 character: $ch" }
        value = (value shl 6) or idx
        bits += 6
        if (bits >= 8) {
            bits -= 8
            out.write((value ushr bits) and 0xFF)
            value = if (bits == 0) 0 else value and ((1 shl bits) - 1)
        }
    }
    return out.toByteArray()
}

private fun hexDecode(s: String): ByteArray {
    val clean = s.trim()
    require(clean.length % 2 == 0) { "odd-length hex string" }
    val out = ByteArray(clean.length / 2)
    for (i in out.indices) {
        val hi = Character.digit(clean[i * 2], 16)
        val lo = Character.digit(clean[i * 2 + 1], 16)
        require(hi >= 0 && lo >= 0) { "invalid hex string" }
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}

private fun hexEncode(data: ByteArray): String {
    val digits = "0123456789abcdef"
    val sb = StringBuilder(data.size * 2)
    for (b in data) {
        sb.append(digits[(b.toInt() ushr 4) and 0xF])
        sb.append(digits[b.toInt() and 0xF])
    }
    return sb.toString()
}

private fun jsonEscape(s: String): String {
    val sb = StringBuilder()
    for (ch in s) {
        when (ch) {
            '"' -> sb.append("\\\"")
            '\\' -> sb.append("\\\\")
            '\n' -> sb.append("\\n")
            '\r' -> sb.append("\\r")
            '\t' -> sb.append("\\t")
            else -> {
                if (ch.code < 0x20) sb.append("\\u%04x".format(ch.code))
                else sb.append(ch)
            }
        }
    }
    return sb.toString()
}

/**
 * Minimal JSON parser (objects, arrays, strings, numbers, bool, null) so the
 * engine needs neither org.json nor a serialization library. Numbers without
 * '.'/'e' parse as Long, others as Double.
 */
private class JsonParser(private val text: String) {
    private var pos = 0

    fun parse(): Any? {
        val value = parseValue()
        skipWs()
        require(pos == text.length) { "trailing characters in JSON" }
        return value
    }

    private fun skipWs() {
        while (pos < text.length && text[pos].isWhitespace()) pos++
    }

    private fun peek(): Char {
        skipWs()
        require(pos < text.length) { "unexpected end of JSON" }
        return text[pos]
    }

    private fun parseValue(): Any? = when (peek()) {
        '{' -> parseObject()
        '[' -> parseArray()
        '"' -> parseString()
        't' -> { expect("true"); true }
        'f' -> { expect("false"); false }
        'n' -> { expect("null"); null }
        else -> parseNumber()
    }

    private fun expect(literal: String) {
        require(text.startsWith(literal, pos)) { "invalid JSON literal" }
        pos += literal.length
    }

    private fun parseObject(): Map<String, Any?> {
        val map = LinkedHashMap<String, Any?>()
        pos++ // {
        if (peek() == '}') { pos++; return map }
        while (true) {
            val key = parseString()
            require(peek() == ':') { "expected ':' in JSON object" }
            pos++
            map[key] = parseValue()
            when (peek()) {
                ',' -> pos++
                '}' -> { pos++; return map }
                else -> throw IllegalArgumentException("expected ',' or '}' in JSON object")
            }
        }
    }

    private fun parseArray(): List<Any?> {
        val list = mutableListOf<Any?>()
        pos++ // [
        if (peek() == ']') { pos++; return list }
        while (true) {
            list.add(parseValue())
            when (peek()) {
                ',' -> pos++
                ']' -> { pos++; return list }
                else -> throw IllegalArgumentException("expected ',' or ']' in JSON array")
            }
        }
    }

    private fun parseString(): String {
        require(peek() == '"') { "expected JSON string" }
        pos++
        val sb = StringBuilder()
        while (pos < text.length) {
            val ch = text[pos++]
            when (ch) {
                '"' -> return sb.toString()
                '\\' -> {
                    require(pos < text.length) { "unterminated JSON escape" }
                    when (val esc = text[pos++]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            require(pos + 4 <= text.length) { "bad \\u escape" }
                            sb.append(text.substring(pos, pos + 4).toInt(16).toChar())
                            pos += 4
                        }
                        else -> throw IllegalArgumentException("bad JSON escape: $esc")
                    }
                }
                else -> sb.append(ch)
            }
        }
        throw IllegalArgumentException("unterminated JSON string")
    }

    private fun parseNumber(): Number {
        val start = pos
        while (pos < text.length && text[pos] in "-+0123456789.eE") pos++
        require(pos > start) { "invalid JSON value" }
        val raw = text.substring(start, pos)
        return raw.toLongOrNull() ?: raw.toDoubleOrNull()
            ?: throw IllegalArgumentException("invalid JSON number: $raw")
    }
}
