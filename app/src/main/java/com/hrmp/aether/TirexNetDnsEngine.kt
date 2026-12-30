// TirexNetDnsEngine.kt - TIREXNET DNS tunnel client engine (Android / Kotlin).
//
// Self-contained single file: no external dependencies, only java.* + the Kotlin
// standard library. Implements the client side of the protocol defined by the
// Python reference in tirexnet_dns/{crypto,engine,client,server}.py:
//
//   config     tirexnet://<base64url(JSON)>#tirexnet   (tag must be "tirexnet")
//   handshake  TX1H + ephPub32 + seal(helloKey, token)  --TXT query-->
//              TX1A + ephPub32 + seal(helloKey, {sid,quota,used,expiry})
//              helloKey = HKDF-SHA256(X25519(ephPriv, serverPub), info="hello")
//              session keys = HKDF-SHA256(X25519(ephPriv, serverEphPub),
//                              info="session-" + token[0..8), n=64)
//                              client sends with keys[0..32), dir 0
//                              client receives with keys[32..64), dir 1
//   crypto     X25519 (RFC 7748), HKDF-SHA256 (RFC 5869, salt "tirexnet-dns-v1"),
//              ChaCha20-Poly1305 (RFC 8439), wire = ctr32BE || seal(...)
//              nonce = dirByte || ctr64LE || 000000, AAD = "tirexnet"
//   frames     [type u8][stream u16BE][seq u32BE][ack u32BE][ackBits u32BE][payload]
//              types: 1 HELLO 2 HACK 3 OPEN 4 DATA 5 CLOSE 6 PING 7 ACK 8 ERR
//              reliable ordered delivery, retransmit after RTO, 0xF0 FEC parity
//              frames are ignored on receipt (same as the reference Peer).
//   transport  upstream bytes -> base32hex (0-9a-v, no padding) in <=50-char
//              labels under the config domain; downstream bytes decoded from
//              TXT / AAAA / HTTPS / CNAME / MX / SRV / A answers, qtype rotated
//              per query in config order. Queries go to the best-scored
//              resolvers (top 4, sequential fallback), UDP first then TCP/53
//              unless dns_tcp says otherwise. EDNS0 with 1232-byte UDP size.
//   payload    upstream query payload = sid4 || {len u16BE || wire}*  (<= mtu)
//              downstream answer payload = {len u16BE || wire}*
//   local      SOCKS5 (no-auth, CONNECT, IPv4/domain/IPv6) on 127.0.0.1:1080.
//
// Android notes:
//   * minSdk 21 is safe (everything used here is far older) with Kotlin 1.5+.
//     java.util.Base64
//     (API 26+) and android.util.Base64 are deliberately NOT used; base64url
//     and the small JSON parser are implemented in this file, so the engine
//     also compiles/runs on a plain JVM for tests.
//   * Needs <uses-permission android:name="android.permission.INTERNET"/>.
//   * connect()/startSocks() block on network I/O: call them off the main
//     thread, or use startAsync().
//   * If the engine runs inside a VpnService, set protectSocket /
//     protectDatagramSocket to { vpnService.protect(it) } BEFORE starting,
//     otherwise the resolver queries loop back into the TUN interface.
//   * X25519/Poly1305 use BigInteger: correct but not constant-time. The
//     ephemeral key is per-session; treat this as obfuscation-grade timing
//     resistance, not a side-channel-hardened implementation.
//
// Usage:
//   val engine = TirexNetDnsEngine(uri)          // uri starts with tirexnet://
//   engine.startSocks(1080)                      // handshake + SOCKS5 listener
//   // ... point the VPN/proxy core at SOCKS5 127.0.0.1:1080 ...
//   engine.stop()
//
// Deliberate fixes vs. the Python client (wire-compatible):
//   * DATA chunking: the reference splits at mtu-30, which produces a packed
//     payload of mtu+11 and can never be sent; here chunks are mtu-41 so a
//     full chunk always fits one query. A single oversized wire (e.g. OPEN
//     with a long hostname) is still sent alone if the qname fits 240 chars.
//   * SOCKS5 greeting/request and TCP/53 messages are read exactly (the
//     reference assumes one recv() returns the whole header).
//   * DNS txid is verified; an explicit TX1Eunknown-session answer triggers
//     a fresh handshake instead of polling a dead session forever.

package tirexnet.dns

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.max
import kotlin.math.min

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/** Parsed tirexnet:// configuration. Field names mirror panel.cfg_for(). */
class TirexNetDnsConfig(
    val name: String = "",
    val domain: String,
    /** 32-byte X25519 server public key (pinned by the config). */
    val pubkey: ByteArray,
    val token: String,
    val resolvers: List<String> = TirexNetDnsEngine.DEFAULT_RESOLVERS,
    val queryTypes: List<String> = TirexNetDnsEngine.DEFAULT_QUERY_TYPES,
    val mtu: Int = 110,
    /** "auto" | "on" (UDP then TCP) | "only" (TCP) | "off" (UDP only). */
    val dnsTcp: String = "auto",
    val mode: String = "nin",
    val version: Int = 1,
    val quota: Long = 0,
    val expiry: Long = 0
)

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

class TirexNetDnsEngine(private val config: TirexNetDnsConfig) : Closeable {

    /** Convenience constructor taking a tirexnet:// URI directly. */
    constructor(uri: String) : this(parseUri(uri))

    data class SessionInfo(
        val sidHex: String,
        val quota: Long,
        val used: Long,
        val expiry: Long
    )

    data class ScanResult(
        val resolver: String,
        val ok: Boolean,
        val rttMs: Long,
        val note: String
    )

    /** Optional log sink; called from engine threads. */
    @Volatile var onLog: ((String) -> Unit)? = null

    /**
     * VpnService.protect() hooks. Set before connect()/startSocks() when the
     * engine runs inside a VPN, so resolver traffic bypasses the TUN device.
     * Return value is ignored except for a log line on false.
     */
    @Volatile var protectSocket: ((Socket) -> Boolean)? = null
    @Volatile var protectDatagramSocket: ((DatagramSocket) -> Boolean)? = null

    val bytesUp = AtomicLong(0)
    val bytesDown = AtomicLong(0)
    val queries = AtomicLong(0)

    @Volatile var sessionInfo: SessionInfo? = null
        private set

    val isConnected: Boolean get() = peer != null && alive

    private val random = SecureRandom()
    private val resolvers: List<Resolver> =
        config.resolvers.filter { it.isNotBlank() }.map { Resolver(it.trim()) }
            .ifEmpty { DEFAULT_RESOLVERS.map { Resolver(it) } }
    private val qtypeCodes: List<Int> =
        config.queryTypes.mapNotNull { QTYPES[it.trim().uppercase()] }
            .ifEmpty { DEFAULT_QUERY_TYPES.mapNotNull { QTYPES[it] } }

    // Largest upstream payload (sid + length-prefixed wires) that both honours
    // the configured mtu and keeps the base32hex qname within 240 chars.
    private val packLimit: Int = run {
        val chars = 240 - config.domain.length - 1
        val byQname = max(50, chars * 5 / 8 - 2)
        min(max(50, config.mtu), byQname)
    }
    // DATA payload per frame so that sid4 + len2 + ctr4 + header15 + data +
    // tag16 <= packLimit.
    private val dataChunk: Int = max(16, packLimit - 41)

    private val stateLock = Any()
    @Volatile private var peer: Peer? = null
    @Volatile private var sid: ByteArray? = null
    private val outQueue = mutableListOf<ByteArray>() // guarded by stateLock
    private var nextStreamId = 1                       // guarded by stateLock
    @Volatile private var qi = 0                       // qtype rotation index
    @Volatile private var handshakeAttempt = 0         // handshake qtype fallback

    private val streams = ConcurrentHashMap<Int, Socket>()
    private val activeSockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    private val activeDatagrams: MutableSet<DatagramSocket> =
        Collections.newSetFromMap(ConcurrentHashMap<DatagramSocket, Boolean>())

    @Volatile private var alive = false
    @Volatile private var stopping = false
    private var pumpThread: Thread? = null
    private var socksServer: ServerSocket? = null
    private var acceptThread: Thread? = null

    init {
        require(config.domain.isNotBlank()) { "config domain is empty" }
        require(config.token.isNotEmpty()) { "config token is empty" }
        require(config.pubkey.size == 32) { "config pubkey must be 32 bytes" }
        require(qtypeCodes.isNotEmpty()) { "no usable query_types in config" }
    }

    private fun log(msg: String) {
        try { onLog?.invoke(msg) } catch (_: Exception) { /* never break engine */ }
    }

    // -- lifecycle -----------------------------------------------------------

    /**
     * Perform the TX1H/TX1A handshake and start the poll pump.
     * Blocking network I/O; returns the session info from the server.
     */
    @Synchronized
    fun connect(): SessionInfo {
        sessionInfo?.let { if (isConnected) return it }
        stopping = false
        var info: SessionInfo? = null
        var lastError: Exception? = null
        for (attempt in 0 until 10) {
            try {
                info = handshake()
                break
            } catch (e: Exception) {
                if (e.message?.contains("server rejected") == true) throw e
                lastError = e
            }
        }
        val infoResult = info ?: throw (lastError ?: IOException("handshake failed"))
        alive = true
        if (pumpThread?.isAlive != true) {
            pumpThread = Thread({ pumpLoop() }, "tirexnet-dns-pump").apply {
                isDaemon = true
                start()
            }
        }
        return infoResult
    }

    /**
     * Handshake (if needed) + start the local SOCKS5 listener.
     * Blocking only for the handshake; the listener runs on its own thread.
     * Returns the bound port. Call off the Android main thread.
     */
    @Synchronized
    fun startSocks(port: Int = 1080, host: String = "127.0.0.1"): Int {
        if (!isConnected) connect()
        socksServer?.let { if (!it.isClosed) return it.localPort }
        val server = ServerSocket()
        server.reuseAddress = true
        server.bind(InetSocketAddress(host, port))
        socksServer = server
        acceptThread = Thread({ acceptLoop(server) }, "tirexnet-dns-socks").apply {
            isDaemon = true
            start()
        }
        log("TIREXNET DNS SOCKS5 $host:${server.localPort}")
        return server.localPort
    }

    /** Non-blocking startSocks() for UI threads. */
    fun startAsync(
        port: Int = 1080,
        host: String = "127.0.0.1",
        onReady: ((Int) -> Unit)? = null,
        onError: ((Exception) -> Unit)? = null
    ): Thread {
        val t = Thread({
            try {
                val bound = startSocks(port, host)
                onReady?.invoke(bound)
            } catch (e: Exception) {
                log("start failed: ${e.message}")
                onError?.invoke(e)
            }
        }, "tirexnet-dns-start")
        t.isDaemon = true
        t.start()
        return t
    }

    /** Stop pump, SOCKS5 listener and all streams. Safe to call twice. */
    fun stop() {
        stopping = true
        alive = false
        try { socksServer?.close() } catch (_: Exception) {}
        socksServer = null
        for (s in streams.values) try { s.close() } catch (_: Exception) {}
        streams.clear()
        for (s in activeSockets) try { s.close() } catch (_: Exception) {}
        for (d in activeDatagrams) try { d.close() } catch (_: Exception) {}
        synchronized(stateLock) {
            peer = null
            sid = null
            outQueue.clear()
        }
        sessionInfo = null
        val pump = pumpThread
        if (pump != null && pump !== Thread.currentThread()) {
            pump.interrupt()
            try { pump.join(2000) } catch (_: InterruptedException) {}
        }
        pumpThread = null
        acceptThread = null
    }

    override fun close() = stop()

    // -- handshake -----------------------------------------------------------

    private fun handshake(): SessionInfo {
        val priv = ByteArray(32).also { random.nextBytes(it) }
        try {
            val pub = x25519(priv, BASEPOINT)
            val shared = x25519(priv, config.pubkey)
            if (shared.all { it == 0.toByte() }) {
                throw IOException("bad server pubkey (all-zero X25519 output)")
            }
            val helloKey = hkdfSha256(shared, info = "hello".toByteArray(Charsets.UTF_8), n = 32)
            val wire = ByteArrayOutputStream().apply {
                write("TX1H".toByteArray(Charsets.US_ASCII))
                write(pub)
                write(chachaPolySeal(helloKey, ByteArray(12),
                    config.token.toByteArray(Charsets.UTF_8), AAD_HELLO))
            }.toByteArray()

            val handshakeQtypes = listOf(
                "TXT", "HTTPS", "AAAA", "TXT", "HTTPS", "CNAME", "MX", "SRV", "A", "TXT")
            val handshakeQtype = handshakeQtypes[handshakeAttempt % handshakeQtypes.size]
            handshakeAttempt++
            val down = exchange(
                wire, QTYPES.getValue(handshakeQtype),
                maxResolvers = resolvers.size, retrySame = true
            ) {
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
                chachaPolyOpen(helloKey, replyNonce, down.copyOfRange(36, down.size), AAD_HELLO),
                Charsets.UTF_8
            )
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
            val keys = hkdfSha256(sessionShared, info = sessionInfoBytes, n = 64)
            val newPeer = Peer(keys.copyOfRange(0, 32), keys.copyOfRange(32, 64), dirSend = 0)
            keys.fill(0)

            val result = SessionInfo(
                sidHex = sidHex,
                quota = (info["quota"] as? Number)?.toLong() ?: 0,
                used = (info["used"] as? Number)?.toLong() ?: 0,
                expiry = (info["expiry"] as? Number)?.toLong() ?: 0
            )
            synchronized(stateLock) {
                peer = newPeer
                sid = newSid
                outQueue.clear()
            }
            sessionInfo = result
            log("handshake ok sid=$sidHex quota=${result.quota} used=${result.used}")
            return result
        } finally {
            priv.fill(0)
        }
    }

    /** Fresh handshake after the server forgot our session. Streams are dead. */
    private fun reconnect() {
        log("session unknown to server, re-handshaking")
        for (s in streams.values) try { s.close() } catch (_: Exception) {}
        streams.clear()
        synchronized(stateLock) { outQueue.clear() }
        try {
            handshake()
        } catch (e: Exception) {
            // Keep the old (dead) peer: the next poll will get
            // TX1Eunknown-session again and retry the handshake.
            log("re-handshake failed: ${e.message}")
            sleepQuiet(1000)
        }
    }

    // -- DNS exchange (multipath resolvers, UDP -> TCP/53) -------------------

    /**
     * Send one upstream payload as a DNS query and return the decoded
     * downstream payload. Rotates qtype (unless forced), tries the four
     * best-scored resolvers in order, UDP then TCP/53 per dns_tcp mode.
     */
    private fun exchange(
        wire: ByteArray,
        forcedQtype: Int? = null,
        maxResolvers: Int = 4,
        retrySame: Boolean = false,
        accept: ((ByteArray) -> Boolean)? = null
    ): ByteArray {
        val qtype = forcedQtype ?: qtypeCodes[qi % qtypeCodes.size]
        qi++
        val name = labels(wire, config.domain)
        if (name.length > 240) {
            throw IOException("qname too long (${name.length}), lower mtu")
        }
        val txid = random.nextInt(65536)
        val msg = dnsQuery(name, qtype, txid)
        val tcpModes: List<Boolean> = when (config.dnsTcp.lowercase()) {
            "only" -> listOf(true)
            "off" -> listOf(false)
            else -> listOf(false, true) // auto / on
        }
        var last: Exception? = null
        resolverLoop@ for (resolver in resolvers.sortedByDescending { it.score }.take(maxResolvers)) {
            for (tcp in tcpModes) {
                if (stopping) throw IOException("engine stopping")
                try {
                    val resp = queryResolver(resolver, msg, tcp, timeoutMs = 2500)
                    if (resp.size < 2 || u16be(resp, 0) != txid) {
                        last = IOException("txid mismatch from ${resolver.address}")
                        continue
                    }
                    val down = decodeAnswers(resp)
                    if (down.isNotEmpty() && (accept == null || accept(down))) {
                        queries.incrementAndGet()
                        return down
                    }
                    // Empty or bogus (hijacked) answer: penalize. For pump
                    // polls do not resend the identical wire to TCP / the
                    // next resolver: the server may already have consumed
                    // its downstream queue for this query. Only the TC bit
                    // (explicit truncation) or handshake retrySame may
                    // fall through; otherwise let the pump repoll fresh.
                    last = IOException(
                        if (down.isEmpty()) "empty answer from ${resolver.address}"
                        else "unexpected answer from ${resolver.address}")
                    resolver.fails++
                    resolver.score = max(0.05, resolver.score * 0.7)
                    val truncated = resp.size >= 4 && (u16be(resp, 2) and 0x0200) != 0
                    if (!retrySame && !(truncated && !tcp)) {
                        throw last!!
                    }
                } catch (e: Exception) {
                    if (!retrySame && e === last &&
                        (e.message?.startsWith("empty answer") == true ||
                            e.message?.startsWith("unexpected answer") == true)) {
                        throw e
                    }
                    last = e
                    resolver.fails++
                    resolver.score = max(0.05, resolver.score * 0.7)
                }
            }
        }
        throw IOException("all resolvers failed: ${last?.message}", last)
    }

    /** One raw DNS query/response over UDP or TCP/53. Updates resolver score. */
    private fun queryResolver(
        resolver: Resolver, msg: ByteArray, tcp: Boolean, timeoutMs: Int
    ): ByteArray {
        val started = System.currentTimeMillis()
        val data: ByteArray
        if (tcp) {
            val socket = Socket()
            activeSockets.add(socket)
            try {
                protectSocket?.let {
                    if (!it(socket)) log("protect() failed for TCP socket")
                }
                socket.connect(
                    InetSocketAddress(InetAddress.getByName(resolver.host), resolver.port),
                    timeoutMs
                )
                socket.soTimeout = timeoutMs
                socket.tcpNoDelay = true
                val out = socket.getOutputStream()
                out.write(byteArrayOf((msg.size ushr 8).toByte(), msg.size.toByte()))
                out.write(msg)
                out.flush()
                val input = socket.getInputStream()
                val hdr = readExact(input, 2)
                val len = u16be(hdr, 0)
                data = readExact(input, len)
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
                // connect() so the OS drops replies from other sources.
                socket.connect(
                    InetSocketAddress(InetAddress.getByName(resolver.host), resolver.port)
                )
                socket.send(DatagramPacket(msg, msg.size))
                val buf = ByteArray(8192)
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                data = buf.copyOf(packet.length)
            } finally {
                activeDatagrams.remove(socket)
                try { socket.close() } catch (_: Exception) {}
            }
        }
        val rtt = System.currentTimeMillis() - started
        resolver.rttMs = (0.8 * resolver.rttMs + 0.2 * rtt).toLong()
        resolver.score = min(2.0, resolver.score + 0.05)
        resolver.fails = 0
        return data
    }

    /**
     * Probe each configured resolver with a TXT query for txprobe.<domain>.
     * Call before connect(). Mirrors client.scan_resolvers().
     */
    fun scanResolvers(timeoutMs: Int = 2000): List<ScanResult> {
        val results = mutableListOf<ScanResult>()
        for (resolver in resolvers) {
            val started = System.currentTimeMillis()
            try {
                val txid = random.nextInt(65536)
                val msg = dnsQuery("txprobe." + config.domain, QTYPES.getValue("TXT"), txid)
                val resp = queryResolver(resolver, msg, tcp = false, timeoutMs = timeoutMs)
                val down = decodeAnswers(resp)
                results.add(ScanResult(
                    resolver.address, down.isNotEmpty(),
                    System.currentTimeMillis() - started,
                    if (down.isNotEmpty()) "ok" else "no-answer"
                ))
            } catch (e: Exception) {
                results.add(ScanResult(
                    resolver.address, false,
                    System.currentTimeMillis() - started,
                    (e.message ?: e.javaClass.simpleName).take(60)
                ))
            }
        }
        return results
    }

    private class Resolver(val address: String) {
        val host: String
        val port: Int
        @Volatile var score: Double = 1.0
        @Volatile var rttMs: Long = 300
        @Volatile var fails: Int = 0

        init {
            // "1.2.3.4", "1.2.3.4:5353", "dns.example.com", "[::1]:53", "::1"
            val a = address.trim()
            when {
                a.startsWith("[") && a.contains("]") -> {
                    host = a.substring(1, a.indexOf(']'))
                    val rest = a.substring(a.indexOf(']') + 1)
                    port = if (rest.startsWith(":")) rest.substring(1).toIntOrNull() ?: 53 else 53
                }
                a.count { it == ':' } == 1 -> {
                    host = a.substringBefore(':')
                    port = a.substringAfter(':').toIntOrNull() ?: 53
                }
                else -> {
                    host = a
                    port = 53
                }
            }
        }
    }

    // -- frame layer ---------------------------------------------------------

    /** Queue one frame for the pump. DATA payloads are split to fit mtu. */
    fun sendFrame(ftype: Int, stream: Int, payload: ByteArray = ByteArray(0)) {
        if (ftype == T_DATA && payload.size > dataChunk) {
            var off = 0
            while (off < payload.size) {
                val end = min(payload.size, off + dataChunk)
                sendFrame(ftype, stream, payload.copyOfRange(off, end))
                off = end
            }
            return
        }
        synchronized(stateLock) {
            val p = peer ?: throw IOException("not connected")
            outQueue.add(p.make(ftype, stream, payload))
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
            streams.remove(id)
            throw e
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
                    out.write(data)
                    out.flush()
                } catch (_: Exception) {
                    closeStream(stream)
                }
            }
            T_CLOSE, T_ERR -> closeStream(stream)
            else -> { /* PING/HELLO/HACK/ACK: ack state rides the next poll */ }
        }
    }

    /**
     * Poll loop: downstream data only arrives as DNS answers, so the client
     * must keep querying. Idle polls are sent after two 50 ms sleeps, exactly
     * like the reference client.
     */
    private fun pumpLoop() {
        var idle = 0
        while (alive && !stopping) {
            val currentPeer = peer
            val currentSid = sid
            if (currentPeer == null || currentSid == null) {
                sleepQuiet(100)
                continue
            }
            val queued = mutableListOf<ByteArray>()
            synchronized(stateLock) {
                queued.addAll(outQueue)
                outQueue.clear()
            }
            val wires = mutableListOf<ByteArray>()
            for (w in queued + currentPeer.retransmits(rtoMs = 1500)) {
                if (wires.none { it.contentEquals(w) }) wires.add(w)
            }

            val payload = ByteArrayOutputStream()
            payload.write(currentSid)
            val rest = mutableListOf<ByteArray>()
            for (w in wires) {
                // First wire always goes, even if it alone exceeds packLimit
                // (long OPEN hostname); exchange() still enforces qname<=240.
                if (payload.size() == 4 || payload.size() + 2 + w.size <= packLimit) {
                    payload.write((w.size ushr 8) and 0xFF)
                    payload.write(w.size and 0xFF)
                    payload.write(w)
                } else if (queued.any { it.contentEquals(w) }) {
                    rest.add(w)
                }
            }
            if (rest.isNotEmpty()) {
                synchronized(stateLock) { outQueue.addAll(0, rest) }
            }
            if (payload.size() == 4 && idle < 2) {
                idle++
                sleepQuiet(50)
                continue
            }
            idle = 0
            // Fresh ACK frame (sentinel seq, loss is harmless) so the
            // server learns downstream acks and stops retransmitting.
            val ackWire = currentPeer.ackOnly()
            if (payload.size() + 2 + ackWire.size <= packLimit) {
                payload.write((ackWire.size ushr 8) and 0xFF)
                payload.write(ackWire.size and 0xFF)
                payload.write(ackWire)
            }
            // Nonce padding: a bare sid poll has an identical qname and
            // minimum-TTL resolvers would answer from cache without
            // forwarding our ack. 0xFFFF length stops server parsing.
            if (payload.size() + 6 <= packLimit) {
                val nonce = ByteArray(4).also { random.nextBytes(it) }
                payload.write(0xFF)
                payload.write(0xFF)
                payload.write(nonce)
            }
            try {
                val up = payload.toByteArray()
                val down = exchange(up)
                bytesUp.addAndGet(up.size.toLong())
                bytesDown.addAndGet(down.size.toLong())
                when {
                    down.startsWithAscii("TX1E") -> {
                        val text = String(down, Charsets.UTF_8)
                        if (text.contains("unknown-session")) {
                            reconnect()
                        } else {
                            log("server error: $text")
                            sleepQuiet(400)
                        }
                    }
                    down.startsWithAscii("TX1.") -> {
                        // Server's empty-answer marker; nothing to deliver.
                    }
                    else -> {
                        var off = 0
                        while (off + 2 <= down.size) {
                            val len = u16be(down, off)
                            off += 2
                            if (off + len > down.size) break
                            val w = down.copyOfRange(off, off + len)
                            off += len
                            if (w.isEmpty()) continue
                            val delivered = try {
                                currentPeer.receive(w)
                            } catch (_: Exception) {
                                continue // auth failure / duplicate / FEC parity
                            }
                            for (frame in delivered) {
                                handleFrame(frame.ftype, frame.stream, frame.payload)
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                if (stopping) break
                // Wires stay in Peer.unacked and are retransmitted; queued
                // wires already re-queued above if they did not fit.
                sleepQuiet(400)
            }
        }
    }

    private fun sleepQuiet(ms: Long) {
        try {
            Thread.sleep(ms)
        } catch (_: InterruptedException) {
            // stop() interrupts; loop conditions re-check `stopping`.
        }
    }

    // -- SOCKS5 --------------------------------------------------------------

    private fun acceptLoop(server: ServerSocket) {
        while (!server.isClosed && !stopping) {
            try {
                val client = server.accept()
                Thread({ socksConn(client) }, "tirexnet-dns-socks-conn").apply {
                    isDaemon = true
                    start()
                }
            } catch (_: Exception) {
                if (server.isClosed || stopping) break
                sleepQuiet(50)
            }
        }
    }

    private fun socksConn(client: Socket) {
        var streamId = 0
        var handedOff = false // socket stays open until server sends CLOSE
        try {
            client.tcpNoDelay = true
            val input = client.getInputStream()
            val output = client.getOutputStream()

            val greeting = readExact(input, 2)
            if (greeting[0] != 5.toByte()) return
            val methods = readExact(input, greeting[1].toInt() and 0xFF)
            if (methods.none { it == 0.toByte() }) {
                output.write(byteArrayOf(5, 0xFF.toByte()))
                output.flush()
                return
            }
            output.write(byteArrayOf(5, 0))
            output.flush()

            val req = readExact(input, 4)
            if (req[0] != 5.toByte()) return
            if (req[1] != 1.toByte()) { // CONNECT only
                output.write(byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0))
                output.flush()
                return
            }
            val host: String = when (req[3].toInt() and 0xFF) {
                1 -> readExact(input, 4).joinToString(".") { (it.toInt() and 0xFF).toString() }
                3 -> {
                    val len = readExact(input, 1)[0].toInt() and 0xFF
                    String(readExact(input, len), Charsets.UTF_8)
                }
                4 -> InetAddress.getByAddress(readExact(input, 16)).hostAddress
                else -> {
                    output.write(byteArrayOf(5, 8, 0, 1, 0, 0, 0, 0, 0, 0))
                    output.flush()
                    return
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
            // Local EOF: tell the server, half-close, and keep the socket in
            // `streams` so trailing downstream DATA still lands. The server's
            // CLOSE (handleFrame) closes it fully; a watchdog bounds leaks.
            try { sendFrame(T_CLOSE, streamId) } catch (_: Exception) {}
            try { client.shutdownOutput() } catch (_: Exception) {}
            handedOff = streams.containsKey(streamId)
            if (handedOff) {
                val id = streamId
                Thread({
                    sleepQuiet(30_000)
                    closeStream(id)
                }, "tirexnet-dns-stream-watchdog").apply { isDaemon = true; start() }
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
        /** Domestic (NIN) resolvers first, then global; mirrors client.py. */
        val DEFAULT_RESOLVERS: List<String> = listOf(
            "217.218.127.127", "217.218.155.155", "185.51.200.2", "178.22.122.100",
            "185.55.226.26", "5.202.100.100", "85.15.1.14", "2.188.21.20",
            "8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.4.4", "1.0.0.1"
        )

        /** Qtype rotation order, mirrors panel.cfg_for(). */
        val DEFAULT_QUERY_TYPES: List<String> =
            listOf("TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A")

        /** Parse a tirexnet:// URI. Throws IllegalArgumentException if invalid. */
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
                (root[key] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()

            val pubkey = base64UrlDecode(str("pubkey"))
            require(pubkey.size == 32) { "config pubkey must decode to 32 bytes" }
            val domain = str("domain").trim().trim('.')
            require(domain.isNotEmpty()) { "config domain is empty" }
            require(str("token").isNotEmpty()) { "config token is empty" }

            return TirexNetDnsConfig(
                name = str("name"),
                domain = domain,
                pubkey = pubkey,
                token = str("token"),
                resolvers = strList("resolvers").ifEmpty { DEFAULT_RESOLVERS },
                queryTypes = strList("query_types").ifEmpty { DEFAULT_QUERY_TYPES },
                mtu = long("mtu", 110).toInt(),
                dnsTcp = str("dns_tcp", "auto").ifEmpty { "auto" },
                mode = str("mode", "nin"),
                version = long("v", 1).toInt(),
                quota = long("quota"),
                expiry = long("expiry")
            )
        }

        /** Serialize a config back to a tirexnet:// URI (panel-compatible). */
        fun toUri(config: TirexNetDnsConfig): String {
            fun q(s: String) = "\"" + jsonEscape(s) + "\""
            fun arr(items: List<String>) = items.joinToString(",", "[", "]") { q(it) }
            val json = "{" +
                "\"v\":${config.version},\"tag\":\"tirexnet\"," +
                "\"name\":${q(config.name)},\"domain\":${q(config.domain)}," +
                "\"pubkey\":${q(base64UrlEncode(config.pubkey))}," +
                "\"token\":${q(config.token)}," +
                "\"resolvers\":${arr(config.resolvers)}," +
                "\"query_types\":${arr(config.queryTypes)}," +
                "\"mtu\":${config.mtu},\"dns_tcp\":${q(config.dnsTcp)}," +
                "\"mode\":${q(config.mode)},\"quota\":${config.quota}," +
                "\"expiry\":${config.expiry}}"
            return "tirexnet://" +
                base64UrlEncode(json.toByteArray(Charsets.UTF_8)) + "#tirexnet"
        }

        /**
         * Crypto/framing self-test against RFC 7748 and vectors generated by
         * the Python reference. Returns true, or throws AssertionError.
         * Run once in a debug build / unit test; not needed in production.
         */
        fun selfTest(): Boolean {
            fun check(name: String, actual: ByteArray, expectedHex: String) {
                if (!actual.contentEquals(hexDecode(expectedHex))) {
                    throw AssertionError("selfTest $name mismatch: ${hexEncode(actual)}")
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
                labels("TX1H".toByteArray(Charsets.US_ASCII) + key, "t.test"), "t.test")
            if (!roundTrip.contentEquals(
                    "TX1H".toByteArray(Charsets.US_ASCII) + key)) {
                throw AssertionError("selfTest labels round-trip mismatch")
            }
            // Config URI round-trip.
            val cfg = TirexNetDnsConfig(
                name = "alice", domain = "t.test", pubkey = key, token = "tx_abc")
            val parsed = parseUri(toUri(cfg))
            if (parsed.domain != "t.test" || parsed.token != "tx_abc" ||
                !parsed.pubkey.contentEquals(key)) {
                throw AssertionError("selfTest URI round-trip mismatch")
            }
            return true
        }
    }
}

// ---------------------------------------------------------------------------
// Reliable ordered frame layer (mirrors engine.Peer)
// ---------------------------------------------------------------------------

private class Peer(
    private val keySend: ByteArray,
    private val keyRecv: ByteArray,
    private val dirSend: Int
) {
    class Frame(val ftype: Int, val stream: Int, val payload: ByteArray)
    private class Unacked(val wire: ByteArray, var sentAtMs: Long, var retries: Int)

    private val lock = Any()
    private var seq: Long = 0
    private var recvNext: Long = 0
    private var counter: Long = 0
    private val recvBuf = HashMap<Long, Frame>()
    private val unacked = HashMap<Long, Unacked>()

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

    fun make(ftype: Int, stream: Int, payload: ByteArray, reliable: Boolean = true): ByteArray {
        synchronized(lock) {
            // Unreliable (ACK-only) frames carry a sentinel seq outside
            // the ordered stream: they are never retransmitted, so a
            // lost ACK must not wedge recvNext forever.
            val mySeq = if (reliable) seq else 0xFFFFFFFFL
            if (reliable) seq = (seq + 1) and 0xFFFFFFFFL
            counter++
            val ctr = counter
            val plain = ByteArrayOutputStream().apply {
                write(ftype)
                writeU16(stream)
                writeU32(mySeq)
                writeU32(recvNext)
                writeU32(ackBits().toLong() and 0xFFFFFFFFL)
                write(payload)
            }.toByteArray()
            val wire = ByteArrayOutputStream().apply {
                writeU32(ctr)
                write(chachaPolySeal(keySend, nonce(dirSend, ctr), plain, AAD_FRAME))
            }.toByteArray()
            if (reliable) {
                unacked[mySeq] = Unacked(wire, System.currentTimeMillis(), 0)
            }
            return wire
        }
    }

    fun ackOnly(): ByteArray = make(T_ACK, 0, ByteArray(0), reliable = false)

    /**
     * Authenticate and buffer one wire; returns frames delivered in order.
     * Throws on auth failure / malformed wire. 0xF0 FEC parity wires and
     * duplicates deliver nothing.
     */
    fun receive(wire: ByteArray): List<Frame> {
        if (wire.isNotEmpty() && wire[0] == 0xF0.toByte()) return emptyList()
        if (wire.size < 4 + 16 + 15) throw IOException("short frame wire")
        val ctr = u32be(wire, 0)
        val plain = chachaPolyOpen(
            keyRecv, nonce(1 - dirSend, ctr), wire.copyOfRange(4, wire.size), AAD_FRAME)
        if (plain.size < 15) throw IOException("short frame")
        val ftype = plain[0].toInt() and 0xFF
        val stream = u16be(plain, 1)
        val frameSeq = u32be(plain, 3)
        val ack = u32be(plain, 7)
        val ackBits = u32be(plain, 11)
        val payload = plain.copyOfRange(15, plain.size)
        synchronized(lock) {
            val done = unacked.keys.filter { s ->
                s < ack || (s in ack until ack + 32 &&
                    ((ackBits ushr (s - ack).toInt()) and 1L) == 1L)
            }
            for (s in done) unacked.remove(s)
            if (frameSeq == 0xFFFFFFFFL) {
                return listOf(Frame(ftype, stream, payload))
            }
            // Ordered delivery with a bounded reorder window. (Seq is u32;
            // wrap after 4B frames is not handled, same as the reference.)
            if (frameSeq >= recvNext && frameSeq - recvNext <= 4096 &&
                !recvBuf.containsKey(frameSeq)) {
                recvBuf[frameSeq] = Frame(ftype, stream, payload)
            }
            val out = mutableListOf<Frame>()
            while (true) {
                val next = recvBuf.remove(recvNext) ?: break
                out.add(next)
                recvNext++
            }
            return out
        }
    }

    /** Wires whose RTO expired; identical bytes are resent (same nonce/ctr). */
    fun retransmits(rtoMs: Long): List<ByteArray> {
        val now = System.currentTimeMillis()
        synchronized(lock) {
            val out = mutableListOf<ByteArray>()
            for ((_, u) in unacked) {
                if (now - u.sentAtMs > rtoMs) {
                    u.sentAtMs = now
                    u.retries++
                    out.add(u.wire)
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
