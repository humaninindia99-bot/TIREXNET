// TirexNetDnsEngine.kt - TIREXNET DNS tunnel client engine (Android / Kotlin).
//
// Self-contained single file: no external dependencies, only java.* + the Kotlin
// standard library. Implements the client side of the protocol defined by the
// Python reference in tirexnet_dns/{crypto,engine,client,server}.py:
//
//   config     tirexnet://<base64url(JSON)>#tirexnet   (tag must be "tirexnet")
//   handshake  TX2H + ephPub32 + seal(helloKey, token + "\n" + feats JSON)
//              feats = {"v":3,"c":1,"q":"T6HCMRA"} (compact qtype codes);
//              old servers answer TX1Eunknown-session -> TX1H fallback with
//              the plain token. TX1H + ephPub32 + seal(helloKey, token)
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
//              TXT/NULL/HTTPS/SVCB/AAAA/CNAME/MX/SRV/A answers. Exactly the
//              user-selected query-type subset is used, in stored order, for
//              handshake, data rotation, polls and the resolver scanner.
//              Scored multipath resolvers with cooldown, UDP -> TCP/53 ->
//              DoH -> DoT fallback (dns_tcp auto|udp|tcp|doh|dot, legacy
//              on/only/off accepted), adaptive timeouts and MTU, indexed
//              multi-record downstream when the server negotiates v3,
//              negotiated zlib compression (T_DATA_Z), XOR FEC parity,
//              parallel poll workers, backpressure and a truthful status().
//              EDNS0 with 1232-byte UDP size.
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
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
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
    /** auto | udp | tcp | doh | dot (legacy on/only/off also accepted). */
    val dnsTcp: String = "auto",
    val mode: String = "nin",
    val version: Int = 1,
    val quota: Long = 0,
    val expiry: Long = 0,
    // ---- v3 fields (all optional in the config; v1/v2 configs unchanged)
    val mtuMin: Int = 70,
    val mtuMax: Int = 180,
    val mtuMode: String = "auto",
    val parallel: Int = 2,
    val hedgeMs: Int = 350,
    val fec: Int = 4,
    val keepaliveMs: Long = 15_000,
    val resolverMode: String = "mixed",
    val doh: List<String> = TirexNetDnsEngine.DEFAULT_DOH,
    val dot: List<String> = TirexNetDnsEngine.DEFAULT_DOT,
    val compression: Boolean = true,
    val caseRandomize: Boolean = false,
    val discovery: Boolean = false,
    val resumeGraceMs: Long = 20_000,
    val queueKb: Int = 512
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
        val expiry: Long,
        /** Negotiated protocol version (3 = TX2H, 2/1 = TX1H fallback). */
        val version: Int = 2,
        val compression: Boolean = false,
        val indexed: Boolean = false
    )

    data class ScanResult(
        val resolver: String,
        val ok: Boolean,
        val rttMs: Long,
        val note: String,
        val transport: String = "",
        val qtype: String = ""
    )

    /** Truthful live status; degraded when the last success is too old. */
    data class EngineStatus(
        val state: String,
        val connected: Boolean,
        val degraded: Boolean,
        val lastSuccessAgeSec: Double,
        val compression: Boolean,
        val indexed: Boolean,
        val transportMode: String,
        val queryTypes: List<String>,
        val domain: String,
        val resolver: String,
        val transport: String,
        val qtype: String,
        val rttMs: Long,
        val mtu: Int,
        val mtuMin: Int,
        val mtuMax: Int,
        val parallel: Int,
        val fec: Int,
        val bytesUp: Long,
        val bytesDown: Long,
        val queries: Long,
        val errors: Long,
        val reconnects: Long,
        val streams: Int,
        val queuedBytes: Int,
        val unacked: Int,
        val lastError: String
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
    private val dohEndpoints: List<DohEndpoint> =
        config.doh.filter { it.startsWith("https://", true) }.map { DohEndpoint(it.trim()) }
    private val dotEndpoints: List<DotEndpoint> =
        config.dot.filter { it.isNotBlank() }.map { DotEndpoint(it.trim()) }

    /** Exactly the selected subset, stored order, duplicates removed. */
    val selectedQueryTypes: List<String> =
        config.queryTypes.map { it.trim().uppercase() }
            .filter { it in QTYPES }.distinct()
            .ifEmpty { DEFAULT_QUERY_TYPES }
    private val qtypeCodes: List<Int> = selectedQueryTypes.map { QTYPES.getValue(it) }
    private val qtypeQuality = ConcurrentHashMap<Int, Double>().apply {
        qtypeCodes.forEach { put(it, 0.7) }
    }

    // A wire must fit the downstream capacity of the biggest selected query
    // type, or it can never be delivered (A-only/CNAME-only subsets used to
    // deadlock: wire 104B > A capacity).
    private val wireCap: Int = (qtypeCodes.maxOfOrNull { QCAP[it] ?: 200 } ?: 200) - 2
    private val qnameCap: Int = max(50, (240 - config.domain.length - 1) * 5 / 8 - 2)
    private val mtuMaxEff: Int = min(min(config.mtuMax.coerceIn(50, 220), qnameCap), wireCap)
    private val mtuMinEff: Int = min(config.mtuMin.coerceIn(50, 220), mtuMaxEff)
    @Volatile private var mtuCur: Int =
        max(mtuMinEff, min(config.mtu.coerceIn(50, 4096), mtuMaxEff))
    private var mtuStreak = 0

    /** Largest upstream payload (sid + length-prefixed wires) right now. */
    private fun packLimit(): Int = max(50, mtuCur)
    // DATA payload per frame so sid4 + len2 + ctr4 + header15 + data + tag16 fits.
    private fun dataChunk(): Int = max(16, packLimit() - 41)

    @Volatile private var compression = false   // only after TX2H negotiation
    @Volatile private var indexed = false       // v3 indexed multi-record downstream
    @Volatile private var stateName = "idle"
    @Volatile private var lastError = ""
    @Volatile private var lastResolver = ""
    @Volatile private var lastTransport = ""
    @Volatile private var lastQtype = ""
    @Volatile private var lastRttMs = 0L
    @Volatile private var lastActivityMs = 0L
    private val errorCount = AtomicLong(0)
    private val reconnectCount = AtomicLong(0)
    private val zBuffer = ZBuffer()

    private val stateLock = Any()
    @Volatile private var peer: Peer? = null
    @Volatile private var sid: ByteArray? = null
    private val outQueue = mutableListOf<ByteArray>() // guarded by stateLock
    private var nextStreamId = 1                       // guarded by stateLock
    private val qi = AtomicInteger(0)                  // qtype rotation index

    private val streams = ConcurrentHashMap<Int, Socket>()
    private val activeSockets: MutableSet<Socket> =
        Collections.newSetFromMap(ConcurrentHashMap<Socket, Boolean>())
    private val activeDatagrams: MutableSet<DatagramSocket> =
        Collections.newSetFromMap(ConcurrentHashMap<DatagramSocket, Boolean>())

    @Volatile private var alive = false
    @Volatile private var stopping = false
    private val pumpThreads = mutableListOf<Thread>()
    private val deliverLock = Any()
    private val emptyPollLock = Any()
    @Volatile private var lastEmptyPollMs = 0L
    @Volatile private var outBytes = 0                 // guarded by stateLock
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
        stateName = "connecting"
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
        val infoResult = info ?: run {
            stateName = "error"
            throw (lastError ?: IOException("handshake failed"))
        }
        alive = true
        stateName = "connected"
        lastActivityMs = System.currentTimeMillis()
        val workers = config.parallel.coerceIn(1, 6)
        synchronized(pumpThreads) {
            pumpThreads.removeAll { !it.isAlive }
            while (pumpThreads.size < workers) {
                val idx = pumpThreads.size
                pumpThreads.add(Thread({ pumpLoop() }, "tirexnet-dns-pump-$idx").apply {
                    isDaemon = true
                    start()
                })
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
        stateName = "stopped"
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
            outBytes = 0
        }
        sessionInfo = null
        compression = false
        indexed = false
        val pumps = synchronized(pumpThreads) { pumpThreads.toList().also { pumpThreads.clear() } }
        for (pump in pumps) {
            if (pump !== Thread.currentThread()) {
                pump.interrupt()
                try { pump.join(2000) } catch (_: InterruptedException) {}
            }
        }
        acceptThread = null
    }

    override fun close() = stop()

    /** Truthful status snapshot (degraded = last success too old). */
    fun status(): EngineStatus {
        val now = System.currentTimeMillis()
        val ageSec = if (lastActivityMs == 0L) 9999.0
            else (now - lastActivityMs) / 1000.0
        val degraded = alive && ageSec > max(10.0, config.keepaliveMs / 1000.0 * 2)
        return EngineStatus(
            state = if (degraded && stateName == "connected") "degraded" else stateName,
            connected = alive && peer != null && !degraded,
            degraded = degraded,
            lastSuccessAgeSec = ageSec,
            compression = compression,
            indexed = indexed,
            transportMode = transportMode(),
            queryTypes = selectedQueryTypes,
            domain = config.domain,
            resolver = lastResolver,
            transport = lastTransport,
            qtype = lastQtype,
            rttMs = lastRttMs,
            mtu = mtuCur,
            mtuMin = mtuMinEff,
            mtuMax = mtuMaxEff,
            parallel = config.parallel.coerceIn(1, 6),
            fec = config.fec.coerceIn(0, 16),
            bytesUp = bytesUp.get(),
            bytesDown = bytesDown.get(),
            queries = queries.get(),
            errors = errorCount.get(),
            reconnects = reconnectCount.get(),
            streams = streams.size,
            queuedBytes = synchronized(stateLock) { outBytes },
            unacked = peer?.unackedCount() ?: 0,
            lastError = lastError
        )
    }

    /** Canonical transport: auto|udp|tcp|doh|dot (legacy spellings mapped). */
    private fun transportMode(): String = when (config.dnsTcp.trim().lowercase()) {
        "off", "udp" -> "udp"
        "only", "tcp" -> "tcp"
        "doh" -> "doh"
        "dot" -> "dot"
        else -> "auto" // auto / on / unknown
    }

    // -- handshake -----------------------------------------------------------

    /**
     * TX2H negotiation with TX1H fallback. One ephemeral key for the whole
     * handshake (retries are idempotent on the server). Only the selected
     * query types are used, in stored order, repeated for enough attempts.
     */
    private fun handshake(): SessionInfo {
        val priv = ByteArray(32).also { random.nextBytes(it) }
        try {
            val pub = x25519(priv, BASEPOINT)
            val shared = x25519(priv, config.pubkey)
            if (shared.all { it == 0.toByte() }) {
                throw IOException("bad server pubkey (all-zero X25519 output)")
            }
            val helloKey = hkdfSha256(shared, info = "hello".toByteArray(Charsets.UTF_8), n = 32)
            val attempts = (0 until max(10, selectedQueryTypes.size * 2))
                .map { selectedQueryTypes[it % selectedQueryTypes.size] }
            var down: ByteArray? = null
            var last: Exception? = null
            var negotiatedV3 = false
            magicLoop@ for (magic in listOf("TX2H", "TX1H")) {
                val plain = if (magic == "TX2H") {
                    // Compact feats: hello must fit one QNAME (~140B budget).
                    val feats = "{\"v\":3,\"c\":${if (config.compression) 1 else 0}," +
                        "\"q\":\"${selectedQueryTypes.joinToString("") { QCODE[it] ?: "" }}\"}"
                    config.token + "\n" + feats
                } else config.token
                val wire = ByteArrayOutputStream().apply {
                    write(magic.toByteArray(Charsets.US_ASCII))
                    write(pub)
                    write(chachaPolySeal(helloKey, ByteArray(12),
                        plain.toByteArray(Charsets.UTF_8), AAD_HELLO))
                }.toByteArray()
                for (qtName in attempts) {
                    val candidate = try {
                        exchange(
                            wire, QTYPES.getValue(qtName),
                            maxResolvers = resolvers.size, retrySame = true
                        ) { it.startsWithAscii("TX1A") || it.startsWithAscii("TX1E") }
                    } catch (e: Exception) {
                        last = e
                        continue
                    }
                    if (candidate.startsWithAscii("TX1E")) {
                        val text = String(candidate, Charsets.UTF_8)
                        if (magic == "TX2H" && text.contains("unknown-session")) {
                            // Old server: fall back to plain TX1H, same config.
                            last = IOException(text)
                            break
                        }
                        throw IOException("server rejected handshake: $text")
                    }
                    if (candidate.startsWithAscii("TX1A") && candidate.size >= 4 + 32 + 16) {
                        down = candidate
                        negotiatedV3 = magic == "TX2H"
                        break@magicLoop
                    }
                    last = IOException("bad handshake response (${candidate.size} bytes)")
                }
            }
            val answer = down ?: throw (last ?: IOException("handshake failed"))
            val serverEphPub = answer.copyOfRange(4, 36)
            val replyNonce = ByteArray(12).also { it[0] = 1 }
            // A/AAAA answers pad the last record with zeros; AEAD tells us
            // exactly where the real bytes end.
            var infoJson: String? = null
            for (trim in 0 until 16) {
                val blob = answer.copyOfRange(36, answer.size - trim)
                infoJson = runCatching {
                    String(chachaPolyOpen(helloKey, replyNonce, blob, AAD_HELLO),
                        Charsets.UTF_8)
                }.getOrNull()
                if (infoJson != null) break
            }
            val info = JsonParser(infoJson ?: throw IOException("hello auth failed")).parse()
                as? Map<*, *> ?: throw IOException("bad handshake info JSON")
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
            val newPeer = Peer(
                keys.copyOfRange(0, 32), keys.copyOfRange(32, 64),
                dirSend = 0, fecN = config.fec.coerceIn(0, 16)
            )
            keys.fill(0)

            val serverVersion = (info["v"] as? Number)?.toInt() ?: 2
            val features = (info["features"] as? List<*>)?.mapNotNull { it as? String }
                ?: emptyList()
            compression = config.compression && "compression" in features
            indexed = serverVersion >= 3
            val result = SessionInfo(
                sidHex = sidHex,
                quota = (info["quota"] as? Number)?.toLong() ?: 0,
                used = (info["used"] as? Number)?.toLong() ?: 0,
                expiry = (info["expiry"] as? Number)?.toLong() ?: 0,
                version = if (negotiatedV3) max(3, serverVersion) else serverVersion,
                compression = compression,
                indexed = indexed
            )
            synchronized(stateLock) {
                peer = newPeer
                sid = newSid
                outQueue.clear()
                outBytes = 0
            }
            sessionInfo = result
            lastActivityMs = System.currentTimeMillis()
            log("handshake ok sid=$sidHex v=${result.version} compression=$compression " +
                "indexed=$indexed quota=${result.quota} used=${result.used}")
            return result
        } finally {
            priv.fill(0)
        }
    }

    /** Fresh handshake after the server forgot our session. Streams are dead. */
    private fun reconnect() {
        log("session unknown to server, re-handshaking")
        stateName = "reconnecting"
        for (s in streams.values) try { s.close() } catch (_: Exception) {}
        streams.clear()
        synchronized(stateLock) { outQueue.clear(); outBytes = 0 }
        try {
            handshake()
            reconnectCount.incrementAndGet()
            stateName = "connected"
        } catch (e: Exception) {
            // Keep the old (dead) peer: the next poll will get
            // TX1Eunknown-session again and retry the handshake.
            lastError = (e.message ?: "re-handshake failed").take(200)
            log("re-handshake failed: ${e.message}")
            sleepQuiet(1000)
        }
    }

    // -- DNS exchange (scored multipath, UDP -> TCP/53 -> DoH -> DoT) -------

    /** Exactly the selected subset, exactly the stored order. */
    private fun pickQtype(forced: Int?): Int {
        if (forced != null) return forced
        val code = qtypeCodes[qi.getAndIncrement() % qtypeCodes.size]
        return code
    }

    private fun mtuGood(wireLen: Int) {
        if (config.mtuMode == "fixed") return
        synchronized(stateLock) {
            if (wireLen >= mtuCur - 8 && mtuCur < mtuMaxEff) {
                if (++mtuStreak >= 4) {
                    mtuCur = min(mtuMaxEff, mtuCur + 15)
                    mtuStreak = 0
                }
            } else mtuStreak = 0
        }
    }

    private fun mtuBad() {
        if (config.mtuMode == "fixed") return
        synchronized(stateLock) {
            mtuStreak = 0
            if (mtuCur > mtuMinEff) mtuCur = max(mtuMinEff, (mtuCur * 0.8).toInt())
        }
    }

    /** Attempt plan: (endpoint, transport) in the order to try them. */
    private fun attempts(maxResolvers: Int): List<Pair<Endpoint, String>> {
        val now = System.currentTimeMillis()
        fun ranked(transport: String): List<Resolver> {
            val sorted = resolvers.sortedByDescending {
                it.score(now) * (it.transportQuality[transport] ?: 0.7)
            }
            val live = sorted.filter { now >= it.cooldownUntilMs }
            return (live.ifEmpty { sorted }).take(maxResolvers)
        }
        val udp = ranked("udp").map { it as Endpoint to "udp" }
        val tcp = ranked("tcp").map { it as Endpoint to "tcp" }
        val doh = dohEndpoints.sortedByDescending { it.score(now) }.take(2)
            .map { it as Endpoint to "doh" }
        val dot = dotEndpoints.sortedByDescending { it.score(now) }.take(2)
            .map { it as Endpoint to "dot" }
        val plan = when (transportMode()) {
            "udp" -> udp
            "tcp" -> tcp
            "doh" -> doh + dot
            "dot" -> dot + doh
            else -> {
                val udpDead = udp.isNotEmpty() && udp.all {
                    (it.first.transportQuality["udp"] ?: 0.7) < 0.25
                }
                (if (udpDead) tcp.take(3) + udp.take(2) else udp.take(3) + tcp.take(2)) +
                    doh + dot
            }
        }
        return plan.ifEmpty { udp }
    }

    /**
     * Send one upstream payload as a DNS query and return the decoded
     * downstream payload. Rotates qtype through exactly the selected subset
     * (unless forced), tries scored endpoints UDP -> TCP/53 -> DoH -> DoT
     * with adaptive timeouts.
     */
    private fun exchange(
        wire: ByteArray,
        forcedQtype: Int? = null,
        maxResolvers: Int = 4,
        retrySame: Boolean = false,
        accept: ((ByteArray) -> Boolean)? = null
    ): ByteArray {
        val qtype = pickQtype(forcedQtype)
        val name = labels(wire, config.domain, config.caseRandomize, random)
        if (name.length > 240) {
            throw IOException("qname too long (${name.length}), lower mtu")
        }
        val txid = random.nextInt(65536)
        val msg = dnsQuery(name, qtype, txid)
        var last: Exception? = null
        for ((endpoint, transport) in attempts(maxResolvers)) {
            if (stopping) throw IOException("engine stopping")
            val started = System.currentTimeMillis()
            val resp = try {
                val timeoutMs = if (transport == "doh" || transport == "dot")
                    (endpoint.rttSec * 4000 + 1000).toInt().coerceIn(1500, 5000)
                else (endpoint.rttSec * 4000 + 500).toInt().coerceIn(700, 2500)
                queryEndpoint(endpoint, transport, msg, timeoutMs)
            } catch (e: Exception) {
                last = e
                continue
            }
            if (resp.size < 2 || u16be(resp, 0) != txid) {
                last = IOException("txid mismatch from ${endpoint.address}")
                endpoint.bad(transport, last)
                continue
            }
            var down = decodeAnswers(resp, indexed)
            if (accept != null && !accept(down)) {
                val alt = decodeAnswers(resp, !indexed)
                if (accept(alt)) down = alt
            }
            if (down.isNotEmpty() && (accept == null || accept(down))) {
                queries.incrementAndGet()
                lastResolver = endpoint.address
                lastTransport = transport
                lastQtype = RTYPES[qtype] ?: qtype.toString()
                lastRttMs = System.currentTimeMillis() - started
                lastActivityMs = System.currentTimeMillis()
                val q = qtypeQuality[qtype] ?: 0.7
                qtypeQuality[qtype] = q + 0.12 * (1 - q)
                mtuGood(wire.size)
                return down
            }
            // Empty or bogus (hijacked) answer. Only TC (explicit truncation)
            // or handshake retrySame may fall through to the next endpoint;
            // otherwise the server may already have consumed its downstream
            // queue for this query, so let the pump repoll fresh.
            qtypeQuality[qtype] = (qtypeQuality[qtype] ?: 0.7) * 0.6
            val truncated = resp.size >= 4 && (u16be(resp, 2) and 0x0200) != 0
            last = IOException(
                if (down.isEmpty()) "empty answer from ${endpoint.address}"
                else "unexpected answer from ${endpoint.address}")
            if (truncated && transport == "udp") continue
            if (retrySame) continue
            mtuBad()
            throw last
        }
        throw IOException("all resolvers failed: ${last?.message}", last)
    }

    /** One raw DNS query/response over UDP, TCP/53, DoH or DoT. */
    private fun queryEndpoint(
        endpoint: Endpoint, transport: String, msg: ByteArray, timeoutMs: Int
    ): ByteArray {
        val started = System.currentTimeMillis()
        try {
            val data = when (endpoint) {
                is DohEndpoint -> queryDoh(endpoint, msg, timeoutMs)
                is DotEndpoint -> queryDot(endpoint, msg, timeoutMs)
                is Resolver -> if (transport == "tcp") queryTcp(endpoint.host, endpoint.port, msg, timeoutMs)
                    else queryUdp(endpoint.host, endpoint.port, msg, timeoutMs)
                else -> throw IOException("unknown endpoint")
            }
            if (data.size < 12 || u16be(data, 0) != u16be(msg, 0)) {
                throw IOException("$transport bad response from ${endpoint.address}")
            }
            endpoint.good(transport, (System.currentTimeMillis() - started) / 1000.0)
            return data
        } catch (e: Exception) {
            endpoint.bad(transport, e)
            throw e
        }
    }

    private fun queryUdp(host: String, port: Int, msg: ByteArray, timeoutMs: Int): ByteArray {
        val socket = DatagramSocket()
        activeDatagrams.add(socket)
        try {
            protectDatagramSocket?.let {
                if (!it(socket)) log("protect() failed for UDP socket")
            }
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress(InetAddress.getByName(host), port))
            socket.send(DatagramPacket(msg, msg.size))
            val deadline = System.currentTimeMillis() + timeoutMs
            val buf = ByteArray(8192)
            while (System.currentTimeMillis() < deadline) {
                socket.soTimeout = max(50, (deadline - System.currentTimeMillis()).toInt())
                val packet = DatagramPacket(buf, buf.size)
                socket.receive(packet)
                val data = buf.copyOf(packet.length)
                if (data.size >= 2 && u16be(data, 0) == u16be(msg, 0)) return data
                // Stray/mismatched datagram: keep waiting until the deadline.
            }
            throw IOException("dns udp timeout")
        } finally {
            activeDatagrams.remove(socket)
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun queryTcp(host: String, port: Int, msg: ByteArray, timeoutMs: Int): ByteArray {
        val socket = Socket()
        activeSockets.add(socket)
        try {
            protectSocket?.let {
                if (!it(socket)) log("protect() failed for TCP socket")
            }
            socket.connect(InetSocketAddress(InetAddress.getByName(host), port), timeoutMs)
            socket.soTimeout = timeoutMs
            socket.tcpNoDelay = true
            return dnsOverStream(socket, msg)
        } finally {
            activeSockets.remove(socket)
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun dnsOverStream(socket: Socket, msg: ByteArray): ByteArray {
        val out = socket.getOutputStream()
        out.write(byteArrayOf((msg.size ushr 8).toByte(), msg.size.toByte()))
        out.write(msg)
        out.flush()
        val input = socket.getInputStream()
        val len = u16be(readExact(input, 2), 0)
        return readExact(input, len)
    }

    private fun queryDoh(endpoint: DohEndpoint, msg: ByteArray, timeoutMs: Int): ByteArray {
        val conn = URL(endpoint.address).openConnection() as HttpsURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/dns-message")
            conn.setRequestProperty("Accept", "application/dns-message")
            conn.outputStream.use { it.write(msg) }
            if (conn.responseCode != 200) {
                throw IOException("doh http ${conn.responseCode}")
            }
            return conn.inputStream.use { it.readBytes() }
        } finally {
            conn.disconnect()
        }
    }

    private fun queryDot(endpoint: DotEndpoint, msg: ByteArray, timeoutMs: Int): ByteArray {
        val raw = Socket()
        activeSockets.add(raw)
        try {
            protectSocket?.let {
                if (!it(raw)) log("protect() failed for DoT socket")
            }
            raw.connect(
                InetSocketAddress(InetAddress.getByName(endpoint.host), endpoint.port),
                timeoutMs
            )
            raw.soTimeout = timeoutMs
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val tls = factory.createSocket(raw, endpoint.host, endpoint.port, true) as SSLSocket
            tls.soTimeout = timeoutMs
            tls.sslParameters = SSLParameters().apply {
                endpointIdentificationAlgorithm = "HTTPS"
                if (endpoint.host.any { it.isLetter() }) {
                    serverNames = listOf(SNIHostName(endpoint.host))
                }
            }
            tls.startHandshake()
            return dnsOverStream(tls, msg)
        } finally {
            activeSockets.remove(raw)
            try { raw.close() } catch (_: Exception) {}
        }
    }

    /**
     * Hijack-aware resolver scan. The probe label is random per scan and a
     * resolver only counts as ok when the authoritative server's own marker
     * comes back (TX1E/TX1A or a real tunnel answer); a hijacking resolver
     * inventing answers fails. Uses the first selected query types over
     * UDP, TCP/53, DoH and DoT. Best first.
     */
    fun scanResolvers(timeoutMs: Int = 2000): List<ScanResult> {
        val nonce = ByteArray(6).also { random.nextBytes(it) }
        val probeWire = byteArrayOf(0xDE.toByte(), 0xAD.toByte()) + nonce
        val qnames = selectedQueryTypes.take(3)
        val targets = mutableListOf<Pair<Endpoint, String>>()
        for (r in resolvers) {
            targets.add(r to "udp")
            targets.add(r to "tcp")
        }
        for (d in dohEndpoints) targets.add(d to "doh")
        for (d in dotEndpoints) targets.add(d to "dot")
        val results = Collections.synchronizedList(mutableListOf<ScanResult>())
        val threads = targets.map { (endpoint, transport) ->
            Thread({
                val started = System.currentTimeMillis()
                var ok = false
                var note = "no-answer"
                var usedQtype = qnames.firstOrNull().orEmpty()
                for (qn in qnames) {
                    usedQtype = qn
                    try {
                        val txid = random.nextInt(65536)
                        val msg = dnsQuery(
                            labels(probeWire, config.domain, config.caseRandomize, random),
                            QTYPES.getValue(qn), txid
                        )
                        val resp = queryEndpoint(endpoint, transport, msg, timeoutMs)
                        val down = decodeAnswers(resp, indexed)
                        if (down.startsWithAscii("TX1E") || down.startsWithAscii("TX1A") ||
                            down.size > 20
                        ) {
                            ok = true
                            note = "ok $qn/$transport"
                            break
                        }
                        note = "hijack-or-empty $qn"
                    } catch (e: Exception) {
                        note = (e.message ?: e.javaClass.simpleName).take(60)
                    }
                }
                results.add(ScanResult(
                    endpoint.address, ok,
                    System.currentTimeMillis() - started, note, transport, usedQtype
                ))
            }, "tirexnet-dns-scan").apply { isDaemon = true }
        }
        threads.forEach { it.start() }
        val deadline = System.currentTimeMillis() + timeoutMs * 6L + 2000
        for (th in threads) {
            val wait = deadline - System.currentTimeMillis()
            if (wait > 0) th.join(wait)
        }
        return results.sortedWith(compareBy({ !it.ok }, { it.rttMs }))
    }

    /** Scored endpoint: EWMA RTT + jitter, quality, exponential cooldown. */
    private abstract class Endpoint(val address: String) {
        @Volatile var rttSec: Double = 0.30
        @Volatile var jitterSec: Double = 0.05
        @Volatile var quality: Double = 0.70
        @Volatile var fails: Int = 0
        @Volatile var okCount: Int = 0
        @Volatile var cooldownUntilMs: Long = 0
        @Volatile var lastError: String = ""
        val transportQuality = ConcurrentHashMap<String, Double>()

        fun score(nowMs: Long): Double {
            var s = quality / (0.05 + rttSec + jitterSec)
            if (nowMs < cooldownUntilMs) s *= 0.05
            return s
        }

        fun good(transport: String, dtSec: Double) {
            jitterSec = 0.8 * jitterSec + 0.2 * kotlin.math.abs(dtSec - rttSec)
            rttSec = 0.8 * rttSec + 0.2 * dtSec
            quality += 0.12 * (1 - quality)
            val q = transportQuality[transport] ?: 0.7
            transportQuality[transport] = q + 0.15 * (1 - q)
            fails = 0
            okCount++
            cooldownUntilMs = 0
        }

        fun bad(transport: String, e: Exception) {
            quality *= 0.62
            val q = transportQuality[transport] ?: 0.7
            transportQuality[transport] = q * 0.55
            fails++
            lastError = (e.message ?: e.javaClass.simpleName).take(120)
            val backoffSec = min(30.0, 0.5 * (1 shl min(fails, 6)))
            cooldownUntilMs = System.currentTimeMillis() + (backoffSec * 1000).toLong()
        }
    }

    private class Resolver(address: String) : Endpoint(address) {
        val host: String
        val port: Int

        init {
            transportQuality["udp"] = 0.7
            transportQuality["tcp"] = 0.7
            transportQuality["doh"] = 0.7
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

    private class DohEndpoint(url: String) : Endpoint(url) {
        init {
            rttSec = 0.4
            quality = 0.6
            transportQuality["doh"] = 0.6
        }
    }

    private class DotEndpoint(address: String) : Endpoint(address) {
        val host: String
        val port: Int

        init {
            rttSec = 0.4
            quality = 0.6
            transportQuality["dot"] = 0.6
            val a = address.trim()
            if (a.count { it == ':' } == 1 && a.substringAfter(':').all { it.isDigit() }) {
                host = a.substringBefore(':')
                port = a.substringAfter(':').toInt()
            } else {
                host = a
                port = 853
            }
        }
    }

    // -- frame layer ---------------------------------------------------------

    /**
     * Queue one frame for the pump. DATA payloads are split to fit the
     * current MTU; with negotiated compression they go as T_DATA_Z when
     * zlib actually pays off. Backpressure bounds the send queue.
     */
    fun sendFrame(ftype: Int, stream: Int, payload: ByteArray = ByteArray(0)) {
        val cap = dataChunk() // capture once: adaptive MTU must not move slice bounds
        if (ftype == T_DATA && compression) {
            val parts = zChunks(payload, cap)
            if (parts != null) {
                for (part in parts) sendFrame(T_DATA_Z, stream, part)
                return
            }
        }
        if (ftype == T_DATA && payload.size > cap) {
            var off = 0
            while (off < payload.size) {
                val end = min(payload.size, off + cap)
                sendFrame(ftype, stream, payload.copyOfRange(off, end))
                off = end
            }
            return
        }
        if (ftype == T_DATA) {
            val deadline = System.currentTimeMillis() + 60_000
            while (alive && !stopping &&
                (synchronized(stateLock) { outBytes } > config.queueKb.coerceIn(64, 8192) * 1024 ||
                    (peer?.unackedCount() ?: 0) > 64)
            ) {
                if (System.currentTimeMillis() > deadline) {
                    throw IOException("send queue full (backpressure timeout)")
                }
                sleepQuiet(50)
            }
        }
        synchronized(stateLock) {
            val p = peer ?: throw IOException("not connected")
            val wire = p.make(ftype, stream, payload)
            outQueue.add(wire)
            outBytes += wire.size
            for (parity in p.drainParity()) {
                outQueue.add(parity)
                outBytes += parity.size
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
            T_DATA_Z -> {
                val whole = zBuffer.feed(stream, data) ?: return
                handleFrame(T_DATA, stream, whole)
            }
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
            T_CLOSE, T_ERR -> {
                zBuffer.drop(stream)
                closeStream(stream)
            }
            else -> { /* PING/HELLO/HACK/ACK: ack state rides the next poll */ }
        }
    }

    /**
     * Poll loop: downstream data only arrives as DNS answers, so the client
     * must keep querying. Empty polls are paced (one at a time across the
     * parallel workers) so an idle tunnel does not storm resolvers; full
     * downstream answers repoll at once.
     */
    private fun pumpLoop() {
        var idle = 0
        var downFull = false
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
                outBytes -= queued.sumOf { it.size }
                outQueue.clear()
            }
            val wires = mutableListOf<ByteArray>()
            for (w in queued + currentPeer.retransmits()) {
                if (wires.none { it.contentEquals(w) }) wires.add(w)
            }

            val limit = packLimit()
            val payload = ByteArrayOutputStream()
            payload.write(currentSid)
            val rest = mutableListOf<ByteArray>()
            for (w in wires) {
                if (payload.size() == 4 && 4 + 2 + w.size > qnameCap) {
                    if (w.isNotEmpty() && w[0] == 0xF0.toByte()) continue // parity too big: drop, ARQ covers it
                    rest.add(w)
                    continue
                }
                // First wire always goes, even if it alone exceeds the MTU
                // (long OPEN hostname); exchange() still enforces qname<=240.
                if (payload.size() == 4 || payload.size() + 2 + w.size <= limit) {
                    payload.write((w.size ushr 8) and 0xFF)
                    payload.write(w.size and 0xFF)
                    payload.write(w)
                } else if (queued.any { it.contentEquals(w) }) {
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
                idle++
                val intervalMs = if (streams.isNotEmpty() || currentPeer.unackedCount() > 0) {
                    if (downFull) 0L else max(10L, min(50L, (if (lastRttMs == 0L) 100 else lastRttMs) / 2))
                } else {
                    min(config.keepaliveMs, 100L * (1L shl min(idle, 6)))
                }
                var waitMs = 0L
                synchronized(emptyPollLock) {
                    val now = System.currentTimeMillis()
                    waitMs = lastEmptyPollMs + intervalMs - now
                    if (waitMs <= 0) lastEmptyPollMs = now
                }
                if (waitMs > 0) {
                    if (queued.isNotEmpty()) {
                        synchronized(stateLock) {
                            outQueue.addAll(0, queued)
                            outBytes += queued.sumOf { it.size }
                        }
                    }
                    sleepQuiet(min(waitMs, 250))
                    continue
                }
            } else {
                idle = 0
            }
            // Fresh ACK frame (sentinel seq, loss is harmless) so the
            // server learns downstream acks and stops retransmitting.
            val ackWire = currentPeer.ackOnly()
            if (payload.size() + 2 + ackWire.size <= limit) {
                payload.write((ackWire.size ushr 8) and 0xFF)
                payload.write(ackWire.size and 0xFF)
                payload.write(ackWire)
            }
            // Nonce padding: a bare sid poll has an identical qname and
            // minimum-TTL resolvers would answer from cache without
            // forwarding our ack. 0xFFFF length stops server parsing.
            if (payload.size() + 6 <= limit) {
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
                        lastError = text.take(200)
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
                        var deliveredAny = false
                        // Serialize receive+dispatch across parallel workers,
                        // or stream bytes could reach the socket out of order.
                        synchronized(deliverLock) {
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
                                    continue // auth failure / duplicate
                                }
                                for (frame in delivered) {
                                    deliveredAny = true
                                    handleFrame(frame.ftype, frame.stream, frame.payload)
                                }
                            }
                        }
                        downFull = down.size > 400
                        if (deliveredAny) idle = 0
                    }
                }
            } catch (e: Exception) {
                if (stopping) break
                errorCount.incrementAndGet()
                lastError = (e.message ?: "exchange failed").take(200)
                // Wires stay in Peer.unacked and are retransmitted; queued
                // wires that were packed go back for the next poll.
                val back = wires.filter { w -> queued.any { it.contentEquals(w) } }
                if (back.isNotEmpty()) {
                    synchronized(stateLock) {
                        outQueue.addAll(0, back)
                        outBytes += back.sumOf { it.size }
                    }
                }
                sleepQuiet(150 + random.nextInt(150).toLong())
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

        /** Qtype rotation order, mirrors panel.cfg_for(). NULL/SVCB are
         *  selectable but not default (many filtered resolvers drop them). */
        val DEFAULT_QUERY_TYPES: List<String> =
            listOf("TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A")

        val ALL_QUERY_TYPES: List<String> =
            listOf("TXT", "NULL", "HTTPS", "SVCB", "AAAA", "CNAME", "MX", "SRV", "A")

        val DEFAULT_DOH: List<String> = listOf(
            "https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"
        )
        val DEFAULT_DOT: List<String> = listOf("dns.google:853", "one.one.one.one:853")
        val IR_RESOLVERS: List<String> = listOf(
            "217.218.127.127", "217.218.155.155", "185.51.200.2", "178.22.122.100",
            "185.55.226.26", "5.202.100.100", "85.15.1.14", "2.188.21.20"
        )
        val GLOBAL_RESOLVERS: List<String> =
            listOf("8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.4.4", "1.0.0.1")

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
            fun bool(key: String, default: Boolean): Boolean =
                (root[key] as? Boolean) ?: default
            fun clamp(key: String, lo: Int, hi: Int, default: Int): Int =
                long(key, default.toLong()).toInt().coerceIn(lo, hi)

            val pubkey = base64UrlDecode(str("pubkey"))
            require(pubkey.size == 32) { "config pubkey must decode to 32 bytes" }
            val domain = str("domain").trim().trim('.')
            require(domain.isNotEmpty()) { "config domain is empty" }
            require(str("token").isNotEmpty()) { "config token is empty" }

            val resolverMode = str("resolver_mode", "mixed").lowercase()
                .takeIf { it in setOf("mixed", "ir", "global", "custom") } ?: "mixed"
            val resolvers = strList("resolvers").filter { it.isNotBlank() }.ifEmpty {
                when (resolverMode) {
                    "ir" -> IR_RESOLVERS
                    "global" -> GLOBAL_RESOLVERS
                    "custom" -> DEFAULT_RESOLVERS
                    else -> IR_RESOLVERS + GLOBAL_RESOLVERS
                }
            }
            val queryTypes = strList("query_types")
                .map { it.trim().uppercase() }.filter { it in QTYPES }.distinct()
                .ifEmpty { DEFAULT_QUERY_TYPES }
            val transportRaw = str("dns_tcp").ifEmpty { str("transport", "auto") }.lowercase()
            val dnsTcp = when (transportRaw) {
                "off" -> "udp"
                "only" -> "tcp"
                "on" -> "auto"
                "auto", "udp", "tcp", "doh", "dot" -> transportRaw
                else -> "auto"
            }
            val mtu = clamp("mtu", 50, 220, 110)
            return TirexNetDnsConfig(
                name = str("name"),
                domain = domain,
                pubkey = pubkey,
                token = str("token"),
                resolvers = resolvers,
                queryTypes = queryTypes,
                mtu = mtu,
                dnsTcp = dnsTcp,
                mode = str("mode", "nin"),
                version = long("v", 1).toInt(),
                quota = long("quota"),
                expiry = long("expiry"),
                mtuMin = clamp("mtu_min", 50, mtu, 70),
                mtuMax = clamp("mtu_max", mtu, 220, 180),
                mtuMode = if (str("mtu_mode", "auto").lowercase() == "fixed") "fixed" else "auto",
                parallel = clamp("parallel", 1, 6, 2),
                hedgeMs = clamp("hedge_ms", 0, 5000, 350),
                fec = clamp("fec", 0, 16, 4),
                keepaliveMs = long("keepalive_ms", 15_000).coerceIn(2_000, 120_000),
                resolverMode = resolverMode,
                doh = if (root.containsKey("doh"))
                    strList("doh").filter { it.startsWith("https://", true) } else DEFAULT_DOH,
                dot = if (root.containsKey("dot"))
                    strList("dot").filter { it.isNotBlank() } else DEFAULT_DOT,
                compression = bool("compression", true),
                caseRandomize = bool("case_randomize", false),
                discovery = bool("discovery", false),
                resumeGraceMs = long("resume_grace_ms", 20_000).coerceIn(0, 120_000),
                queueKb = clamp("queue_kb", 64, 8192, 512)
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
                "\"mtu\":${config.mtu},\"mtu_min\":${config.mtuMin}," +
                "\"mtu_max\":${config.mtuMax},\"mtu_mode\":${q(config.mtuMode)}," +
                "\"parallel\":${config.parallel},\"hedge_ms\":${config.hedgeMs}," +
                "\"fec\":${config.fec},\"keepalive_ms\":${config.keepaliveMs}," +
                "\"dns_tcp\":${q(config.dnsTcp)},\"transport\":${q(config.dnsTcp)}," +
                "\"mode\":${q(config.mode)},\"resolver_mode\":${q(config.resolverMode)}," +
                "\"doh\":${arr(config.doh)},\"dot\":${arr(config.dot)}," +
                "\"compression\":${config.compression}," +
                "\"case_randomize\":${config.caseRandomize}," +
                "\"discovery\":${config.discovery}," +
                "\"resume_grace_ms\":${config.resumeGraceMs}," +
                "\"queue_kb\":${config.queueKb}," +
                "\"quota\":${config.quota},\"expiry\":${config.expiry}}"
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
            // v3: NULL/SVCB selectable, defaults stay backward compatible.
            val v3 = parseUri(toUri(TirexNetDnsConfig(name = "alice", domain = "t.test", pubkey = key, token = "tx_abc", queryTypes = listOf("NULL", "SVCB", "A"))))
            if (v3.queryTypes != listOf("NULL", "SVCB", "A")) {
                throw AssertionError("selfTest v3 query types mismatch")
            }
            // Compression chunks reassemble exactly.
            val payload = ByteArray(500) { (it % 7).toByte() }
            val parts = zChunks(payload, 64)
                ?: throw AssertionError("selfTest zChunks returned null")
            val zb = ZBuffer()
            var whole: ByteArray? = null
            for (part in parts) zb.feed(1, part)?.let { whole = it }
            if (whole == null || !whole.contentEquals(payload)) {
                throw AssertionError("selfTest compression round-trip mismatch")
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
    private val rawBuf = HashMap<Long, ByteArray>()
    private val unacked = HashMap<Long, Unacked>()
    private val fecGroup = mutableListOf<Pair<Long, ByteArray>>()
    private val parityQueue = mutableListOf<ByteArray>()
    private var srttSec: Double? = null
    private var rttvarSec: Double = 0.0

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

    /** Jacobson/Karels adaptive RTO, clamped like the reference. */
    private fun rtoMs(): Long {
        val srtt = srttSec ?: return 1200
        return (max(0.35, min(4.0, srtt + 4 * rttvarSec)) * 1000).toLong()
    }

    fun unackedCount(): Int = synchronized(lock) { unacked.size }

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
                if (fecN > 0) {
                    fecGroup.add(mySeq to wire)
                    if (fecGroup.size >= fecN) {
                        parityQueue.add(parityWire(fecGroup))
                        fecGroup.clear()
                    }
                }
            }
            return wire
        }
    }

    private fun parityWire(group: List<Pair<Long, ByteArray>>): ByteArray {
        val m = group.maxOf { it.second.size }
        val acc = ByteArray(m)
        for ((_, w) in group) {
            for (i in w.indices) acc[i] = (acc[i].toInt() xor w[i].toInt()).toByte()
        }
        return ByteArrayOutputStream().apply {
            write(0xF0)
            writeU32(group.first().first)
            write(group.size)
            for ((_, w) in group) writeU16(w.size)
            write(acc)
        }.toByteArray()
    }

    fun drainParity(): List<ByteArray> = synchronized(lock) {
        val out = parityQueue.toList()
        parityQueue.clear()
        out
    }

    fun ackOnly(): ByteArray = make(T_ACK, 0, ByteArray(0), reliable = false)

    private fun ackLocked(ack: Long, ackBits: Long) {
        val now = System.currentTimeMillis()
        val done = unacked.keys.filter { s ->
            s < ack || (s in ack until ack + 32 &&
                ((ackBits ushr (s - ack).toInt()) and 1L) == 1L)
        }
        for (s in done) {
            val u = unacked.remove(s) ?: continue
            if (u.retries == 0) { // Karn: only sample never-retransmitted wires
                val r = max(0.001, (now - u.sentAtMs) / 1000.0)
                val srtt = srttSec
                if (srtt == null) {
                    srttSec = r
                    rttvarSec = r / 2
                } else {
                    rttvarSec = 0.75 * rttvarSec + 0.25 * kotlin.math.abs(srtt - r)
                    srttSec = 0.875 * srtt + 0.125 * r
                }
            }
        }
        // Later wires acked but this one missing: dup-ack gap. Parallel
        // polls reorder upstream wires, so require several dup-acks AND
        // the wire to be older than half an RTT before fast retransmit.
        for ((s, u) in unacked) {
            if (s in ack until ack + 32 &&
                (ackBits ushr max(0, (s - ack + 1).toInt())) != 0L
            ) {
                u.dupAcks++
                val halfRttMs = max(80.0, (srttSec ?: 0.3) * 500)
                if (u.dupAcks >= 4 && now - u.sentAtMs > halfRttMs) u.fast = true
            }
        }
    }

    /**
     * Authenticate and buffer one wire; returns frames delivered in order.
     * Parity wires may recover exactly one missing wire of their group.
     * Throws on auth failure / malformed wire; duplicates deliver nothing.
     */
    fun receive(wire: ByteArray): List<Frame> {
        if (wire.isNotEmpty() && wire[0] == 0xF0.toByte()) return receiveParity(wire)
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
            ackLocked(ack, ackBits)
            if (frameSeq == 0xFFFFFFFFL) {
                return listOf(Frame(ftype, stream, payload))
            }
            if (frameSeq < recvNext || recvBuf.containsKey(frameSeq)) return emptyList()
            // Ordered delivery with a bounded reorder window. (Seq is u32;
            // wrap after 4B frames is not handled, same as the reference.)
            if (frameSeq - recvNext <= 4096) {
                recvBuf[frameSeq] = Frame(ftype, stream, payload)
                rawBuf[frameSeq] = wire
            }
            val out = mutableListOf<Frame>()
            while (true) {
                val next = recvBuf.remove(recvNext) ?: break
                out.add(next)
                recvNext++
            }
            rawBuf.keys.removeAll { it < recvNext - 128 }
            return out
        }
    }

    private fun receiveParity(wire: ByteArray): List<Frame> {
        val recovered = synchronized(lock) {
            try {
                if (wire.size < 6) return emptyList()
                val base = u32be(wire, 1)
                val count = wire[5].toInt() and 0xFF
                if (count < 2 || count > 16 || wire.size < 6 + 2 * count) {
                    return emptyList()
                }
                val lens = (0 until count).map { u16be(wire, 6 + 2 * it) }
                val body = wire.copyOfRange(6 + 2 * count, wire.size)
                if (body.size < (lens.maxOrNull() ?: 0)) return emptyList()
                val missing = (0 until count).map { base + it }
                    .filter { it >= recvNext && it !in rawBuf }
                val have = (0 until count).map { base + it }.filter { it in rawBuf }
                if (missing.size != 1 || have.size != count - 1) return emptyList()
                val acc = body.copyOf(lens.maxOrNull() ?: 0)
                for (s in have) {
                    val w = rawBuf.getValue(s)
                    for (i in w.indices) acc[i] = (acc[i].toInt() xor w[i].toInt()).toByte()
                }
                acc.copyOf(lens[(missing[0] - base).toInt()])
            } catch (_: Exception) {
                return emptyList()
            }
        }
        return try { receive(recovered) } catch (_: Exception) { emptyList() }
    }

    /** Wires whose adaptive RTO expired (or fast-retransmit due), capped. */
    fun retransmits(cap: Int = 3): List<ByteArray> {
        val now = System.currentTimeMillis()
        val base = rtoMs()
        synchronized(lock) {
            val out = mutableListOf<ByteArray>()
            for (s in unacked.keys.sorted()) {
                val u = unacked.getValue(s)
                val due = u.fast ||
                    now - u.sentAtMs > base * Math.pow(1.5, min(u.retries, 4).toDouble())
                if (due && out.size < cap) {
                    u.sentAtMs = now
                    u.retries++
                    u.fast = false
                    u.dupAcks = 0
                    out.add(u.wire)
                }
            }
            return out
        }
    }
}

// ---------------------------------------------------------------------------
// Negotiated compression (v3, TX2H only): zlib T_DATA_Z chunks
// ---------------------------------------------------------------------------

/** Compress whole payload, split into T_DATA_Z payloads (flag 1 = last).
 *  Returns null when compression does not pay off. */
private fun zChunks(payload: ByteArray, cap: Int): List<ByteArray>? {
    if (payload.size < 64) return null
    val deflater = Deflater(1)
    val comp = try {
        deflater.setInput(payload)
        deflater.finish()
        val buf = ByteArray(payload.size + 64)
        val n = deflater.deflate(buf)
        if (!deflater.finished()) return null
        buf.copyOf(n)
    } finally {
        deflater.end()
    }
    if (comp.size >= payload.size * 0.92) return null
    val step = max(16, cap - 1)
    val parts = mutableListOf<ByteArray>()
    var off = 0
    while (off < comp.size) {
        val end = min(comp.size, off + step)
        val last = end == comp.size
        parts.add(byteArrayOf(if (last) 1 else 0) + comp.copyOfRange(off, end))
        off = end
    }
    return parts
}

/** Reassemble T_DATA_Z chunks per stream (ordered delivery guarantees
 *  sequence). Bounded: a stream buffering >1MB compressed is dropped. */
private class ZBuffer {
    private val buf = ConcurrentHashMap<Int, ByteArrayOutputStream>()

    fun feed(stream: Int, payload: ByteArray): ByteArray? {
        if (payload.isEmpty()) return null
        val last = (payload[0].toInt() and 1) == 1
        val cur = buf.getOrPut(stream) { ByteArrayOutputStream() }
        synchronized(cur) {
            cur.write(payload, 1, payload.size - 1)
            if (cur.size() > 1_048_576) {
                buf.remove(stream)
                return null
            }
            if (!last) return null
            buf.remove(stream)
            val inflater = Inflater()
            return try {
                inflater.setInput(cur.toByteArray())
                val out = ByteArray(1_048_576)
                val n = inflater.inflate(out)
                if (!inflater.finished() && inflater.needsInput()) null
                else out.copyOf(n)
            } catch (_: Exception) {
                null
            } finally {
                inflater.end()
            }
        }
    }

    fun drop(stream: Int) {
        buf.remove(stream)
    }
}

// ---------------------------------------------------------------------------
// Protocol constants
// ---------------------------------------------------------------------------

private val QTYPES: Map<String, Int> = mapOf(
    "A" to 1, "CNAME" to 5, "NULL" to 10, "MX" to 15, "TXT" to 16,
    "AAAA" to 28, "SRV" to 33, "SVCB" to 64, "HTTPS" to 65
)
private val RTYPES: Map<Int, String> = QTYPES.entries.associate { it.value to it.key }
/** Downstream capacity per qtype code (mirrors client.py QCAP). */
private val QCAP: Map<Int, Int> = mapOf(
    16 to 880, 10 to 880, 64 to 290, 65 to 290, 28 to 225,
    5 to 88, 15 to 88, 33 to 88, 1 to 120
)
/** Compact TX2H feats codes. */
private val QCODE: Map<String, String> = mapOf(
    "TXT" to "T", "NULL" to "N", "HTTPS" to "H", "SVCB" to "S",
    "AAAA" to "6", "CNAME" to "C", "MX" to "M", "SRV" to "R", "A" to "A"
)
private const val T_HELLO = 1
private const val T_HACK = 2
private const val T_OPEN = 3
private const val T_DATA = 4
private const val T_CLOSE = 5
private const val T_PING = 6
private const val T_ACK = 7
private const val T_ERR = 8
private const val T_DATA_Z = 9 // v3 zlib DATA, only after TX2H negotiation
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

/** Upstream payload -> "<base32hex labels>.<domain>", labels <= 50 chars.
 *  Optional 0x20 case randomization of the encoded labels. */
private fun labels(
    data: ByteArray, domain: String,
    caseRandomize: Boolean = false, random: SecureRandom? = null
): String {
    var enc = b32Encode(data)
    if (caseRandomize && random != null) {
        enc = enc.map { c ->
            if (c.isLetter() && random.nextBoolean()) c.uppercaseChar() else c
        }.joinToString("")
    }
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
 * Indexed (v3/TX2H): multi-record types carry a 1-byte sequence index,
 * because public resolvers may reorder an RRset; records are sorted by it.
 */
private fun decodeAnswers(msg: ByteArray, indexed: Boolean = false): ByteArray {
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
    val parts = mutableListOf<Pair<Int, ByteArray>>()
    for (ans in answers) {
        if (indexed && (ans.type == 1 || ans.type == 28) && ans.rdata.isNotEmpty()) {
            parts.add((ans.rdata[0].toInt() and 0xFF) to
                ans.rdata.copyOfRange(1, ans.rdata.size))
            continue
        }
        if (indexed && ans.type in setOf(5, 15, 33)) {
            val start = ans.rdataOffset + when (ans.type) {
                15 -> 2
                33 -> 6
                else -> 0
            }
            val (target, _) = readDnsName(msg, start)
            val raw = unlabels(target, "tirexnet.invalid")
            if (raw.isNotEmpty()) {
                parts.add((raw[0].toInt() and 0xFF) to raw.copyOfRange(1, raw.size))
            }
            continue
        }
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
            64, 65 -> { // SVCB / HTTPS: priority2 + root1 + key2 + len2 + data
                if (ans.rdata.size > 7) {
                    out.write(ans.rdata, 7, ans.rdata.size - 7)
                }
            }
            10 -> out.write(ans.rdata) // NULL: raw bytes
            else -> { /* OPT and anything else: ignore */ }
        }
    }
    if (parts.isNotEmpty()) {
        val joined = ByteArrayOutputStream()
        for ((_, chunk) in parts.sortedBy { it.first }) joined.write(chunk)
        return joined.toByteArray()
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
