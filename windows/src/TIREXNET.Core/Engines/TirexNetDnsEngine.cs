// TirexNetDnsEngine.cs - TIREXNET DNS tunnel client engine (Windows / C#).
//
// Self-contained single file: no NuGet packages, only the .NET base class
// library. Implements the client side of the protocol defined by the Python
// reference in tirexnet_dns/{crypto,engine,client,server}.py:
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
//              reliable ordered delivery, adaptive RTO + fast retransmit,
//              0xF0 XOR FEC parity recovers one lost wire per group (v2,
//              wire-compatible with v1: parity is ignored by v1 peers).
//   transport  upstream bytes -> base32hex (0-9a-v, no padding) in <=50-char
//              labels under the config domain; downstream bytes decoded from
//              TXT / AAAA / HTTPS / CNAME / MX / SRV / A answers; exactly the
//              selected query_types are used (handshake, scan and tunnel),
//              weighted by live qtype quality. Queries go to the best-scored
//              resolvers (top 4, cooldowns), UDP then TCP/53 then DoH unless
//              dns_tcp says otherwise. Parallel poll workers, adaptive MTU,
//              backpressure. EDNS0 with 1232-byte UDP size.
//   payload    upstream query payload = sid4 || {len u16BE || wire}*  (<= mtu)
//              downstream answer payload = {len u16BE || wire}*
//   local      SOCKS5 (no-auth, CONNECT, IPv4/domain/IPv6) on 127.0.0.1:1080.
//
// Platform notes:
//   * Requires .NET 6 or newer (net6.0 / net8.0, plain or -windows). It does
//     NOT compile on .NET Framework: BigInteger unsigned/little-endian
//     conversions, CryptographicOperations.FixedTimeEquals and
//     System.Text.Json are used. No other dependencies.
//   * X25519/Poly1305 use BigInteger: correct but not constant-time. The
//     ephemeral key is per-session; treat this as obfuscation-grade timing
//     resistance, not a side-channel-hardened implementation. (The BCL
//     ChaCha20Poly1305 / HKDF classes are deliberately not used so the file
//     behaves identically on every supported runtime.)
//   * Connect()/StartSocks() block on network I/O; use StartSocksAsync()
//     from a UI thread. The SOCKS5 listener binds loopback by default, so
//     no Windows Firewall inbound rule is needed.
//
// Usage:
//   using var engine = new TirexNetDnsEngine(uri); // uri starts tirexnet://
//   engine.StartSocks(1080);                       // handshake + SOCKS5
//   // ... point the proxy/VPN core at SOCKS5 127.0.0.1:1080 ...
//   engine.Stop();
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

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace TirexNet.Dns
{
    /// <summary>Parsed tirexnet:// configuration. Mirrors panel.cfg_for().</summary>
    public sealed class TirexNetDnsConfig
    {
        public string Name { get; set; } = "";
        public string Domain { get; set; } = "";
        /// <summary>32-byte X25519 server public key (pinned by the config).</summary>
        public byte[] Pubkey { get; set; } = Array.Empty<byte>();
        public string Token { get; set; } = "";
        public List<string> Resolvers { get; set; } =
            TirexNetDnsEngine.DefaultResolvers.ToList();
        public List<string> QueryTypes { get; set; } =
            TirexNetDnsEngine.DefaultQueryTypes.ToList();
        public int Mtu { get; set; } = 110;
        /// <summary>"auto" | "on" (UDP then TCP) | "only" (TCP) | "off" (UDP).</summary>
        public string DnsTcp { get; set; } = "auto";
        public string Mode { get; set; } = "nin";
        public int Version { get; set; } = 1;
        public long Quota { get; set; }
        public long Expiry { get; set; }
        /// <summary>Optional DoH endpoints (https://…/dns-query), tried after UDP/TCP.</summary>
        public List<string> Doh { get; set; } = new List<string>();
        /// <summary>Parallel poll workers (1-8). Wire-compatible with v1 servers.</summary>
        public int Parallel { get; set; } = 3;
        /// <summary>XOR FEC parity group size (0 = off, default 4 like Android/Python v2).</summary>
        public int Fec { get; set; } = 4;
        public int MtuMin { get; set; } = 50;
        public int MtuMax { get; set; } = 512;
    }

    public sealed class TirexNetDnsEngine : IDisposable
    {
        public sealed class SessionInfo
        {
            internal SessionInfo(string sidHex, long quota, long used, long expiry)
            {
                SidHex = sidHex;
                Quota = quota;
                Used = used;
                Expiry = expiry;
            }
            public string SidHex { get; }
            public long Quota { get; }
            public long Used { get; }
            public long Expiry { get; }
        }

        public sealed class ScanResult
        {
            internal ScanResult(string resolver, bool ok, long rttMs, string note)
            {
                Resolver = resolver;
                Ok = ok;
                RttMs = rttMs;
                Note = note;
            }
            public string Resolver { get; }
            public bool Ok { get; }
            public long RttMs { get; }
            public string Note { get; }
        }

        /// <summary>Domestic (NIN) resolvers first, then global; mirrors client.py.</summary>
        public static readonly IReadOnlyList<string> DefaultResolvers = new[]
        {
            "217.218.127.127", "217.218.155.155", "185.51.200.2", "178.22.122.100",
            "185.55.226.26", "5.202.100.100", "85.15.1.14", "2.188.21.20",
            "8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.4.4", "1.0.0.1"
        };

        /// <summary>Qtype rotation order, mirrors panel.cfg_for().</summary>
        public static readonly IReadOnlyList<string> DefaultQueryTypes = new[]
        {
            "TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A"
        };

        private static readonly Dictionary<string, int> QTypes =
            new Dictionary<string, int>
            {
                { "A", 1 }, { "CNAME", 5 }, { "NULL", 10 }, { "MX", 15 },
                { "TXT", 16 }, { "AAAA", 28 }, { "SRV", 33 }, { "HTTPS", 65 }
            };

        private const int THello = 1;
        private const int THack = 2;
        private const int TOpen = 3;
        private const int TData = 4;
        private const int TClose = 5;
        private const int TPing = 6;
        private const int TAck = 7;
        private const int TErr = 8;

        private static readonly byte[] AadFrame = Encoding.ASCII.GetBytes("tirexnet");
        private static readonly byte[] AadHello = Encoding.ASCII.GetBytes("tirexnet-hello");
        private static readonly byte[] Basepoint = MakeBasepoint();

        private static byte[] MakeBasepoint()
        {
            var b = new byte[32];
            b[0] = 9;
            return b;
        }

        /// <summary>Optional log sink; called from engine threads.</summary>
        public Action<string>? OnLog { get; set; }

        private long _bytesUp;
        private long _bytesDown;
        private long _queries;
        public long BytesUp => Interlocked.Read(ref _bytesUp);
        public long BytesDown => Interlocked.Read(ref _bytesDown);
        public long Queries => Interlocked.Read(ref _queries);

        public SessionInfo? CurrentSession { get; private set; }
        public bool IsConnected => _peer != null && _alive && !_reconnecting;

        // Truthful live status (mirrors Python client.status()).
        public string State { get; private set; } = "idle";
        public string LastError { get; private set; } = "";
        public string LastResolver { get; private set; } = "";
        public string LastTransport { get; private set; } = "";
        public string LastQType { get; private set; } = "";
        public long LastRttMs { get; private set; }
        public long Reconnects => Interlocked.Read(ref _reconnects);
        public long Errors => Interlocked.Read(ref _errors);
        public int CurrentMtu => Volatile.Read(ref _mtu);
        public IReadOnlyList<string> SelectedQueryTypes => _qtypeNames;
        private long _reconnects;
        private long _errors;
        private volatile bool _reconnecting;

        private readonly TirexNetDnsConfig _config;
        private readonly RandomNumberGenerator _rng = RandomNumberGenerator.Create();
        private readonly List<Resolver> _resolvers;
        private readonly List<int> _qtypeCodes;
        private readonly List<string> _qtypeNames;
        private readonly Dictionary<int, double> _qquality = new Dictionary<int, double>();
        private readonly int _packLimit;
        private readonly int _mtuMin;
        private int _mtu;
        private int _mtuStreak;
        private int DataChunk => Math.Max(16, Volatile.Read(ref _mtu) - 41);
        private long _outBytes;
        private const long OutCapBytes = 512 * 1024;

        private readonly object _lifecycleLock = new object();
        private readonly object _stateLock = new object();
        private volatile Peer? _peer;
        private volatile byte[]? _sid;
        private readonly List<byte[]> _outQueue = new List<byte[]>(); // _stateLock
        private int _nextStreamId = 1;                                  // _stateLock
        private int _qi;                                                // qtype rotation
        private int _handshakeAttempt;                                  // handshake qtype fallback

        private readonly ConcurrentDictionary<int, TcpClient> _streams =
            new ConcurrentDictionary<int, TcpClient>();
        private readonly ConcurrentDictionary<Socket, byte> _activeSockets =
            new ConcurrentDictionary<Socket, byte>();

        private volatile bool _alive;
        private volatile bool _stopping;
        private readonly List<Thread> _pumpThreads = new List<Thread>();
        private TcpListener? _socksListener;
        private Thread? _acceptThread;

        public TirexNetDnsEngine(TirexNetDnsConfig config)
        {
            _config = config ?? throw new ArgumentNullException(nameof(config));
            if (string.IsNullOrWhiteSpace(config.Domain))
                throw new ArgumentException("config domain is empty");
            if (string.IsNullOrEmpty(config.Token))
                throw new ArgumentException("config token is empty");
            if (config.Pubkey == null || config.Pubkey.Length != 32)
                throw new ArgumentException("config pubkey must be 32 bytes");

            _resolvers = (config.Resolvers ?? new List<string>())
                .Where(r => !string.IsNullOrWhiteSpace(r))
                .Select(r => r.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(r => new Resolver(r))
                .ToList();
            if (_resolvers.Count == 0)
                _resolvers = DefaultResolvers.Select(r => new Resolver(r)).ToList();

            // Exactly the selected query types are used — handshake, scan and
            // tunnel alike. An empty/invalid selection is a clear error, never
            // a silent fallback to types the user did not choose.
            var requested = (config.QueryTypes ?? new List<string>())
                .Select(q => (q ?? "").Trim().ToUpperInvariant())
                .Where(q => q.Length > 0)
                .Distinct()
                .ToList();
            var unknown = requested.Where(q => !QTypes.ContainsKey(q)).ToList();
            if (unknown.Count > 0)
                throw new ArgumentException(
                    "unknown query_types: " + string.Join(", ", unknown) +
                    " (use TXT, AAAA, HTTPS, CNAME, MX, SRV, A or NULL)");
            if (requested.Count == 0)
                throw new ArgumentException(
                    "no query_types selected: select at least one of TXT, AAAA, HTTPS, CNAME, MX, SRV, A");
            _qtypeNames = requested;
            _qtypeCodes = requested.Select(q => QTypes[q]).ToList();
            foreach (int code in _qtypeCodes) _qquality[code] = 0.7;

            // Largest upstream payload (sid + length-prefixed wires) that both
            // honours the configured mtu and keeps the qname within 240 chars.
            int chars = 240 - config.Domain.Length - 1;
            int byQname = Math.Max(50, chars * 5 / 8 - 2);
            _packLimit = Math.Min(Math.Max(50, config.MtuMax), byQname);
            _mtuMin = Math.Min(Math.Max(50, config.MtuMin), _packLimit);
            _mtu = Math.Max(_mtuMin, Math.Min(Math.Max(50, config.Mtu), _packLimit));
        }

        /// <summary>Convenience constructor taking a tirexnet:// URI directly.</summary>
        public TirexNetDnsEngine(string uri) : this(ParseUri(uri))
        {
        }

        private void Log(string msg)
        {
            try { OnLog?.Invoke(msg); }
            catch { /* logging must never break the engine */ }
        }

        // -- lifecycle -------------------------------------------------------

        /// <summary>
        /// Perform the TX1H/TX1A handshake and start the poll pump.
        /// Blocking network I/O; returns the session info from the server.
        /// </summary>
        public SessionInfo Connect()
        {
            lock (_lifecycleLock)
            {
                if (IsConnected && CurrentSession != null) return CurrentSession;
                _stopping = false;
                State = "connecting";
                SessionInfo? info = null;
                Exception? lastError = null;
                for (int attempt = 0; attempt < 10; attempt++)
                {
                    try
                    {
                        info = Handshake();
                        break;
                    }
                    catch (Exception e)
                    {
                        if (e.Message.Contains("server rejected")) throw;
                        lastError = e;
                    }
                }
                if (info == null)
                {
                    State = "error";
                    LastError = lastError?.Message ?? "handshake failed";
                    throw lastError ?? new IOException("handshake failed");
                }
                _alive = true;
                State = "connected";
                int workers = Math.Clamp(_config.Parallel, 1, 8);
                _pumpThreads.RemoveAll(th => !th.IsAlive);
                while (_pumpThreads.Count < workers)
                {
                    var th = new Thread(PumpLoop)
                    {
                        IsBackground = true,
                        Name = "tirexnet-dns-pump-" + _pumpThreads.Count
                    };
                    _pumpThreads.Add(th);
                    th.Start();
                }
                return info;
            }
        }

        /// <summary>
        /// Handshake (if needed) + start the local SOCKS5 listener. Blocking
        /// only for the handshake; returns the bound port.
        /// </summary>
        public int StartSocks(int port = 1080, string host = "127.0.0.1")
        {
            lock (_lifecycleLock)
            {
                if (!IsConnected) Connect();
                if (_socksListener != null)
                    return ((IPEndPoint)_socksListener.LocalEndpoint).Port;

                IPAddress address = IPAddress.TryParse(host, out IPAddress? parsed)
                    ? parsed
                    : System.Net.Dns.GetHostAddresses(host)[0];
                var listener = new TcpListener(address, port);
                listener.Start();
                _socksListener = listener;
                _acceptThread = new Thread(() => AcceptLoop(listener))
                {
                    IsBackground = true,
                    Name = "tirexnet-dns-socks"
                };
                _acceptThread.Start();
                int bound = ((IPEndPoint)listener.LocalEndpoint).Port;
                Log($"TIREXNET DNS SOCKS5 {host}:{bound}");
                return bound;
            }
        }

        /// <summary>Non-blocking StartSocks() for UI threads.</summary>
        public Task<int> StartSocksAsync(int port = 1080, string host = "127.0.0.1")
        {
            return Task.Run(() => StartSocks(port, host));
        }

        /// <summary>Stop pump, SOCKS5 listener and all streams. Idempotent.</summary>
        public void Stop()
        {
            _stopping = true;
            _alive = false;
            try { _socksListener?.Stop(); } catch { }
            _socksListener = null;
            foreach (TcpClient client in _streams.Values)
            {
                try { client.Close(); } catch { }
            }
            _streams.Clear();
            foreach (Socket socket in _activeSockets.Keys)
            {
                try { socket.Close(); } catch { }
            }
            lock (_stateLock)
            {
                _peer = null;
                _sid = null;
                _outQueue.Clear();
            }
            CurrentSession = null;
            State = "stopped";
            foreach (Thread pump in _pumpThreads.ToArray())
            {
                if (pump == Thread.CurrentThread) continue;
                pump.Interrupt();
                pump.Join(2000);
            }
            _pumpThreads.Clear();
            _acceptThread = null;
        }

        public void Dispose()
        {
            Stop();
            _rng.Dispose();
        }

        // -- handshake -------------------------------------------------------

        private SessionInfo Handshake()
        {
            var priv = new byte[32];
            _rng.GetBytes(priv);
            try
            {
                byte[] pub = X25519(priv, Basepoint);
                byte[] shared = X25519(priv, _config.Pubkey);
                if (shared.All(b => b == 0))
                    throw new IOException("bad server pubkey (all-zero X25519 output)");
                byte[] helloKey = HkdfSha256(shared,
                    info: Encoding.UTF8.GetBytes("hello"), n: 32);

                byte[] wire;
                using (var ms = new MemoryStream())
                {
                    ms.Write(Encoding.ASCII.GetBytes("TX1H"), 0, 4);
                    ms.Write(pub, 0, pub.Length);
                    byte[] sealedToken = ChaChaPolySeal(helloKey, new byte[12],
                        Encoding.UTF8.GetBytes(_config.Token), AadHello);
                    ms.Write(sealedToken, 0, sealedToken.Length);
                    wire = ms.ToArray();
                }

                // Handshake uses exactly the selected query types too, big
                // carriers first (the hello wire is large), rotating per attempt.
                string[] preference =
                {
                    "TXT", "HTTPS", "AAAA", "NULL", "CNAME", "MX", "SRV", "A"
                };
                var handshakeQtypes = preference
                    .Where(q => _qtypeNames.Contains(q))
                    .Concat(_qtypeNames)
                    .Distinct()
                    .ToList();
                string handshakeQtype =
                    handshakeQtypes[_handshakeAttempt % handshakeQtypes.Count];
                _handshakeAttempt++;
                byte[] down = Exchange(wire, QTypes[handshakeQtype],
                    d => StartsWithAscii(d, "TX1A") || StartsWithAscii(d, "TX1E"),
                    maxResolvers: _resolvers.Count, retrySame: true);
                if (StartsWithAscii(down, "TX1E"))
                    throw new IOException("server rejected handshake: " +
                        Encoding.UTF8.GetString(down));
                if (!StartsWithAscii(down, "TX1A") || down.Length < 4 + 32 + 16)
                    throw new IOException($"bad handshake response ({down.Length} bytes)");

                byte[] serverEphPub = Slice(down, 4, 32);
                var replyNonce = new byte[12];
                replyNonce[0] = 1;
                string infoJson = Encoding.UTF8.GetString(ChaChaPolyOpen(
                    helloKey, replyNonce, Slice(down, 36, down.Length - 36), AadHello));

                string sidHex;
                long quota, used, expiry;
                using (JsonDocument doc = JsonDocument.Parse(infoJson))
                {
                    JsonElement root = doc.RootElement;
                    sidHex = GetString(root, "sid", "");
                    quota = GetLong(root, "quota", 0);
                    used = GetLong(root, "used", 0);
                    expiry = GetLong(root, "expiry", 0);
                }
                if (sidHex.Length == 0)
                    throw new IOException("handshake info missing sid");
                byte[] newSid = HexDecode(sidHex);
                if (newSid.Length != 4)
                    throw new IOException($"bad sid length {newSid.Length}");

                byte[] sessionShared = X25519(priv, serverEphPub);
                if (sessionShared.All(b => b == 0))
                    throw new IOException("bad server ephemeral key");
                byte[] tokenBytes = Encoding.UTF8.GetBytes(_config.Token);
                byte[] sessionInfo;
                using (var ms = new MemoryStream())
                {
                    byte[] prefix = Encoding.ASCII.GetBytes("session-");
                    ms.Write(prefix, 0, prefix.Length);
                    ms.Write(tokenBytes, 0, Math.Min(8, tokenBytes.Length));
                    sessionInfo = ms.ToArray();
                }
                byte[] keys = HkdfSha256(sessionShared, info: sessionInfo, n: 64);
                var newPeer = new Peer(Slice(keys, 0, 32), Slice(keys, 32, 32), dirSend: 0,
                    fecN: Math.Clamp(_config.Fec, 0, 16));
                Array.Clear(keys, 0, keys.Length);

                var result = new SessionInfo(sidHex, quota, used, expiry);
                lock (_stateLock)
                {
                    _peer = newPeer;
                    _sid = newSid;
                    _outQueue.Clear();
                }
                CurrentSession = result;
                Log($"handshake ok sid={sidHex} quota={quota} used={used}");
                return result;
            }
            finally
            {
                Array.Clear(priv, 0, priv.Length);
            }
        }

        /// <summary>Fresh handshake after the server forgot our session (jittered backoff).</summary>
        private void Reconnect()
        {
            if (_reconnecting || _stopping) return;
            _reconnecting = true;
            State = "reconnecting";
            Log("session unknown to server, re-handshaking");
            foreach (TcpClient client in _streams.Values)
            {
                try { client.Close(); } catch { }
            }
            _streams.Clear();
            lock (_stateLock) { _outQueue.Clear(); _outBytes = 0; }
            int delayMs = 200;
            try
            {
                while (!_stopping)
                {
                    try
                    {
                        Handshake();
                        Interlocked.Increment(ref _reconnects);
                        State = "connected";
                        LastError = "";
                        return;
                    }
                    catch (Exception e)
                    {
                        LastError = e.Message;
                        Interlocked.Increment(ref _errors);
                        Log($"re-handshake failed: {e.Message}");
                        var jitter = new byte[1];
                        _rng.GetBytes(jitter);
                        SleepQuiet(delayMs + jitter[0] * delayMs / 255);
                        delayMs = Math.Min(8000, delayMs * 2);
                    }
                }
            }
            finally { _reconnecting = false; }
        }

        // -- DNS exchange (multipath resolvers, UDP -> TCP/53) ---------------

        private static readonly Dictionary<int, int> QCap = new Dictionary<int, int>
        {
            { 16, 880 }, { 65, 290 }, { 28, 240 }, { 5, 88 },
            { 15, 88 }, { 33, 88 }, { 1, 60 }, { 10, 880 }
        };

        /// <summary>Weighted rotation over exactly the selected qtypes (Python _pick_qtype).</summary>
        private int PickQType(int? forced)
        {
            if (forced.HasValue) return forced.Value;
            int qi = Interlocked.Increment(ref _qi);
            var big = _qtypeCodes.Where(c => QCap.GetValueOrDefault(c) >= 240).ToList();
            var pool = (qi % 16 == 0 || big.Count == 0) ? _qtypeCodes.ToList() : big;
            lock (_qquality)
            {
                var healthy = pool.Where(c => _qquality.GetValueOrDefault(c, 0.7) > 0.35).ToList();
                if (healthy.Count > 0) pool = healthy;
            }
            var weighted = pool.ToList();
            if (pool.Contains(QTypes["TXT"]))
                weighted.AddRange(new[] { QTypes["TXT"], QTypes["TXT"], QTypes["TXT"] });
            return weighted[qi % weighted.Count];
        }

        private void QQuality(int qtype, bool ok)
        {
            lock (_qquality)
            {
                double q = _qquality.GetValueOrDefault(qtype, 0.7);
                _qquality[qtype] = ok ? q + 0.12 * (1 - q) : q * 0.6;
            }
        }

        private void MtuGood(int wireLen)
        {
            if (wireLen >= Volatile.Read(ref _mtu) - 8 && Volatile.Read(ref _mtu) < _packLimit)
            {
                if (Interlocked.Increment(ref _mtuStreak) >= 4)
                {
                    Interlocked.Exchange(ref _mtu,
                        Math.Min(_packLimit, Volatile.Read(ref _mtu) + 15));
                    Interlocked.Exchange(ref _mtuStreak, 0);
                }
            }
            else Interlocked.Exchange(ref _mtuStreak, 0);
        }

        private void MtuBad()
        {
            Interlocked.Exchange(ref _mtuStreak, 0);
            int cur = Volatile.Read(ref _mtu);
            if (cur > _mtuMin)
                Interlocked.Exchange(ref _mtu, Math.Max(_mtuMin, (int)(cur * 0.8)));
        }

        /// <summary>
        /// Send one upstream payload as a DNS query and return the decoded
        /// downstream payload. Attempts: best-scored resolvers over UDP, then
        /// TCP/53, then DoH (per dns_tcp mode), scored with cooldowns.
        /// </summary>
        private byte[] Exchange(byte[] wire, int? forcedQtype = null,
            Func<byte[], bool>? accept = null,
            int maxResolvers = 4, bool retrySame = false)
        {
            int qtype = PickQType(forcedQtype);
            string name = Labels(wire, _config.Domain);
            if (name.Length > 240)
            {
                MtuBad();
                throw new IOException($"qname too long ({name.Length}), lower mtu");
            }
            var txidBytes = new byte[2];
            _rng.GetBytes(txidBytes);
            int txid = U16BE(txidBytes, 0);
            byte[] msg = DnsQuery(name, qtype, txid);

            string mode = (_config.DnsTcp ?? "auto").ToLowerInvariant();
            var ranked = _resolvers
                .OrderByDescending(r => r.ScoreNow())
                .Take(maxResolvers)
                .ToList();
            var attempts = new List<(Resolver? Resolver, string Transport)>();
            if (mode != "only" && mode != "doh")
                attempts.AddRange(ranked.Select(r => ((Resolver?)r, "udp")));
            if (mode != "off")
                attempts.AddRange(ranked.Select(r => ((Resolver?)r, "tcp")));
            if (mode is "auto" or "on" or "doh")
                attempts.Add((null, "doh"));
            if (attempts.Count == 0)
                attempts.AddRange(ranked.Select(r => ((Resolver?)r, "udp")));

            Exception? last = null;
            foreach (var (resolver, transport) in attempts)
            {
                if (_stopping) throw new IOException("engine stopping");
                if (transport == "doh" && (_config.Doh == null || _config.Doh.Count == 0))
                    continue;
                long started = Environment.TickCount64;
                try
                {
                    byte[] resp = transport == "doh"
                        ? QueryDoh(msg, timeoutMs: 4000)
                        : QueryResolver(resolver!, msg, transport == "tcp", timeoutMs: 2500);
                    if (resp.Length < 2 || U16BE(resp, 0) != txid)
                    {
                        last = new IOException(
                            $"txid mismatch from {resolver?.Address ?? "doh"}");
                        resolver?.NoteFailure();
                        continue;
                    }
                    byte[] down = DecodeAnswers(resp);
                    if (down.Length > 0 && (accept == null || accept(down)))
                    {
                        Interlocked.Increment(ref _queries);
                        LastResolver = resolver?.Address ?? "doh";
                        LastTransport = transport;
                        LastQType = _qtypeNames[_qtypeCodes.IndexOf(qtype)];
                        LastRttMs = Environment.TickCount64 - started;
                        QQuality(qtype, true);
                        MtuGood(wire.Length);
                        return down;
                    }
                    // Empty or bogus (hijacked) answer. For pump polls do not
                    // resend the identical wire elsewhere: the server may
                    // already have consumed its downstream queue. Only the TC
                    // bit or handshake retrySame may fall through.
                    QQuality(qtype, false);
                    resolver?.NoteFailure();
                    last = new IOException(down.Length == 0
                        ? $"empty answer from {resolver?.Address ?? "doh"}"
                        : $"unexpected answer from {resolver?.Address ?? "doh"}");
                    bool truncated = resp.Length >= 4 &&
                        (U16BE(resp, 2) & 0x0200) != 0;
                    if (truncated && transport == "udp") continue;
                    if (retrySame) continue;
                    MtuBad();
                    throw last;
                }
                catch (Exception e)
                {
                    if (!retrySame && ReferenceEquals(e, last)) throw;
                    last = e;
                    resolver?.NoteFailure();
                }
            }
            MtuBad();
            Interlocked.Increment(ref _errors);
            LastError = last?.Message ?? "all resolvers failed";
            throw new IOException($"all resolvers failed: {last?.Message}", last);
        }

        private static readonly HttpClient DohClient = new HttpClient();

        /// <summary>DNS-over-HTTPS fallback (RFC 8484 GET, wire format).</summary>
        private byte[] QueryDoh(byte[] msg, int timeoutMs)
        {
            Exception? last = null;
            foreach (string endpoint in _config.Doh)
            {
                if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) ||
                    uri.Scheme != "https") continue;
                try
                {
                    string url = endpoint + (endpoint.Contains('?') ? "&" : "?") +
                                 "dns=" + Base64UrlEncode(msg);
                    using var req = new HttpRequestMessage(HttpMethod.Get, url);
                    req.Headers.Accept.ParseAdd("application/dns-message");
                    using var cts = new CancellationTokenSource(timeoutMs);
                    using var resp = DohClient.Send(req, cts.Token);
                    resp.EnsureSuccessStatusCode();
                    return resp.Content.ReadAsByteArrayAsync(cts.Token)
                        .GetAwaiter().GetResult();
                }
                catch (Exception e) { last = e; }
            }
            throw new IOException("DoH failed: " + (last?.Message ?? "no endpoint"), last);
        }

        /// <summary>One raw DNS query/response over UDP or TCP/53.</summary>
        private byte[] QueryResolver(Resolver resolver, byte[] msg, bool tcp, int timeoutMs)
        {
            long started = Environment.TickCount64;
            byte[] data;
            if (tcp)
            {
                var client = new TcpClient();
                _activeSockets[client.Client] = 0;
                try
                {
                    Task connectTask = client.ConnectAsync(resolver.Host, resolver.Port);
                    bool completed;
                    try
                    {
                        completed = connectTask.Wait(timeoutMs);
                    }
                    catch (AggregateException ex)
                    {
                        throw ex.InnerException ?? ex;
                    }
                    if (!completed)
                    {
                        // Observe the eventual fault so it is not unhandled.
                        connectTask.ContinueWith(
                            t => { var _ = t.Exception; },
                            TaskContinuationOptions.OnlyOnFaulted);
                        throw new TimeoutException(
                            $"TCP connect to {resolver.Address} timed out");
                    }
                    client.ReceiveTimeout = timeoutMs;
                    client.SendTimeout = timeoutMs;
                    client.NoDelay = true;
                    NetworkStream stream = client.GetStream();
                    stream.WriteByte((byte)(msg.Length >> 8));
                    stream.WriteByte((byte)msg.Length);
                    stream.Write(msg, 0, msg.Length);
                    stream.Flush();
                    byte[] hdr = ReadExact(stream, 2);
                    data = ReadExact(stream, U16BE(hdr, 0));
                }
                finally
                {
                    _activeSockets.TryRemove(client.Client, out _);
                    try { client.Close(); } catch { }
                }
            }
            else
            {
                var client = new UdpClient();
                _activeSockets[client.Client] = 0;
                try
                {
                    client.Client.ReceiveTimeout = timeoutMs;
                    // Connect() so the OS drops replies from other sources.
                    client.Connect(resolver.Host, resolver.Port);
                    client.Send(msg, msg.Length);
                    var remote = new IPEndPoint(IPAddress.Any, 0);
                    data = client.Receive(ref remote);
                }
                finally
                {
                    _activeSockets.TryRemove(client.Client, out _);
                    try { client.Close(); } catch { }
                }
            }
            long rtt = Environment.TickCount64 - started;
            resolver.NoteSuccess(rtt);
            return data;
        }

        /// <summary>
        /// Probe each configured resolver with a TXT query for
        /// txprobe.&lt;domain&gt;. Call before Connect().
        /// Mirrors client.scan_resolvers().
        /// </summary>
        public List<ScanResult> ScanResolvers(int timeoutMs = 2000)
        {
            var results = new List<ScanResult>();
            foreach (Resolver resolver in _resolvers)
            {
                long started = Environment.TickCount64;
                try
                {
                    var txidBytes = new byte[2];
                    _rng.GetBytes(txidBytes);
                    byte[] msg = DnsQuery("txprobe." + _config.Domain,
                        _qtypeCodes[0], U16BE(txidBytes, 0));
                    byte[] resp = QueryResolver(resolver, msg, tcp: false, timeoutMs);
                    byte[] down = DecodeAnswers(resp);
                    results.Add(new ScanResult(resolver.Address, down.Length > 0,
                        Environment.TickCount64 - started,
                        down.Length > 0 ? "ok" : "no-answer"));
                }
                catch (Exception e)
                {
                    string note = e.Message ?? e.GetType().Name;
                    if (note.Length > 60) note = note.Substring(0, 60);
                    results.Add(new ScanResult(resolver.Address, false,
                        Environment.TickCount64 - started, note));
                }
            }
            return results;
        }

        private sealed class Resolver
        {
            public string Address { get; }
            public string Host { get; }
            public int Port { get; }
            // Scored live (EWMA RTT + jitter + quality + exponential cooldown),
            // mutated by parallel pump workers under _lock.
            private readonly object _lock = new object();
            private double _quality = 0.7;
            private long _rttMs = 300;
            private long _jitterMs;
            private int _fails;
            private long _cooldownUntilMs;
            public double Score { get { lock (_lock) return ScoreLocked(); } }
            public long RttMs { get { lock (_lock) return _rttMs; } }
            public int Fails { get { lock (_lock) return _fails; } }

            private double ScoreLocked()
            {
                double score = _quality * 1000.0 / Math.Max(50, _rttMs + _jitterMs);
                if (Environment.TickCount64 < _cooldownUntilMs) score *= 0.05;
                return score;
            }

            public double ScoreNow() => Score;

            public void NoteSuccess(long rttMs)
            {
                lock (_lock)
                {
                    _jitterMs = (long)(0.8 * _jitterMs + 0.2 * Math.Abs(rttMs - _rttMs));
                    _rttMs = (long)(0.8 * _rttMs + 0.2 * rttMs);
                    _quality += 0.12 * (1 - _quality);
                    _fails = 0;
                    _cooldownUntilMs = 0;
                }
            }

            public void NoteFailure()
            {
                lock (_lock)
                {
                    _fails++;
                    _quality *= 0.6;
                    long backoff = Math.Min(30000, 500L << Math.Min(_fails, 6));
                    _cooldownUntilMs = Environment.TickCount64 + backoff;
                }
            }

            public Resolver(string address)
            {
                Address = address;
                // "1.2.3.4", "1.2.3.4:5353", "dns.example.com", "[::1]:53", "::1"
                string a = address.Trim();
                if (a.StartsWith("[") && a.Contains("]"))
                {
                    int close = a.IndexOf(']');
                    Host = a.Substring(1, close - 1);
                    string rest = a.Substring(close + 1);
                    Port = rest.StartsWith(":") &&
                           int.TryParse(rest.Substring(1), out int p) ? p : 53;
                }
                else if (a.Count(c => c == ':') == 1)
                {
                    Host = a.Substring(0, a.IndexOf(':'));
                    Port = int.TryParse(a.Substring(a.IndexOf(':') + 1),
                        out int p) ? p : 53;
                }
                else
                {
                    Host = a;
                    Port = 53;
                }
            }
        }

        // -- frame layer -----------------------------------------------------

        /// <summary>Queue one frame for the pump. DATA is split to fit mtu.</summary>
        public void SendFrame(int ftype, int stream, byte[]? payload = null)
        {
            payload = payload ?? Array.Empty<byte>();
            if (ftype == TData && payload.Length > DataChunk)
            {
                int chunk = DataChunk;
                for (int off = 0; off < payload.Length; off += chunk)
                {
                    int len = Math.Min(chunk, payload.Length - off);
                    SendFrame(ftype, stream, Slice(payload, off, len));
                }
                return;
            }
            // Backpressure: a full outbound queue blocks the local reader
            // (SOCKS thread) instead of growing memory without bound.
            long deadline = Environment.TickCount64 + 30000;
            while (true)
            {
                lock (_stateLock)
                {
                    Peer peer = _peer ?? throw new IOException("not connected");
                    if (_outBytes + payload.Length <= OutCapBytes || ftype != TData)
                    {
                        _outQueue.Add(peer.Make(ftype, stream, payload));
                        _outBytes += payload.Length;
                        return;
                    }
                }
                if (_stopping || Environment.TickCount64 > deadline)
                    throw new IOException("TIREXNET DNS outbound queue is full (tunnel too slow)");
                SleepQuiet(20);
            }
        }

        private int OpenStream(string host, int port, TcpClient local)
        {
            int id;
            lock (_stateLock)
            {
                int candidate = _nextStreamId;
                while (candidate == 0 || _streams.ContainsKey(candidate))
                    candidate = (candidate + 1) & 0xFFFF;
                id = candidate;
                _nextStreamId = (candidate + 1) & 0xFFFF;
                _streams[id] = local;
            }
            try
            {
                SendFrame(TOpen, id, Encoding.UTF8.GetBytes($"{host}:{port}"));
            }
            catch
            {
                _streams.TryRemove(id, out _);
                throw;
            }
            return id;
        }

        private void CloseStream(int id)
        {
            if (_streams.TryRemove(id, out TcpClient? client))
            {
                try { client.Close(); } catch { }
            }
        }

        private void HandleFrame(int ftype, int stream, byte[] data)
        {
            switch (ftype)
            {
                case TData:
                    if (_streams.TryGetValue(stream, out TcpClient? local))
                    {
                        try
                        {
                            NetworkStream ns = local.GetStream();
                            ns.Write(data, 0, data.Length);
                            ns.Flush();
                        }
                        catch
                        {
                            CloseStream(stream);
                        }
                    }
                    break;
                case TClose:
                case TErr:
                    CloseStream(stream);
                    break;
                default:
                    // PING/HELLO/HACK/ACK: ack state rides the next poll.
                    break;
            }
        }

        /// <summary>
        /// Poll loop: downstream data only arrives as DNS answers, so the
        /// client must keep querying. Idle polls after two 50 ms sleeps,
        /// exactly like the reference client.
        /// </summary>
        private void PumpLoop()
        {
            int idle = 0;
            while (_alive && !_stopping)
            {
                Peer? currentPeer = _peer;
                byte[]? currentSid = _sid;
                if (currentPeer == null || currentSid == null)
                {
                    SleepQuiet(100);
                    continue;
                }
                var queued = new List<byte[]>();
                lock (_stateLock)
                {
                    queued.AddRange(_outQueue);
                    _outQueue.Clear();
                    _outBytes = 0;
                }
                var wires = new List<byte[]>();
                foreach (byte[] w in queued
                             .Concat(currentPeer.Retransmits(currentPeer.RtoMs))
                             .Concat(currentPeer.DrainParity()))
                {
                    if (!wires.Any(x => x.SequenceEqual(w))) wires.Add(w);
                }

                byte[] up;
                var rest = new List<byte[]>();
                using (var ms = new MemoryStream())
                {
                    ms.Write(currentSid, 0, currentSid.Length);
                    foreach (byte[] w in wires)
                    {
                        // First wire always goes, even if it alone exceeds
                        // the pack limit (long OPEN hostname); Exchange()
                        // still enforces qname <= 240.
                        if (ms.Length == 4 || ms.Length + 2 + w.Length <= Volatile.Read(ref _mtu))
                        {
                            ms.WriteByte((byte)(w.Length >> 8));
                            ms.WriteByte((byte)w.Length);
                            ms.Write(w, 0, w.Length);
                        }
                        else if (queued.Any(x => x.SequenceEqual(w)))
                        {
                            rest.Add(w);
                        }
                    }
                    // Fresh ACK frame (sentinel seq, loss is harmless) so
                    // the server learns downstream acks.
                    byte[] ackWire = currentPeer.AckOnly();
                    if (ms.Length + 2 + ackWire.Length <= Volatile.Read(ref _mtu))
                    {
                        ms.WriteByte((byte)(ackWire.Length >> 8));
                        ms.WriteByte((byte)ackWire.Length);
                        ms.Write(ackWire, 0, ackWire.Length);
                    }
                    // Nonce padding: a bare sid poll has an identical
                    // qname and minimum-TTL resolvers would answer from
                    // cache. 0xFFFF length stops server parsing there.
                    if (ms.Length + 6 <= Volatile.Read(ref _mtu))
                    {
                        var nonce = new byte[4];
                        _rng.GetBytes(nonce);
                        ms.WriteByte(0xFF);
                        ms.WriteByte(0xFF);
                        ms.Write(nonce, 0, nonce.Length);
                    }
                    up = ms.ToArray();
                }
                if (rest.Count > 0)
                {
                    lock (_stateLock)
                    {
                        _outQueue.InsertRange(0, rest);
                        _outBytes += rest.Sum(w => (long)w.Length);
                    }
                }
                if (wires.Count == 0 && idle < 2)
                {
                    idle++;
                    SleepQuiet(50);
                    continue;
                }
                idle = 0;
                try
                {
                    byte[] down = Exchange(up);
                    Interlocked.Add(ref _bytesUp, up.Length);
                    Interlocked.Add(ref _bytesDown, down.Length);
                    if (StartsWithAscii(down, "TX1E"))
                    {
                        string text = Encoding.UTF8.GetString(down);
                        if (text.Contains("unknown-session"))
                        {
                            Reconnect();
                        }
                        else
                        {
                            Log($"server error: {text}");
                            SleepQuiet(400);
                        }
                    }
                    else if (StartsWithAscii(down, "TX1."))
                    {
                        // Server's empty-answer marker; nothing to deliver.
                    }
                    else
                    {
                        int off = 0;
                        while (off + 2 <= down.Length)
                        {
                            int len = U16BE(down, off);
                            off += 2;
                            if (off + len > down.Length) break;
                            byte[] w = Slice(down, off, len);
                            off += len;
                            if (w.Length == 0) continue;
                            List<Peer.Frame> delivered;
                            try
                            {
                                delivered = currentPeer.Receive(w);
                            }
                            catch
                            {
                                continue; // auth failure / duplicate / FEC parity
                            }
                            foreach (Peer.Frame frame in delivered)
                                HandleFrame(frame.Ftype, frame.Stream, frame.Payload);
                        }
                    }
                }
                catch (Exception e)
                {
                    if (_stopping) break;
                    LastError = e.Message;
                    // Wires stay in Peer unacked set and are retransmitted.
                    SleepQuiet(400);
                }
            }
        }

        private static void SleepQuiet(int ms)
        {
            try { Thread.Sleep(ms); }
            catch (ThreadInterruptedException) { /* Stop() interrupts */ }
        }

        // -- SOCKS5 ----------------------------------------------------------

        private void AcceptLoop(TcpListener listener)
        {
            while (!_stopping)
            {
                TcpClient client;
                try
                {
                    client = listener.AcceptTcpClient();
                }
                catch
                {
                    if (_stopping) break;
                    SleepQuiet(50);
                    continue;
                }
                var thread = new Thread(() => SocksConn(client))
                {
                    IsBackground = true,
                    Name = "tirexnet-dns-socks-conn"
                };
                thread.Start();
            }
        }

        private void SocksConn(TcpClient client)
        {
            int streamId = 0;
            bool handedOff = false; // socket stays open until server CLOSE
            try
            {
                client.NoDelay = true;
                NetworkStream stream = client.GetStream();

                byte[] greeting = ReadExact(stream, 2);
                if (greeting[0] != 5) return;
                byte[] methods = ReadExact(stream, greeting[1]);
                if (!methods.Contains((byte)0))
                {
                    stream.Write(new byte[] { 5, 0xFF }, 0, 2);
                    stream.Flush();
                    return;
                }
                stream.Write(new byte[] { 5, 0 }, 0, 2);
                stream.Flush();

                byte[] req = ReadExact(stream, 4);
                if (req[0] != 5) return;
                if (req[1] != 1) // CONNECT only
                {
                    stream.Write(new byte[] { 5, 7, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
                    stream.Flush();
                    return;
                }
                string host;
                switch (req[3])
                {
                    case 1:
                        host = string.Join(".",
                            ReadExact(stream, 4).Select(b => b.ToString()));
                        break;
                    case 3:
                        int len = ReadExact(stream, 1)[0];
                        host = Encoding.UTF8.GetString(ReadExact(stream, len));
                        break;
                    case 4:
                        host = new IPAddress(ReadExact(stream, 16)).ToString();
                        break;
                    default:
                        stream.Write(new byte[] { 5, 8, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
                        stream.Flush();
                        return;
                }
                int port = U16BE(ReadExact(stream, 2), 0);

                streamId = OpenStream(host, port, client);
                stream.Write(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
                stream.Flush();

                var buf = new byte[8192];
                while (true)
                {
                    int n = stream.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    SendFrame(TData, streamId, Slice(buf, 0, n));
                }
                // Local EOF: tell the server, half-close, keep the socket in
                // _streams so trailing downstream DATA still lands. Server
                // CLOSE closes it fully; a watchdog bounds leaks.
                try { SendFrame(TClose, streamId); } catch { }
                try { client.Client.Shutdown(SocketShutdown.Send); } catch { }
                handedOff = _streams.ContainsKey(streamId);
                if (handedOff)
                {
                    int id = streamId;
                    var watchdog = new Thread(() =>
                    {
                        SleepQuiet(30000);
                        CloseStream(id);
                    })
                    {
                        IsBackground = true,
                        Name = "tirexnet-dns-stream-watchdog"
                    };
                    watchdog.Start();
                }
            }
            catch
            {
                if (streamId != 0)
                {
                    try { SendFrame(TClose, streamId); } catch { }
                    CloseStream(streamId);
                }
            }
            finally
            {
                if (!handedOff)
                {
                    try { client.Close(); } catch { }
                }
            }
        }

        // -- config URI --------------------------------------------------------

        /// <summary>Parse a tirexnet:// URI. Throws ArgumentException if invalid.</summary>
        public static TirexNetDnsConfig ParseUri(string uri)
        {
            if (uri == null) throw new ArgumentNullException(nameof(uri));
            string trimmed = uri.Trim();
            if (!trimmed.StartsWith("tirexnet://", StringComparison.Ordinal))
                throw new ArgumentException("not a tirexnet config");
            string body = trimmed.Substring("tirexnet://".Length);
            int hash = body.IndexOf('#');
            if (hash >= 0) body = body.Substring(0, hash);

            string json = Encoding.UTF8.GetString(Base64UrlDecode(body));
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new ArgumentException("config is not a JSON object");
            if (GetString(root, "tag", "") != "tirexnet")
                throw new ArgumentException("bad config tag");

            byte[] pubkey = Base64UrlDecode(GetString(root, "pubkey", ""));
            if (pubkey.Length != 32)
                throw new ArgumentException("config pubkey must decode to 32 bytes");
            string domain = GetString(root, "domain", "").Trim().Trim('.');
            if (domain.Length == 0)
                throw new ArgumentException("config domain is empty");
            string token = GetString(root, "token", "");
            if (token.Length == 0)
                throw new ArgumentException("config token is empty");

            List<string> resolvers = GetStringList(root, "resolvers");
            List<string> queryTypes = GetStringList(root, "query_types");
            bool hasQueryTypes = root.TryGetProperty("query_types", out _);
            string dnsTcp = GetString(root, "dns_tcp", "auto");
            return new TirexNetDnsConfig
            {
                Name = GetString(root, "name", ""),
                Domain = domain,
                Pubkey = pubkey,
                Token = token,
                Resolvers = resolvers.Count > 0
                    ? resolvers : DefaultResolvers.ToList(),
                // Absent = defaults (v1 configs); explicitly empty/invalid is
                // kept as-is so the engine reports it instead of silently
                // using query types the user did not select.
                QueryTypes = hasQueryTypes ? queryTypes : DefaultQueryTypes.ToList(),
                Mtu = (int)GetLong(root, "mtu", 110),
                DnsTcp = dnsTcp.Length > 0 ? dnsTcp : "auto",
                Mode = GetString(root, "mode", "nin"),
                Version = (int)GetLong(root, "v", 1),
                Quota = GetLong(root, "quota", 0),
                Expiry = GetLong(root, "expiry", 0),
                Doh = GetStringList(root, "doh"),
                Parallel = (int)GetLong(root, "parallel", 3),
                Fec = (int)GetLong(root, "fec", 4),
                MtuMin = (int)GetLong(root, "mtu_min", 50),
                MtuMax = (int)GetLong(root, "mtu_max", 512)
            };
        }

        /// <summary>Serialize a config back to a tirexnet:// URI.</summary>
        public static string ToUri(TirexNetDnsConfig config)
        {
            string Q(string s) => "\"" + JsonEscape(s) + "\"";
            string Arr(List<string> items) =>
                "[" + string.Join(",", items.Select(Q)) + "]";
            string json = "{" +
                $"\"v\":{config.Version},\"tag\":\"tirexnet\"," +
                $"\"name\":{Q(config.Name)},\"domain\":{Q(config.Domain)}," +
                $"\"pubkey\":{Q(Base64UrlEncode(config.Pubkey))}," +
                $"\"token\":{Q(config.Token)}," +
                $"\"resolvers\":{Arr(config.Resolvers)}," +
                $"\"query_types\":{Arr(config.QueryTypes)}," +
                $"\"mtu\":{config.Mtu},\"dns_tcp\":{Q(config.DnsTcp)}," +
                $"\"mode\":{Q(config.Mode)},\"quota\":{config.Quota}," +
                $"\"expiry\":{config.Expiry}," +
                $"\"parallel\":{config.Parallel},\"fec\":{config.Fec}," +
                $"\"doh\":{Arr(config.Doh ?? new List<string>())}}}";
            return "tirexnet://" +
                Base64UrlEncode(Encoding.UTF8.GetBytes(json)) + "#tirexnet";
        }

        private static string GetString(JsonElement root, string name, string fallback)
        {
            return root.TryGetProperty(name, out JsonElement el) &&
                   el.ValueKind == JsonValueKind.String
                ? el.GetString() ?? fallback
                : fallback;
        }

        private static long GetLong(JsonElement root, string name, long fallback)
        {
            if (!root.TryGetProperty(name, out JsonElement el)) return fallback;
            if (el.ValueKind == JsonValueKind.Number &&
                el.TryGetInt64(out long value)) return value;
            if (el.ValueKind == JsonValueKind.String &&
                long.TryParse(el.GetString(), out long parsed)) return parsed;
            return fallback;
        }

        private static List<string> GetStringList(JsonElement root, string name)
        {
            var list = new List<string>();
            if (root.TryGetProperty(name, out JsonElement el) &&
                el.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in el.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        string? s = item.GetString();
                        if (s != null) list.Add(s);
                    }
                }
            }
            return list;
        }

        /// <summary>
        /// Crypto/framing self-test against RFC 7748 and vectors generated by
        /// the Python reference. Returns true, or throws InvalidOperationException.
        /// </summary>
        public static bool SelfTest()
        {
            void Check(string name, byte[] actual, string expectedHex)
            {
                if (!actual.SequenceEqual(HexDecode(expectedHex)))
                    throw new InvalidOperationException(
                        $"SelfTest {name} mismatch: {HexEncode(actual)}");
            }

            byte[] alicePriv = HexDecode(
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
            Check("x25519-pub", X25519(alicePriv, Basepoint),
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
            Check("x25519-shared", X25519(alicePriv, HexDecode(
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")),
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

            var key = new byte[32];
            var nonce = new byte[12];
            for (int i = 0; i < 32; i++) key[i] = (byte)i;
            for (int i = 0; i < 12; i++) nonce[i] = (byte)i;
            Check("chacha20-poly1305-seal",
                ChaChaPolySeal(key, nonce,
                    Encoding.UTF8.GetBytes("hello tirexnet"), AadFrame),
                "e19e646c4637d129c5e6479dfd69511b219ab4034729320ca5400ba462e8");
            Check("hkdf-hello",
                HkdfSha256(key, info: Encoding.UTF8.GetBytes("hello"), n: 32),
                "32b6383e517864cc458610b4ca5aaca095b961f0834c23c2653b5c3112eb130a");

            byte[] labelData = new byte[] { 0, 1, 2, 3 }
                .Concat(Encoding.ASCII.GetBytes("hello")).ToArray();
            if (Labels(labelData, "t.test") != "000g40r8clm6oro.t.test")
                throw new InvalidOperationException("SelfTest labels mismatch");
            byte[] roundTrip = Unlabels(
                Labels(Encoding.ASCII.GetBytes("TX1H").Concat(key).ToArray(), "t.test"),
                "t.test");
            if (!roundTrip.SequenceEqual(
                    Encoding.ASCII.GetBytes("TX1H").Concat(key).ToArray()))
                throw new InvalidOperationException("SelfTest labels round-trip mismatch");

            var cfg = new TirexNetDnsConfig
            {
                Name = "alice",
                Domain = "t.test",
                Pubkey = key,
                Token = "tx_abc"
            };
            TirexNetDnsConfig parsed = ParseUri(ToUri(cfg));
            if (parsed.Domain != "t.test" || parsed.Token != "tx_abc" ||
                !parsed.Pubkey.SequenceEqual(key))
                throw new InvalidOperationException("SelfTest URI round-trip mismatch");
            return true;
        }

        // -- reliable ordered frame layer (mirrors engine.Peer) ----------------

        private sealed class Peer
        {
            public sealed class Frame
            {
                public int Ftype { get; }
                public int Stream { get; }
                public byte[] Payload { get; }
                public Frame(int ftype, int stream, byte[] payload)
                {
                    Ftype = ftype;
                    Stream = stream;
                    Payload = payload;
                }
            }

            private sealed class Unacked
            {
                public byte[] Wire { get; }
                public long SentAtMs;
                public int Retries;
                public bool FastRetransmit;
                public int DupAcks;
                public Unacked(byte[] wire, long sentAtMs)
                {
                    Wire = wire;
                    SentAtMs = sentAtMs;
                }
            }

            private readonly byte[] _keySend;
            private readonly byte[] _keyRecv;
            private readonly int _dirSend;
            private readonly object _lock = new object();
            private long _seq;
            private long _recvNext;
            private long _counter;
            private readonly Dictionary<long, Frame> _recvBuf =
                new Dictionary<long, Frame>();
            private readonly Dictionary<long, byte[]> _rawRecv =
                new Dictionary<long, byte[]>();
            private readonly Dictionary<long, Unacked> _unacked =
                new Dictionary<long, Unacked>();
            private readonly int _fecN;
            private readonly List<(long Seq, byte[] Wire)> _fecGroup =
                new List<(long, byte[])>();
            private readonly List<byte[]> _parity = new List<byte[]>();
            private double? _srttMs;
            private double _rttvarMs;

            public Peer(byte[] keySend, byte[] keyRecv, int dirSend, int fecN = 4)
            {
                _keySend = keySend;
                _keyRecv = keyRecv;
                _dirSend = dirSend;
                _fecN = fecN;
            }

            /// <summary>Jacobson/Karels adaptive RTO (ms), like Python Peer.rto.</summary>
            public long RtoMs
            {
                get
                {
                    lock (_lock)
                    {
                        if (_srttMs == null) return 1200;
                        return (long)Math.Clamp(_srttMs.Value + 4 * _rttvarMs, 350, 4000);
                    }
                }
            }

            public List<byte[]> DrainParity()
            {
                lock (_lock)
                {
                    var outWires = _parity.ToList();
                    _parity.Clear();
                    return outWires;
                }
            }

            private byte[] ParityWire(List<(long Seq, byte[] Wire)> group)
            {
                int max = group.Max(g => g.Wire.Length);
                var acc = new byte[max];
                foreach (var (_, wire) in group)
                    for (int i = 0; i < wire.Length; i++) acc[i] ^= wire[i];
                using var ms = new MemoryStream();
                ms.WriteByte(0xF0);
                WriteU32(ms, group[0].Seq);
                ms.WriteByte((byte)group.Count);
                foreach (var (_, wire) in group) WriteU16(ms, wire.Length);
                ms.Write(acc, 0, acc.Length);
                return ms.ToArray();
            }

            private static byte[] Nonce(int dir, long ctr)
            {
                var n = new byte[12];
                n[0] = (byte)dir;
                for (int i = 0; i < 8; i++) n[1 + i] = (byte)(ctr >> (8 * i));
                return n;
            }

            private int AckBits()
            {
                int bits = 0;
                for (int i = 0; i < 32; i++)
                {
                    if (_recvBuf.ContainsKey(_recvNext + i)) bits |= 1 << i;
                }
                return bits;
            }

            public byte[] Make(int ftype, int stream, byte[] payload,
                bool reliable = true)
            {
                lock (_lock)
                {
                    // Unreliable (ACK-only) frames carry a sentinel seq
                    // outside the ordered stream: never retransmitted, so
                    // a lost ACK must not wedge _recvNext forever.
                    long mySeq = reliable ? _seq : 0xFFFFFFFFL;
                    if (reliable) _seq = (_seq + 1) & 0xFFFFFFFFL;
                    _counter++;
                    long ctr = _counter;
                    byte[] plain;
                    using (var ms = new MemoryStream())
                    {
                        ms.WriteByte((byte)ftype);
                        WriteU16(ms, stream);
                        WriteU32(ms, mySeq);
                        WriteU32(ms, _recvNext);
                        WriteU32(ms, AckBits() & 0xFFFFFFFFL);
                        ms.Write(payload, 0, payload.Length);
                        plain = ms.ToArray();
                    }
                    byte[] wire;
                    using (var ms = new MemoryStream())
                    {
                        WriteU32(ms, ctr);
                        byte[] sealedBytes = ChaChaPolySeal(_keySend,
                            Nonce(_dirSend, ctr), plain, AadFrame);
                        ms.Write(sealedBytes, 0, sealedBytes.Length);
                        wire = ms.ToArray();
                    }
                    if (reliable)
                    {
                        _unacked[mySeq] = new Unacked(wire, Environment.TickCount64);
                        if (_fecN > 0)
                        {
                            _fecGroup.Add((mySeq, wire));
                            if (_fecGroup.Count >= _fecN)
                            {
                                _parity.Add(ParityWire(_fecGroup));
                                _fecGroup.Clear();
                            }
                        }
                    }
                    return wire;
                }
            }

            public byte[] AckOnly()
            {
                return Make(TAck, 0, Array.Empty<byte>(), reliable: false);
            }

            /// <summary>
            /// Authenticate and buffer one wire; returns frames delivered in
            /// order. Throws on auth failure. 0xF0 FEC parity wires and
            /// duplicates deliver nothing.
            /// </summary>
            public List<Frame> Receive(byte[] wire)
            {
                if (wire.Length > 0 && wire[0] == 0xF0) return ReceiveParity(wire);
                if (wire.Length < 4 + 16 + 15)
                    throw new IOException("short frame wire");
                long ctr = U32BE(wire, 0);
                byte[] plain = ChaChaPolyOpen(_keyRecv, Nonce(1 - _dirSend, ctr),
                    Slice(wire, 4, wire.Length - 4), AadFrame);
                if (plain.Length < 15) throw new IOException("short frame");
                int ftype = plain[0];
                int stream = U16BE(plain, 1);
                long frameSeq = U32BE(plain, 3);
                long ack = U32BE(plain, 7);
                long ackBits = U32BE(plain, 11);
                byte[] payload = Slice(plain, 15, plain.Length - 15);
                lock (_lock)
                {
                    long now = Environment.TickCount64;
                    foreach (long s in _unacked.Keys.ToList())
                    {
                        var u = _unacked[s];
                        if (s < ack || (s >= ack && s < ack + 32 &&
                            ((ackBits >> (int)(s - ack)) & 1L) == 1L))
                        {
                            _unacked.Remove(s);
                            if (u.Retries == 0) // Karn: sample never-retransmitted wires
                            {
                                double r = Math.Max(1, now - u.SentAtMs);
                                if (_srttMs == null) { _srttMs = r; _rttvarMs = r / 2; }
                                else
                                {
                                    _rttvarMs = 0.75 * _rttvarMs + 0.25 * Math.Abs(_srttMs.Value - r);
                                    _srttMs = 0.875 * _srttMs.Value + 0.125 * r;
                                }
                            }
                        }
                        else if (s >= ack && s < ack + 32 &&
                                 (ackBits >> (int)Math.Max(0, s - ack + 1)) != 0)
                        {
                            // Later wires acked, this one missing: fast retransmit
                            // after several dup-acks (parallel polls reorder too).
                            u.DupAcks++;
                            if (u.DupAcks >= 4 &&
                                now - u.SentAtMs > Math.Max(80, (_srttMs ?? 300) / 2))
                                u.FastRetransmit = true;
                        }
                    }

                    if (frameSeq == 0xFFFFFFFFL)
                        return new List<Frame>
                        {
                            new Frame(ftype, stream, payload)
                        };

                    // Ordered delivery, bounded reorder window. (Seq is u32;
                    // wrap after 4B frames is not handled, as in reference.)
                    if (frameSeq >= _recvNext && frameSeq - _recvNext <= 4096 &&
                        !_recvBuf.ContainsKey(frameSeq))
                    {
                        _recvBuf[frameSeq] = new Frame(ftype, stream, payload);
                        _rawRecv[frameSeq] = wire;
                    }
                    var outFrames = new List<Frame>();
                    while (_recvBuf.TryGetValue(_recvNext, out Frame? next))
                    {
                        _recvBuf.Remove(_recvNext);
                        outFrames.Add(next);
                        _recvNext++;
                    }
                    foreach (long old in _rawRecv.Keys
                                 .Where(k => k < _recvNext - 128).ToList())
                        _rawRecv.Remove(old);
                    return outFrames;
                }
            }

            /// <summary>XOR parity (0xF0): recovers exactly one lost wire per group.</summary>
            private List<Frame> ReceiveParity(byte[] wire)
            {
                try
                {
                    if (wire.Length < 6) return new List<Frame>();
                    long firstSeq = U32BE(wire, 1);
                    int count = wire[5];
                    if (count == 0 || wire.Length < 6 + count * 2)
                        return new List<Frame>();
                    var lengths = new int[count];
                    for (int i = 0; i < count; i++)
                        lengths[i] = U16BE(wire, 6 + i * 2);
                    byte[] acc = Slice(wire, 6 + count * 2,
                        wire.Length - (6 + count * 2));
                    long missingSeq = -1;
                    var recovered = (byte[])acc.Clone();
                    lock (_lock)
                    {
                        for (int i = 0; i < count; i++)
                        {
                            long seq = firstSeq + i;
                            if (_rawRecv.TryGetValue(seq, out var raw))
                            {
                                for (int j = 0; j < Math.Min(raw.Length, recovered.Length); j++)
                                    recovered[j] ^= raw[j];
                            }
                            else if (seq >= _recvNext && !_recvBuf.ContainsKey(seq))
                            {
                                if (missingSeq >= 0) return new List<Frame>();
                                missingSeq = seq;
                            }
                            else if (seq < _recvNext)
                            {
                                // Already delivered and pruned: cannot recover.
                                return new List<Frame>();
                            }
                        }
                    }
                    if (missingSeq < 0) return new List<Frame>();
                    int len = lengths[(int)(missingSeq - firstSeq)];
                    if (len <= 0 || len > recovered.Length) return new List<Frame>();
                    return Receive(Slice(recovered, 0, len));
                }
                catch
                {
                    return new List<Frame>(); // bad parity is harmless
                }
            }

            /// <summary>Wires whose RTO expired; identical bytes are resent.</summary>
            public List<byte[]> Retransmits(long rtoMs)
            {
                long now = Environment.TickCount64;
                lock (_lock)
                {
                    var outWires = new List<byte[]>();
                    foreach (Unacked u in _unacked.Values)
                    {
                        if (u.FastRetransmit || now - u.SentAtMs > rtoMs)
                        {
                            u.SentAtMs = now;
                            u.Retries++;
                            u.FastRetransmit = false;
                            u.DupAcks = 0;
                            outWires.Add(u.Wire);
                        }
                    }
                    return outWires;
                }
            }
        }

        // -- crypto: X25519 + HKDF-SHA256 + ChaCha20-Poly1305 ------------------

        private static readonly BigInteger X25519P =
            (BigInteger.One << 255) - 19;
        private static readonly BigInteger PolyP =
            (BigInteger.One << 130) - 5;
        private static readonly BigInteger PolyRMask =
            BigInteger.Parse("0ffffffc0ffffffc0ffffffc0fffffff",
                System.Globalization.NumberStyles.HexNumber);

        private static BigInteger LeToBigInt(byte[] bytes, int offset, int length)
        {
            return new BigInteger(Slice(bytes, offset, length),
                isUnsigned: true, isBigEndian: false);
        }

        private static byte[] BigIntToLe(BigInteger value, int length)
        {
            byte[] le = value.ToByteArray(isUnsigned: true, isBigEndian: false);
            var outBytes = new byte[length];
            Array.Copy(le, 0, outBytes, 0, Math.Min(le.Length, length));
            return outBytes;
        }

        private static BigInteger Mod(BigInteger value, BigInteger modulus)
        {
            BigInteger r = value % modulus;
            return r.Sign < 0 ? r + modulus : r;
        }

        /// <summary>RFC 7748 X25519. Zero bytes for small-order inputs.</summary>
        private static byte[] X25519(byte[] priv, byte[] pub)
        {
            if (priv.Length != 32 || pub.Length != 32)
                throw new ArgumentException("X25519 keys must be 32 bytes");
            byte[] k = (byte[])priv.Clone();
            k[0] &= 248;
            k[31] = (byte)((k[31] & 127) | 64);
            BigInteger n = LeToBigInt(k, 0, 32);
            byte[] uBytes = (byte[])pub.Clone();
            uBytes[31] &= 127; // mask top bit
            BigInteger x1 = LeToBigInt(uBytes, 0, 32);
            BigInteger x2 = BigInteger.One;
            BigInteger z2 = BigInteger.Zero;
            BigInteger x3 = x1;
            BigInteger z3 = BigInteger.One;
            int swap = 0;
            BigInteger a24 = 121665;
            for (int t = 254; t >= 0; t--)
            {
                int kt = ((n >> t) & BigInteger.One) == BigInteger.One ? 1 : 0;
                swap ^= kt;
                if (swap == 1)
                {
                    BigInteger tmp = x2; x2 = x3; x3 = tmp;
                    tmp = z2; z2 = z3; z3 = tmp;
                }
                swap = kt;
                BigInteger a = Mod(x2 + z2, X25519P);
                BigInteger aa = Mod(a * a, X25519P);
                BigInteger b = Mod(x2 - z2, X25519P);
                BigInteger bb = Mod(b * b, X25519P);
                BigInteger e = Mod(aa - bb, X25519P);
                BigInteger c = Mod(x3 + z3, X25519P);
                BigInteger d = Mod(x3 - z3, X25519P);
                BigInteger da = Mod(d * a, X25519P);
                BigInteger cb = Mod(c * b, X25519P);
                BigInteger daPlusCb = da + cb;
                BigInteger daMinusCb = da - cb;
                x3 = Mod(daPlusCb * daPlusCb, X25519P);
                z3 = Mod(x1 * daMinusCb * daMinusCb, X25519P);
                x2 = Mod(aa * bb, X25519P);
                z2 = Mod(e * (aa + a24 * e), X25519P);
            }
            if (swap == 1)
            {
                BigInteger tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            if (z2.Sign == 0) return new byte[32];
            BigInteger result = Mod(
                x2 * BigInteger.ModPow(z2, X25519P - 2, X25519P), X25519P);
            return BigIntToLe(result, 32);
        }

        private static byte[] HmacSha256(byte[] key, byte[] data)
        {
            using var hmac = new HMACSHA256(key);
            return hmac.ComputeHash(data);
        }

        /// <summary>RFC 5869 HKDF-SHA256 with the protocol's default salt.</summary>
        private static byte[] HkdfSha256(byte[] ikm, byte[] info, int n,
            byte[]? salt = null)
        {
            salt = salt ?? Encoding.ASCII.GetBytes("tirexnet-dns-v1");
            byte[] prk = HmacSha256(salt, ikm);
            using var outMs = new MemoryStream();
            byte[] t = Array.Empty<byte>();
            int counter = 1;
            while (outMs.Length < n)
            {
                using var input = new MemoryStream();
                input.Write(t, 0, t.Length);
                input.Write(info, 0, info.Length);
                input.WriteByte((byte)counter);
                t = HmacSha256(prk, input.ToArray());
                outMs.Write(t, 0, t.Length);
                counter++;
            }
            return Slice(outMs.ToArray(), 0, n);
        }

        private static uint Rotl32(uint v, int c)
        {
            return (v << c) | (v >> (32 - c));
        }

        private static void QuarterRound(uint[] x, int a, int b, int c, int d)
        {
            unchecked
            {
                x[a] += x[b]; x[d] = Rotl32(x[d] ^ x[a], 16);
                x[c] += x[d]; x[b] = Rotl32(x[b] ^ x[c], 12);
                x[a] += x[b]; x[d] = Rotl32(x[d] ^ x[a], 8);
                x[c] += x[d]; x[b] = Rotl32(x[b] ^ x[c], 7);
            }
        }

        private static uint LeUInt(byte[] bytes, int offset)
        {
            return (uint)(bytes[offset] |
                          (bytes[offset + 1] << 8) |
                          (bytes[offset + 2] << 16) |
                          (bytes[offset + 3] << 24));
        }

        private static byte[] ChaChaBlock(byte[] key, byte[] nonce, int counter)
        {
            var state = new uint[16];
            state[0] = 0x61707865;
            state[1] = 0x3320646e;
            state[2] = 0x79622d32;
            state[3] = 0x6b206574;
            for (int i = 0; i < 8; i++) state[4 + i] = LeUInt(key, i * 4);
            state[12] = (uint)counter;
            for (int i = 0; i < 3; i++) state[13 + i] = LeUInt(nonce, i * 4);
            uint[] w = (uint[])state.Clone();
            for (int round = 0; round < 10; round++)
            {
                QuarterRound(w, 0, 4, 8, 12); QuarterRound(w, 1, 5, 9, 13);
                QuarterRound(w, 2, 6, 10, 14); QuarterRound(w, 3, 7, 11, 15);
                QuarterRound(w, 0, 5, 10, 15); QuarterRound(w, 1, 6, 11, 12);
                QuarterRound(w, 2, 7, 8, 13); QuarterRound(w, 3, 4, 9, 14);
            }
            var outBytes = new byte[64];
            for (int i = 0; i < 16; i++)
            {
                uint v = unchecked(w[i] + state[i]);
                outBytes[i * 4] = (byte)v;
                outBytes[i * 4 + 1] = (byte)(v >> 8);
                outBytes[i * 4 + 2] = (byte)(v >> 16);
                outBytes[i * 4 + 3] = (byte)(v >> 24);
            }
            return outBytes;
        }

        private static byte[] ChaChaXor(byte[] key, byte[] nonce, byte[] data,
            int counterStart = 1)
        {
            var outBytes = new byte[data.Length];
            int counter = counterStart;
            int off = 0;
            while (off < data.Length)
            {
                byte[] ks = ChaChaBlock(key, nonce, counter);
                counter++;
                int take = Math.Min(64, data.Length - off);
                for (int i = 0; i < take; i++)
                    outBytes[off + i] = (byte)(data[off + i] ^ ks[i]);
                off += take;
            }
            return outBytes;
        }

        private static byte[] Poly1305(byte[] msg, byte[] key)
        {
            BigInteger r = LeToBigInt(key, 0, 16) & PolyRMask;
            BigInteger s = LeToBigInt(key, 16, 16);
            BigInteger acc = BigInteger.Zero;
            int off = 0;
            while (off < msg.Length)
            {
                int len = Math.Min(16, msg.Length - off);
                BigInteger block = LeToBigInt(msg, off, len) +
                    (BigInteger.One << (8 * len));
                acc = Mod((acc + block) * r, PolyP);
                off += len;
            }
            BigInteger tag = Mod(acc + s, BigInteger.One << 128);
            return BigIntToLe(tag, 16);
        }

        private static byte[] PolyMacData(byte[] aad, byte[] ct)
        {
            using var ms = new MemoryStream();
            ms.Write(aad, 0, aad.Length);
            if (aad.Length % 16 != 0)
            {
                var pad = new byte[16 - aad.Length % 16];
                ms.Write(pad, 0, pad.Length);
            }
            ms.Write(ct, 0, ct.Length);
            if (ct.Length % 16 != 0)
            {
                var pad = new byte[16 - ct.Length % 16];
                ms.Write(pad, 0, pad.Length);
            }
            for (int i = 0; i < 8; i++)
                ms.WriteByte((byte)((long)aad.Length >> (8 * i)));
            for (int i = 0; i < 8; i++)
                ms.WriteByte((byte)((long)ct.Length >> (8 * i)));
            return ms.ToArray();
        }

        /// <summary>RFC 8439 AEAD seal: ciphertext || 16-byte tag.</summary>
        private static byte[] ChaChaPolySeal(byte[] key, byte[] nonce,
            byte[] plain, byte[] aad)
        {
            byte[] otk = Slice(ChaChaBlock(key, nonce, 0), 0, 32);
            byte[] ct = ChaChaXor(key, nonce, plain);
            byte[] tag = Poly1305(PolyMacData(aad, ct), otk);
            return ct.Concat(tag).ToArray();
        }

        /// <summary>RFC 8439 AEAD open. Throws on authentication failure.</summary>
        private static byte[] ChaChaPolyOpen(byte[] key, byte[] nonce,
            byte[] data, byte[] aad)
        {
            if (data.Length < 16)
                throw new IOException("sealed data too short");
            byte[] ct = Slice(data, 0, data.Length - 16);
            byte[] tag = Slice(data, data.Length - 16, 16);
            byte[] otk = Slice(ChaChaBlock(key, nonce, 0), 0, 32);
            byte[] expected = Poly1305(PolyMacData(aad, ct), otk);
            if (!CryptographicOperations.FixedTimeEquals(tag, expected))
                throw new IOException("ChaCha20-Poly1305 authentication failed");
            return ChaChaXor(key, nonce, ct);
        }

        // -- DNS wire + base32hex labels (mirrors engine.py) -------------------

        private const string B32Alphabet = "0123456789abcdefghijklmnopqrstuv";

        private static string B32Encode(byte[] data)
        {
            var sb = new StringBuilder();
            int bits = 0;
            int value = 0;
            foreach (byte b in data)
            {
                value = (value << 8) | b;
                bits += 8;
                while (bits >= 5)
                {
                    bits -= 5;
                    sb.Append(B32Alphabet[(value >> bits) & 31]);
                }
                value = bits == 0 ? 0 : value & ((1 << bits) - 1);
            }
            if (bits > 0) sb.Append(B32Alphabet[(value << (5 - bits)) & 31]);
            return sb.ToString();
        }

        private static byte[] B32Decode(string s)
        {
            using var outMs = new MemoryStream();
            int bits = 0;
            int value = 0;
            foreach (char ch in s.ToLowerInvariant())
            {
                int idx = B32Alphabet.IndexOf(ch);
                if (idx < 0) continue; // reference skips non-alphabet chars
                value = (value << 5) | idx;
                bits += 5;
                if (bits >= 8)
                {
                    bits -= 8;
                    outMs.WriteByte((byte)((value >> bits) & 0xFF));
                    value = bits == 0 ? 0 : value & ((1 << bits) - 1);
                }
            }
            return outMs.ToArray();
        }

        /// <summary>Upstream payload -> "&lt;base32hex labels&gt;.&lt;domain&gt;".</summary>
        private static string Labels(byte[] data, string domain)
        {
            string enc = B32Encode(data);
            var parts = new List<string>();
            if (enc.Length == 0)
            {
                parts.Add("x");
            }
            else
            {
                for (int i = 0; i < enc.Length; i += 50)
                    parts.Add(enc.Substring(i, Math.Min(50, enc.Length - i)));
            }
            parts.Add(domain.Trim('.'));
            return string.Join(".", parts);
        }

        private static byte[] Unlabels(string name, string domain)
        {
            string n = name.TrimEnd('.');
            string dom = domain.Trim('.');
            if (n.EndsWith("." + dom, StringComparison.OrdinalIgnoreCase))
            {
                n = n.Substring(0, n.Length - dom.Length - 1);
            }
            else if (string.Equals(n, dom, StringComparison.OrdinalIgnoreCase))
            {
                return Array.Empty<byte>();
            }
            return B32Decode(n.Replace(".", ""));
        }

        private static void WriteU16(Stream stream, int value)
        {
            stream.WriteByte((byte)(value >> 8));
            stream.WriteByte((byte)value);
        }

        private static void WriteU32(Stream stream, long value)
        {
            stream.WriteByte((byte)(value >> 24));
            stream.WriteByte((byte)(value >> 16));
            stream.WriteByte((byte)(value >> 8));
            stream.WriteByte((byte)value);
        }

        private static int U16BE(byte[] bytes, int offset)
        {
            return (bytes[offset] << 8) | bytes[offset + 1];
        }

        private static long U32BE(byte[] bytes, int offset)
        {
            return ((long)bytes[offset] << 24) |
                   ((long)bytes[offset + 1] << 16) |
                   ((long)bytes[offset + 2] << 8) |
                   bytes[offset + 3];
        }

        /// <summary>RD query with EDNS0 OPT advertising 1232-byte UDP size.</summary>
        private static byte[] DnsQuery(string name, int qtype, int txid)
        {
            using var ms = new MemoryStream();
            WriteU16(ms, txid);
            WriteU16(ms, 0x0100); // RD
            WriteU16(ms, 1);      // QDCOUNT
            WriteU16(ms, 0);      // ANCOUNT
            WriteU16(ms, 0);      // NSCOUNT
            WriteU16(ms, 1);      // ARCOUNT (OPT)
            foreach (string part in name.Split('.'))
            {
                byte[] bytes = Encoding.ASCII.GetBytes(part);
                ms.WriteByte((byte)bytes.Length);
                ms.Write(bytes, 0, bytes.Length);
            }
            ms.WriteByte(0);
            WriteU16(ms, qtype);
            WriteU16(ms, 1); // IN
            ms.WriteByte(0); // OPT root name
            WriteU16(ms, 41);
            WriteU16(ms, 1232);
            WriteU32(ms, 0); // TTL
            WriteU16(ms, 0); // RDLEN
            return ms.ToArray();
        }

        private sealed class DnsAnswer
        {
            public int Type { get; }
            public byte[] Rdata { get; }
            public int RdataOffset { get; } // offset inside the full message
            public DnsAnswer(int type, byte[] rdata, int rdataOffset)
            {
                Type = type;
                Rdata = rdata;
                RdataOffset = rdataOffset;
            }
        }

        private static string ReadDnsName(byte[] msg, int start, out int next)
        {
            var labels = new List<string>();
            int off = start;
            int end = -1;
            int jumps = 0;
            while (true)
            {
                if (off >= msg.Length)
                    throw new IOException("dns name out of bounds");
                int len = msg[off];
                if (len == 0)
                {
                    off++;
                    break;
                }
                if ((len & 0xC0) == 0xC0)
                {
                    if (off + 1 >= msg.Length)
                        throw new IOException("dns pointer out of bounds");
                    int ptr = U16BE(msg, off) & 0x3FFF;
                    if (end < 0) end = off + 2;
                    off = ptr;
                    if (++jumps > 16)
                        throw new IOException("dns pointer loop");
                }
                else
                {
                    if (off + 1 + len > msg.Length)
                        throw new IOException("dns label out of bounds");
                    labels.Add(Encoding.ASCII.GetString(msg, off + 1, len));
                    off += 1 + len;
                }
            }
            next = end >= 0 ? end : off;
            return string.Join(".", labels);
        }

        /// <summary>
        /// Decode downstream bytes from a DNS response, per answer type.
        /// Mirrors engine.decode_answers(), including A/AAAA zero padding
        /// (the pump's length-prefixed parser skips the trailing pad).
        /// </summary>
        private static byte[] DecodeAnswers(byte[] msg)
        {
            if (msg.Length < 12) throw new IOException("short dns message");
            int qd = U16BE(msg, 4);
            int an = U16BE(msg, 6);
            int ns = U16BE(msg, 8);
            int ar = U16BE(msg, 10);
            int off = 12;
            for (int i = 0; i < qd; i++)
            {
                ReadDnsName(msg, off, out int next);
                off = next + 4;
                if (off > msg.Length)
                    throw new IOException("dns question out of bounds");
            }
            var answers = new List<DnsAnswer>();
            for (int i = 0; i < an + ns + ar; i++)
            {
                if (off >= msg.Length) break;
                ReadDnsName(msg, off, out int next);
                off = next;
                if (off + 10 > msg.Length) break;
                int type = U16BE(msg, off);
                int rdlen = U16BE(msg, off + 8);
                off += 10;
                if (off + rdlen > msg.Length) break;
                answers.Add(new DnsAnswer(type, Slice(msg, off, rdlen), off));
                off += rdlen;
            }

            using var outMs = new MemoryStream();
            foreach (DnsAnswer ans in answers)
            {
                switch (ans.Type)
                {
                    case 16: // TXT: character-strings of base32hex
                        var text = new StringBuilder();
                        int i = 0;
                        while (i < ans.Rdata.Length)
                        {
                            int len = ans.Rdata[i];
                            int take = Math.Min(len, ans.Rdata.Length - i - 1);
                            if (take > 0)
                            {
                                text.Append(Encoding.ASCII.GetString(
                                    ans.Rdata, i + 1, take));
                            }
                            i += 1 + len;
                        }
                        byte[] decoded = B32Decode(text.ToString());
                        outMs.Write(decoded, 0, decoded.Length);
                        break;
                    case 1:  // A raw bytes
                    case 28: // AAAA raw bytes
                        outMs.Write(ans.Rdata, 0, ans.Rdata.Length);
                        break;
                    case 5:  // CNAME base32hex labels
                    case 15: // MX
                    case 33: // SRV
                        int start = ans.RdataOffset +
                            (ans.Type == 15 ? 2 : ans.Type == 33 ? 6 : 0);
                        string target = ReadDnsName(msg, start, out _);
                        byte[] unlabelled = Unlabels(target, "tirexnet.invalid");
                        outMs.Write(unlabelled, 0, unlabelled.Length);
                        break;
                    case 65: // HTTPS: priority2 + root1 + key2 + len2 + data
                        if (ans.Rdata.Length > 7)
                            outMs.Write(ans.Rdata, 7, ans.Rdata.Length - 7);
                        break;
                    default: // OPT and anything else: ignore
                        break;
                }
            }
            return outMs.ToArray();
        }

        // -- small helpers -----------------------------------------------------

        private static byte[] Slice(byte[] bytes, int offset, int length)
        {
            var result = new byte[length];
            Array.Copy(bytes, offset, result, 0, length);
            return result;
        }

        private static bool StartsWithAscii(byte[] bytes, string prefix)
        {
            if (bytes.Length < prefix.Length) return false;
            for (int i = 0; i < prefix.Length; i++)
            {
                if (bytes[i] != (byte)prefix[i]) return false;
            }
            return true;
        }

        private static byte[] ReadExact(Stream stream, int count)
        {
            var buf = new byte[count];
            int off = 0;
            while (off < count)
            {
                int read = stream.Read(buf, off, count - off);
                if (read <= 0)
                    throw new EndOfStreamException(
                        $"unexpected EOF ({off}/{count} bytes)");
                off += read;
            }
            return buf;
        }

        private static string Base64UrlEncode(byte[] data)
        {
            return Convert.ToBase64String(data)
                .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }

        private static byte[] Base64UrlDecode(string s)
        {
            string b64 = s.Trim().Replace('-', '+').Replace('_', '/');
            switch (b64.Length % 4)
            {
                case 2: b64 += "=="; break;
                case 3: b64 += "="; break;
                case 1: throw new ArgumentException("invalid base64url length");
            }
            try
            {
                return Convert.FromBase64String(b64);
            }
            catch (FormatException e)
            {
                throw new ArgumentException("invalid base64url data", e);
            }
        }

        private static byte[] HexDecode(string s)
        {
            string clean = s.Trim();
            if (clean.Length % 2 != 0)
                throw new ArgumentException("odd-length hex string");
            var outBytes = new byte[clean.Length / 2];
            for (int i = 0; i < outBytes.Length; i++)
            {
                int hi = HexDigit(clean[i * 2]);
                int lo = HexDigit(clean[i * 2 + 1]);
                if (hi < 0 || lo < 0)
                    throw new ArgumentException("invalid hex string");
                outBytes[i] = (byte)((hi << 4) | lo);
            }
            return outBytes;
        }

        private static int HexDigit(char c)
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        private static string HexEncode(byte[] data)
        {
            const string digits = "0123456789abcdef";
            var sb = new StringBuilder(data.Length * 2);
            foreach (byte b in data)
            {
                sb.Append(digits[b >> 4]);
                sb.Append(digits[b & 0xF]);
            }
            return sb.ToString();
        }

        private static string JsonEscape(string s)
        {
            var sb = new StringBuilder();
            foreach (char ch in s)
            {
                switch (ch)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (ch < 0x20) sb.Append($"\\u{(int)ch:x4}");
                        else sb.Append(ch);
                        break;
                }
            }
            return sb.ToString();
        }
    }
}
