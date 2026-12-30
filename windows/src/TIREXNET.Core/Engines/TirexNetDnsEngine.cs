// TirexNetDnsEngine.cs - TIREXNET DNS tunnel client engine (Windows / C#).
//
// Self-contained single file: no NuGet packages, only the .NET base class
// library (.NET 6+). Client side of the Python reference protocol:
//   config     tirexnet://<base64url(JSON)>#tirexnet (tag "tirexnet");
//              v2 fields optional: mtu_min/mtu_max, parallel, hedge_ms,
//              fec, keepalive_ms, doh[] - v1 configs keep working.
//   handshake  TX1H + ephPub32 + seal(helloKey, token), qtype fallback loop
//   crypto     X25519 + HKDF-SHA256 + ChaCha20-Poly1305
//   frames     reliable ordered delivery, adaptive RTO, fast retransmit,
//              XOR FEC parity groups (0xF0) recovering one lost wire/group,
//              ACK/PING sentinel seq (lost ACK never deadlocks the stream)
//   transport  scored multipath resolvers (EWMA RTT/jitter, quality,
//              cooldown), parallel poll workers, UDP -> TCP/53 -> DoH
//              fallback, big-capacity qtypes preferred, adaptive MTU,
//              backpressure (bounded queue + unacked window), keepalive,
//              paced empty polls, fast reconnect with jitter, GetStatus().
//   local      SOCKS5 (no-auth, CONNECT, IPv4/domain/IPv6) on 127.0.0.1:1080.
// Honest limit: if DNS is fully walled and HTTPS is too, no DNS tunnel
// works. Realistic speed is tens to hundreds of KB/s.

#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace TirexNet.Dns
{
    public sealed class TirexNetDnsConfig
    {
        public string Name { get; set; } = "";
        public string Domain { get; set; } = "";
        public byte[] Pubkey { get; set; } = Array.Empty<byte>();
        public string Token { get; set; } = "";
        public List<string> Resolvers { get; set; } =
            TirexNetDnsEngine.DefaultResolvers.ToList();
        public List<string> QueryTypes { get; set; } =
            TirexNetDnsEngine.DefaultQueryTypes.ToList();
        public int Mtu { get; set; } = 110;
        public string DnsTcp { get; set; } = "auto";
        public string Mode { get; set; } = "nin";
        public int Version { get; set; } = 1;
        public long Quota { get; set; }
        public long Expiry { get; set; }
        // v2 optional fields
        public int MtuMin { get; set; } = 70;
        public int MtuMax { get; set; } = 180;
        public int Parallel { get; set; } = 2;
        public int HedgeMs { get; set; } = 350;
        public int Fec { get; set; } = 4;
        public long KeepaliveMs { get; set; } = 15000;
        public List<string> Doh { get; set; } =
            TirexNetDnsEngine.DefaultDoh.ToList();
    }

    public sealed class TirexNetDnsEngine : IDisposable
    {
        public sealed class SessionInfo
        {
            internal SessionInfo(string sidHex, long quota, long used, long expiry)
            {
                SidHex = sidHex; Quota = quota; Used = used; Expiry = expiry;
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
                Resolver = resolver; Ok = ok; RttMs = rttMs; Note = note;
            }
            public string Resolver { get; }
            public bool Ok { get; }
            public long RttMs { get; }
            public string Note { get; }
        }

        public sealed class ResolverStatus
        {
            internal ResolverStatus(string address, long rttMs, double quality,
                int fails, long ok)
            {
                Address = address; RttMs = rttMs; Quality = quality;
                Fails = fails; Ok = ok;
            }
            public string Address { get; }
            public long RttMs { get; }
            public double Quality { get; }
            public int Fails { get; }
            public long Ok { get; }
        }

        /// <summary>Real live status: state/resolver/transport/speed/error.</summary>
        public sealed class Status
        {
            public string State { get; internal set; } = "idle";
            public bool Connected { get; internal set; }
            public string Domain { get; internal set; } = "";
            public string Resolver { get; internal set; } = "";
            public string Transport { get; internal set; } = "";
            public string Qtype { get; internal set; } = "";
            public long RttMs { get; internal set; }
            public int Mtu { get; internal set; }
            public int MtuMin { get; internal set; }
            public int MtuMax { get; internal set; }
            public int Parallel { get; internal set; }
            public int Fec { get; internal set; }
            public long BytesUp { get; internal set; }
            public long BytesDown { get; internal set; }
            public long UpBps { get; internal set; }
            public long DownBps { get; internal set; }
            public long Queries { get; internal set; }
            public long Errors { get; internal set; }
            public long Reconnects { get; internal set; }
            public int Streams { get; internal set; }
            public long QueuedBytes { get; internal set; }
            public int Unacked { get; internal set; }
            public long RtoMs { get; internal set; }
            public string LastError { get; internal set; } = "";
            public long FecRecovered { get; internal set; }
            public long Retransmits { get; internal set; }
            public List<ResolverStatus> Resolvers { get; internal set; } =
                new List<ResolverStatus>();
        }

        public static readonly IReadOnlyList<string> DefaultResolvers = new[]
        {
            "217.218.127.127", "217.218.155.155", "185.51.200.2", "178.22.122.100",
            "185.55.226.26", "5.202.100.100", "85.15.1.14", "2.188.21.20",
            "8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.4.4", "1.0.0.1"
        };

        public static readonly IReadOnlyList<string> DefaultQueryTypes = new[]
        {
            "TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A"
        };

        public static readonly IReadOnlyList<string> DefaultDoh = new[]
        {
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/dns-query"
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
        private static readonly HttpClient DohHttp = new HttpClient();

        private static byte[] MakeBasepoint()
        {
            var b = new byte[32];
            b[0] = 9;
            return b;
        }

        public Action<string>? OnLog { get; set; }

        private long _bytesUp;
        private long _bytesDown;
        private long _queries;
        private long _errors;
        private long _reconnects;
        public long BytesUp => Interlocked.Read(ref _bytesUp);
        public long BytesDown => Interlocked.Read(ref _bytesDown);
        public long Queries => Interlocked.Read(ref _queries);

        public SessionInfo? CurrentSession { get; private set; }
        public string State { get; private set; } = "idle";
        public string LastError { get; private set; } = "";
        public bool IsConnected => _peer != null && _alive && !_reconnecting;

        private readonly TirexNetDnsConfig _config;
        private readonly RandomNumberGenerator _rng = RandomNumberGenerator.Create();
        private readonly List<Resolver> _resolvers;
        private readonly List<DohEndpoint> _doh;
        private readonly List<int> _qtypeCodes;
        private readonly ConcurrentDictionary<int, double> _qquality =
            new ConcurrentDictionary<int, double>();
        private readonly int _qnameCap;
        private readonly int _mtuMax;
        private readonly int _mtuMin;
        private volatile int _mtuCur;
        private int _mtuStreak;
        private int DataChunk => Math.Max(16, _mtuCur - 41);
        private readonly int _parallel;
        private readonly int _fecN;
        private readonly long _keepaliveMs;

        private readonly object _lifecycleLock = new object();
        private readonly object _stateLock = new object();
        private readonly object _deliverLock = new object();
        private readonly object _pollLock = new object();
        private long _lastEmptyPollMs;
        private volatile Peer? _peer;
        private volatile byte[]? _sid;
        private readonly List<byte[]> _outQueue = new List<byte[]>();
        private long _outBytes;
        private const long OutCap = 512L * 1024;
        private int _nextStreamId = 1;
        private int _qi;
        private volatile int _generation;
        private volatile bool _reconnecting;
        private string _lastResolver = "";
        private string _lastTransport = "";
        private string _lastQtype = "";
        private long _lastRttMs;
        private long _bpsT = Environment.TickCount64;
        private long _bpsUp0, _bpsDown0, _bpsUp, _bpsDown;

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
                .Select(r => new Resolver(r.Trim())).ToList();
            if (_resolvers.Count == 0)
                _resolvers = DefaultResolvers.Select(r => new Resolver(r)).ToList();
            _doh = (config.Doh ?? new List<string>())
                .Where(u => u.StartsWith("https://"))
                .Select(u => new DohEndpoint(u)).ToList();
            _qtypeCodes = (config.QueryTypes ?? new List<string>())
                .Select(q => q.Trim().ToUpperInvariant())
                .Where(q => QTypes.ContainsKey(q))
                .Select(q => QTypes[q]).ToList();
            if (_qtypeCodes.Count == 0)
                _qtypeCodes = DefaultQueryTypes.Select(q => QTypes[q]).ToList();
            foreach (int q in _qtypeCodes) _qquality[q] = 0.7;

            _qnameCap = Math.Max(50, (240 - config.Domain.Length - 1) * 5 / 8 - 2);
            _mtuMax = Math.Min(Math.Clamp(config.MtuMax, 50, 220), _qnameCap);
            _mtuMin = Math.Min(Math.Clamp(config.MtuMin, 50, 220), _mtuMax);
            _mtuCur = Math.Clamp(config.Mtu, _mtuMin, _mtuMax);
            _parallel = Math.Clamp(config.Parallel, 1, 4);
            _fecN = Math.Clamp(config.Fec, 0, 16);
            _keepaliveMs = Math.Clamp(config.KeepaliveMs, 2000, 120000);
        }

        public TirexNetDnsEngine(string uri) : this(ParseUri(uri)) { }

        private void Log(string msg)
        {
            try { OnLog?.Invoke(msg); } catch { }
        }

        public SessionInfo Connect()
        {
            lock (_lifecycleLock)
            {
                if (IsConnected && CurrentSession != null) return CurrentSession;
                _stopping = false;
                State = "connecting";
                SessionInfo info;
                try { info = Handshake(); }
                catch (Exception e)
                {
                    State = "error"; LastError = e.Message; throw;
                }
                _alive = true;
                State = "connected";
                StartWorkers();
                return info;
            }
        }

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
                    IsBackground = true, Name = "tirexnet-dns-socks"
                };
                _acceptThread.Start();
                int bound = ((IPEndPoint)listener.LocalEndpoint).Port;
                Log($"TIREXNET DNS SOCKS5 {host}:{bound}");
                return bound;
            }
        }

        public Task<int> StartSocksAsync(int port = 1080, string host = "127.0.0.1")
        {
            return Task.Run(() => StartSocks(port, host));
        }

        public void Stop()
        {
            _stopping = true;
            _alive = false;
            State = "stopped";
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
                _peer = null; _sid = null;
                _outQueue.Clear(); _outBytes = 0;
                Monitor.PulseAll(_stateLock);
            }
            CurrentSession = null;
            List<Thread> pumps;
            lock (_pumpThreads) { pumps = _pumpThreads.ToList(); _pumpThreads.Clear(); }
            foreach (Thread pump in pumps)
            {
                if (pump != Thread.CurrentThread)
                {
                    pump.Interrupt();
                    pump.Join(500);
                }
            }
            _acceptThread = null;
        }

        public void Dispose()
        {
            Stop();
            _rng.Dispose();
        }

        private void StartWorkers()
        {
            lock (_pumpThreads)
            {
                _pumpThreads.RemoveAll(t => !t.IsAlive);
                while (_pumpThreads.Count < _parallel)
                {
                    var t = new Thread(PumpLoop)
                    {
                        IsBackground = true,
                        Name = $"tirexnet-dns-pump-{_pumpThreads.Count}"
                    };
                    t.Start();
                    _pumpThreads.Add(t);
                }
            }
        }

        public Status GetStatus()
        {
            long now = Environment.TickCount64;
            lock (_stateLock)
            {
                long dt = now - _bpsT;
                if (dt >= 1000)
                {
                    _bpsUp = (BytesUp - _bpsUp0) * 1000 / dt;
                    _bpsDown = (BytesDown - _bpsDown0) * 1000 / dt;
                    _bpsT = now; _bpsUp0 = BytesUp; _bpsDown0 = BytesDown;
                }
            }
            Peer? p = _peer;
            long queued;
            lock (_stateLock) { queued = _outBytes; }
            return new Status
            {
                State = State, Connected = IsConnected,
                Domain = _config.Domain, Resolver = _lastResolver,
                Transport = _lastTransport, Qtype = _lastQtype,
                RttMs = _lastRttMs, Mtu = _mtuCur, MtuMin = _mtuMin,
                MtuMax = _mtuMax, Parallel = _parallel, Fec = _fecN,
                BytesUp = BytesUp, BytesDown = BytesDown,
                UpBps = _bpsUp, DownBps = _bpsDown,
                Queries = Queries,
                Errors = Interlocked.Read(ref _errors),
                Reconnects = Interlocked.Read(ref _reconnects),
                Streams = _streams.Count, QueuedBytes = queued,
                Unacked = p?.UnackedCount() ?? 0,
                RtoMs = p?.RtoMs() ?? 0, LastError = LastError,
                FecRecovered = p?.FecRecovered ?? 0,
                Retransmits = p?.RetransmitCount ?? 0,
                Resolvers = _resolvers.OrderByDescending(r => r.Score).Take(5)
                    .Select(r => new ResolverStatus(
                        r.Address, r.RttMs, r.Quality, r.Fails, r.Ok)).ToList()
            };
        }

        // -- handshake -------------------------------------------------------
        private SessionInfo Handshake()
        {
            Exception? last = null;
            foreach (string qtName in new[]
                     { "TXT", "HTTPS", "AAAA", "TXT", "HTTPS",
                       "CNAME", "MX", "SRV", "A", "TXT" })
            {
                var priv = new byte[32];
                _rng.GetBytes(priv);
                try
                {
                    byte[] pub = X25519(priv, Basepoint);
                    byte[] shared = X25519(priv, _config.Pubkey);
                    if (shared.All(b => b == 0))
                        throw new IOException(
                            "bad server pubkey (all-zero X25519 output)");
                    byte[] helloKey = HkdfSha256(shared,
                        Encoding.UTF8.GetBytes("hello"), 32);
                    byte[] wire;
                    using (var ms = new MemoryStream())
                    {
                        ms.Write(Encoding.ASCII.GetBytes("TX1H"), 0, 4);
                        ms.Write(pub, 0, pub.Length);
                        byte[] sealedToken = ChaChaPolySeal(helloKey,
                            new byte[12], Encoding.UTF8.GetBytes(_config.Token),
                            AadHello);
                        ms.Write(sealedToken, 0, sealedToken.Length);
                        wire = ms.ToArray();
                    }
                    byte[] down = Exchange(wire, QTypes[qtName],
                        maxResolvers: _resolvers.Count, retrySame: true,
                        accept: d => StartsWithAscii(d, "TX1A") ||
                                     StartsWithAscii(d, "TX1E"));
                    if (StartsWithAscii(down, "TX1E"))
                        throw new IOException("server rejected handshake: " +
                            Encoding.UTF8.GetString(down));
                    if (!StartsWithAscii(down, "TX1A") || down.Length < 4 + 32 + 16)
                        throw new IOException(
                            $"bad handshake response ({down.Length} bytes)");
                    byte[] serverEphPub = Slice(down, 4, 32);
                    var replyNonce = new byte[12];
                    replyNonce[0] = 1;
                    string infoJson = Encoding.UTF8.GetString(ChaChaPolyOpen(
                        helloKey, replyNonce,
                        Slice(down, 36, down.Length - 36), AadHello));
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
                    byte[] keys = HkdfSha256(sessionShared, sessionInfo, 64);
                    var newPeer = new Peer(Slice(keys, 0, 32),
                        Slice(keys, 32, 32), dirSend: 0, fecN: _fecN);
                    Array.Clear(keys, 0, keys.Length);
                    var result = new SessionInfo(sidHex, quota, used, expiry);
                    lock (_stateLock)
                    {
                        _peer = newPeer; _sid = newSid;
                        _outQueue.Clear(); _outBytes = 0; _generation++;
                        Monitor.PulseAll(_stateLock);
                    }
                    CurrentSession = result;
                    Log($"handshake ok sid={sidHex} quota={quota} used={used}");
                    return result;
                }
                catch (IOException e)
                {
                    if (e.Message.StartsWith("server rejected")) throw;
                    last = e;
                }
                finally
                {
                    Array.Clear(priv, 0, priv.Length);
                }
            }
            throw new IOException($"handshake failed: {last?.Message}", last);
        }

        private void Reconnect(int generation)
        {
            lock (_stateLock)
            {
                if (_reconnecting || generation != _generation || _stopping)
                    return;
                _reconnecting = true;
            }
            State = "reconnecting";
            foreach (TcpClient client in _streams.Values)
            {
                try { client.Close(); } catch { }
            }
            _streams.Clear();
            long delay = 200;
            var rnd = new Random();
            try
            {
                while (!_stopping)
                {
                    try
                    {
                        Handshake();
                        Interlocked.Increment(ref _reconnects);
                        State = "connected";
                        return;
                    }
                    catch (Exception e)
                    {
                        LastError = e.Message;
                        SleepQuiet((int)(delay + rnd.NextDouble() * delay));
                        delay = Math.Min(8000, delay * 2);
                    }
                }
            }
            finally
            {
                _reconnecting = false;
            }
        }

        // -- DNS exchange ----------------------------------------------------
        private static int Qcap(int qtype)
        {
            switch (qtype)
            {
                case 16: case 10: return 880;
                case 65: return 290;
                case 28: return 240;
                case 5: case 15: case 33: return 88;
                case 1: return 60;
                default: return 100;
            }
        }

        private int PickQtype(int? forced)
        {
            if (forced.HasValue) return forced.Value;
            int qi = Interlocked.Increment(ref _qi);
            var big = _qtypeCodes.Where(q => Qcap(q) >= 240).ToList();
            var pool0 = (qi % 16 == 0 || big.Count == 0) ? _qtypeCodes : big;
            var healthy = pool0
                .Where(q => (_qquality.TryGetValue(q, out double v) ? v : 0.7) > 0.35)
                .ToList();
            var pool = healthy.Count > 0 ? healthy : pool0;
            var weighted = pool.Contains(16)
                ? pool.Concat(new[] { 16, 16, 16 }).ToList() : pool;
            return weighted[Math.Abs(qi) % weighted.Count];
        }

        private void MtuGood(int wireLen)
        {
            lock (_stateLock)
            {
                if (wireLen >= _mtuCur - 8 && _mtuCur < _mtuMax)
                {
                    if (++_mtuStreak >= 8)
                    {
                        _mtuCur = Math.Min(_mtuMax, _mtuCur + 10);
                        _mtuStreak = 0;
                    }
                }
                else _mtuStreak = 0;
            }
        }

        private void MtuBad()
        {
            lock (_stateLock)
            {
                _mtuStreak = 0;
                if (_mtuCur > _mtuMin)
                    _mtuCur = Math.Max(_mtuMin, (int)(_mtuCur * 0.8));
            }
        }

        private sealed class Attempt
        {
            public string Transport = "";
            public string Address = "";
            public Resolver? Resolver;
            public DohEndpoint? Doh;
        }

        private List<Attempt> Attempts(int maxResolvers)
        {
            var ranked = _resolvers.OrderByDescending(r => r.Score).ToList();
            var plan = new List<Attempt>();
            string mode = (_config.DnsTcp ?? "auto").ToLowerInvariant();
            if (mode != "only" && mode != "doh")
                foreach (Resolver r in ranked.Take(maxResolvers))
                    plan.Add(new Attempt
                        { Transport = "udp", Address = r.Address, Resolver = r });
            if (mode != "off" && mode != "doh")
                foreach (Resolver r in ranked.Take(maxResolvers))
                    plan.Add(new Attempt
                        { Transport = "tcp", Address = r.Address, Resolver = r });
            if (mode == "doh" || mode == "auto" || mode == "on")
                foreach (DohEndpoint d in _doh.OrderByDescending(d => d.Score))
                    plan.Add(new Attempt
                        { Transport = "doh", Address = d.Address, Doh = d });
            if (plan.Count == 0)
                foreach (Resolver r in ranked.Take(maxResolvers))
                    plan.Add(new Attempt
                        { Transport = "udp", Address = r.Address, Resolver = r });
            return plan;
        }

        private byte[] Exchange(byte[] wire, int? forcedQtype = null,
            int maxResolvers = 4, bool retrySame = false,
            Func<byte[], bool>? accept = null)
        {
            int qtype = PickQtype(forcedQtype);
            string name = Labels(wire, _config.Domain);
            if (name.Length > 240)
            {
                MtuBad();
                throw new IOException(
                    $"qname too long ({name.Length}), lower mtu");
            }
            var txidBytes = new byte[2];
            _rng.GetBytes(txidBytes);
            int txid = U16BE(txidBytes, 0);
            byte[] msg = DnsQuery(name, qtype, txid);
            Exception? last = null;
            foreach (Attempt attempt in Attempts(maxResolvers))
            {
                if (_stopping) throw new IOException("engine stopping");
                long started = Environment.TickCount64;
                byte[] resp;
                try
                {
                    resp = attempt.Doh != null
                        ? attempt.Doh.Query(msg, 4000)
                        : QueryResolver(attempt.Resolver!, msg,
                            attempt.Transport == "tcp", 2500);
                }
                catch (Exception e)
                {
                    last = e; continue;
                }
                if (resp.Length < 2 || U16BE(resp, 0) != txid)
                {
                    last = new IOException(
                        $"txid mismatch from {attempt.Address}");
                    continue;
                }
                byte[] down;
                try { down = DecodeAnswers(resp); }
                catch (Exception e) { last = e; continue; }
                if (down.Length > 0 && (accept == null || accept(down)))
                {
                    Interlocked.Increment(ref _queries);
                    _lastResolver = attempt.Address;
                    _lastTransport = attempt.Transport;
                    _lastQtype = QTypes.FirstOrDefault(
                        kv => kv.Value == qtype).Key ?? qtype.ToString();
                    _lastRttMs = Environment.TickCount64 - started;
                    double q = _qquality.TryGetValue(qtype, out double v)
                        ? v : 0.7;
                    _qquality[qtype] = q + 0.12 * (1 - q);
                    MtuGood(wire.Length);
                    return down;
                }
                _qquality[qtype] =
                    (_qquality.TryGetValue(qtype, out double qv) ? qv : 0.7) * 0.6;
                bool tc = resp.Length >= 4 && (U16BE(resp, 2) & 0x0200) != 0;
                if (tc && attempt.Transport == "udp") continue;
                last = new IOException(
                    $"empty downstream via {attempt.Address} qtype={qtype}");
                if (retrySame) continue;
                MtuBad();
                throw last;
            }
            MtuBad();
            throw new IOException($"all resolvers failed: {last?.Message}", last);
        }

        private byte[] QueryResolver(Resolver resolver, byte[] msg, bool tcp,
            int timeoutMs)
        {
            long started = Environment.TickCount64;
            try
            {
                byte[] data;
                if (tcp)
                {
                    var client = new TcpClient();
                    _activeSockets[client.Client] = 0;
                    try
                    {
                        Task connectTask =
                            client.ConnectAsync(resolver.Host, resolver.Port);
                        bool completed;
                        try { completed = connectTask.Wait(timeoutMs); }
                        catch (AggregateException ex)
                        {
                            throw ex.InnerException ?? ex;
                        }
                        if (!completed)
                        {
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
                        client.Connect(resolver.Host, resolver.Port);
                        client.Send(msg, msg.Length);
                        long deadline = started + timeoutMs;
                        byte[]? found = null;
                        while (Environment.TickCount64 < deadline)
                        {
                            client.Client.ReceiveTimeout = (int)Math.Max(50,
                                deadline - Environment.TickCount64);
                            var remote = new IPEndPoint(IPAddress.Any, 0);
                            byte[] chunk = client.Receive(ref remote);
                            if (chunk.Length >= 2 && chunk[0] == msg[0] &&
                                chunk[1] == msg[1])
                            {
                                found = chunk; break;
                            }
                        }
                        data = found ??
                            throw new TimeoutException("dns udp timeout");
                    }
                    finally
                    {
                        _activeSockets.TryRemove(client.Client, out _);
                        try { client.Close(); } catch { }
                    }
                }
                resolver.Good(tcp ? "tcp" : "udp",
                    Environment.TickCount64 - started);
                return data;
            }
            catch (Exception e)
            {
                resolver.Bad(tcp ? "tcp" : "udp", e);
                throw;
            }
        }

        public List<ScanResult> ScanResolvers(int timeoutMs = 2000)
        {
            var results = new ConcurrentBag<ScanResult>();
            var threads = new List<Thread>();
            foreach (Resolver resolver in _resolvers)
            {
                Resolver r = resolver;
                var t = new Thread(() =>
                {
                    long started = Environment.TickCount64;
                    try
                    {
                        var txidBytes = new byte[2];
                        _rng.GetBytes(txidBytes);
                        byte[] msg = DnsQuery("txprobe." + _config.Domain,
                            QTypes["TXT"], U16BE(txidBytes, 0));
                        byte[] resp = QueryResolver(r, msg, false, timeoutMs);
                        byte[] down = DecodeAnswers(resp);
                        results.Add(new ScanResult(r.Address, down.Length > 0,
                            Environment.TickCount64 - started,
                            down.Length > 0 ? "ok" : "no-answer"));
                    }
                    catch (Exception e)
                    {
                        string note = e.Message ?? e.GetType().Name;
                        if (note.Length > 60) note = note.Substring(0, 60);
                        results.Add(new ScanResult(r.Address, false,
                            Environment.TickCount64 - started, note));
                    }
                }) { IsBackground = true };
                t.Start(); threads.Add(t);
            }
            foreach (DohEndpoint d in _doh)
            {
                DohEndpoint ep = d;
                var t = new Thread(() =>
                {
                    long started = Environment.TickCount64;
                    try
                    {
                        var txidBytes = new byte[2];
                        _rng.GetBytes(txidBytes);
                        byte[] msg = DnsQuery("txprobe." + _config.Domain,
                            QTypes["TXT"], U16BE(txidBytes, 0));
                        byte[] down = DecodeAnswers(ep.Query(msg, timeoutMs));
                        results.Add(new ScanResult(ep.Address, down.Length > 0,
                            Environment.TickCount64 - started,
                            down.Length > 0 ? "ok" : "no-answer"));
                    }
                    catch (Exception e)
                    {
                        string note = e.Message ?? e.GetType().Name;
                        if (note.Length > 60) note = note.Substring(0, 60);
                        results.Add(new ScanResult(ep.Address, false,
                            Environment.TickCount64 - started, note));
                    }
                }) { IsBackground = true };
                t.Start(); threads.Add(t);
            }
            foreach (Thread t in threads) t.Join(timeoutMs + 2000);
            return results.OrderByDescending(r => r.Ok)
                .ThenBy(r => r.RttMs).ToList();
        }

        private sealed class Resolver
        {
            public string Address { get; }
            public string Host { get; }
            public int Port { get; }
            public long RttMs = 300;
            public double JitterMs = 50;
            public double Quality = 0.7;
            public int Fails;
            public long Ok;
            public long CooldownUntilMs;
            public string LastError = "";
            public readonly ConcurrentDictionary<string, double>
                TransportQuality = new ConcurrentDictionary<string, double>();

            public double Score
            {
                get
                {
                    double s = Quality / (0.05 + RttMs / 1000.0 + JitterMs / 1000.0);
                    if (Environment.TickCount64 < CooldownUntilMs) s *= 0.05;
                    return s;
                }
            }

            public Resolver(string address)
            {
                Address = address;
                TransportQuality["udp"] = 0.7;
                TransportQuality["tcp"] = 0.7;
                TransportQuality["doh"] = 0.7;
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

            public void Good(string transport, long dtMs)
            {
                JitterMs = 0.8 * JitterMs + 0.2 * Math.Abs(dtMs - RttMs);
                RttMs = (long)(0.8 * RttMs + 0.2 * dtMs);
                Quality += 0.12 * (1 - Quality);
                double q = TransportQuality.TryGetValue(transport, out double v)
                    ? v : 0.7;
                TransportQuality[transport] = q + 0.15 * (1 - q);
                Fails = 0; Ok++; CooldownUntilMs = 0;
            }

            public void Bad(string transport, Exception e)
            {
                Quality *= 0.62;
                double q = TransportQuality.TryGetValue(transport, out double v)
                    ? v : 0.7;
                TransportQuality[transport] = q * 0.55;
                Fails++;
                LastError = (e.Message ?? "").Substring(
                    0, Math.Min(120, (e.Message ?? "").Length));
                CooldownUntilMs = Environment.TickCount64 +
                    Math.Min(30000, 500L * (1L << Math.Min(Fails, 6)));
            }
        }

        private sealed class DohEndpoint
        {
            public string Address { get; }
            public long RttMs = 400;
            public double Quality = 0.6;
            public int Fails;
            public long CooldownUntilMs;
            public double Score
            {
                get
                {
                    double s = Quality / (0.05 + RttMs / 1000.0);
                    if (Environment.TickCount64 < CooldownUntilMs) s *= 0.05;
                    return s;
                }
            }

            public DohEndpoint(string address) { Address = address; }

            public byte[] Query(byte[] msg, int timeoutMs)
            {
                long started = Environment.TickCount64;
                try
                {
                    using var cts = new CancellationTokenSource(timeoutMs);
                    using var content = new ByteArrayContent(msg);
                    content.Headers.ContentType =
                        new System.Net.Http.Headers.MediaTypeHeaderValue(
                            "application/dns-message");
                    using var req = new HttpRequestMessage(HttpMethod.Post,
                        Address) { Content = content };
                    req.Headers.Accept.Add(
                        new System.Net.Http.Headers.MediaTypeWithQualityHeaderValue(
                            "application/dns-message"));
                    using HttpResponseMessage resp =
                        DohHttp.Send(req, cts.Token);
                    resp.EnsureSuccessStatusCode();
                    byte[] data = resp.Content.ReadAsByteArrayAsync(cts.Token)
                        .GetAwaiter().GetResult();
                    if (data.Length < 12 || data[0] != msg[0] || data[1] != msg[1])
                        throw new IOException("doh bad response");
                    RttMs = (long)(0.8 * RttMs +
                        0.2 * (Environment.TickCount64 - started));
                    Quality += 0.12 * (1 - Quality);
                    Fails = 0; CooldownUntilMs = 0;
                    return data;
                }
                catch (Exception)
                {
                    Quality *= 0.62; Fails++;
                    CooldownUntilMs = Environment.TickCount64 +
                        Math.Min(30000, 500L * (1L << Math.Min(Fails, 6)));
                    throw;
                }
            }
        }

        // -- frame layer -----------------------------------------------------
        public void SendFrame(int ftype, int stream, byte[]? payload = null)
        {
            payload = payload ?? Array.Empty<byte>();
            int cap = DataChunk; // capture once: adaptive MTU mid-split corrupts
            if (ftype == TData && payload.Length > cap)
            {
                for (int off = 0; off < payload.Length; off += cap)
                {
                    int len = Math.Min(cap, payload.Length - off);
                    SendFrame(ftype, stream, Slice(payload, off, len));
                }
                return;
            }
            long deadline = Environment.TickCount64 + 60000;
            lock (_stateLock)
            {
                while (ftype == TData && _alive && !_stopping &&
                       (_outBytes > OutCap ||
                        (_peer?.UnackedCount() ?? 0) > 64))
                {
                    if (Environment.TickCount64 > deadline)
                        throw new IOException(
                            "send queue full (backpressure timeout)");
                    Monitor.Wait(_stateLock, 500);
                }
                Peer peer = _peer ?? throw new IOException("not connected");
                byte[] wire = peer.Make(ftype, stream, payload);
                _outQueue.Add(wire); _outBytes += wire.Length;
                foreach (byte[] parity in peer.DrainParity())
                {
                    _outQueue.Add(parity); _outBytes += parity.Length;
                }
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
                SendFrame(TOpen, id,
                    Encoding.UTF8.GetBytes($"{host}:{port}"));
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
                        catch { CloseStream(stream); }
                    }
                    break;
                case TClose:
                case TErr:
                    CloseStream(stream);
                    break;
                default:
                    break;
            }
        }

        private void PumpLoop()
        {
            int idleStreak = 0;
            bool downFull = false;
            var rnd = new Random();
            while (_alive && !_stopping)
            {
                Peer? currentPeer = _peer;
                byte[]? currentSid = _sid;
                int generation = _generation;
                if (currentPeer == null || currentSid == null || _reconnecting)
                {
                    SleepQuiet(50);
                    continue;
                }
                List<byte[]> queued;
                lock (_stateLock)
                {
                    queued = _outQueue.ToList();
                    _outQueue.Clear(); _outBytes = 0;
                    Monitor.PulseAll(_stateLock);
                }
                var wires = new List<byte[]>();
                var seen = new HashSet<byte[]>();
                foreach (byte[] w in queued.Concat(currentPeer.Retransmits()))
                {
                    if (seen.Add(w)) wires.Add(w);
                }
                byte[] up;
                var rest = new List<byte[]>();
                var packed = new List<byte[]>();
                using (var ms = new MemoryStream())
                {
                    ms.Write(currentSid, 0, currentSid.Length);
                    foreach (byte[] w in wires)
                    {
                        if (ms.Length == 4 && 4 + 2 + w.Length > _qnameCap)
                        {
                            if (w.Length > 0 && w[0] == 0xF0)
                                continue; // oversized parity: drop, ARQ delivers
                            rest.Add(w);
                            continue;
                        }
                        if (ms.Length + 2 + w.Length <= _mtuCur ||
                            ms.Length == 4)
                        {
                            ms.WriteByte((byte)(w.Length >> 8));
                            ms.WriteByte((byte)w.Length);
                            ms.Write(w, 0, w.Length);
                            packed.Add(w);
                        }
                        else if (queued.Contains(w))
                        {
                            rest.Add(w);
                        }
                    }
                    if (rest.Count > 0)
                    {
                        lock (_stateLock)
                        {
                            _outQueue.InsertRange(0, rest);
                            _outBytes += rest.Sum(w => (long)w.Length);
                        }
                    }
                    if (ms.Length == 4)
                    {
                        idleStreak++;
                        long interval;
                        if (!_streams.IsEmpty ||
                            currentPeer.UnackedCount() > 0)
                        {
                            interval = downFull ? 0
                                : Math.Max(10, Math.Min(50, _lastRttMs / 2));
                        }
                        else
                        {
                            interval = Math.Min(_keepaliveMs,
                                100L * (1L << Math.Min(idleStreak, 6)));
                        }
                        long wait;
                        lock (_pollLock)
                        {
                            wait = _lastEmptyPollMs + interval -
                                Environment.TickCount64;
                            if (wait <= 0)
                                _lastEmptyPollMs = Environment.TickCount64;
                        }
                        if (wait > 0)
                        {
                            lock (_stateLock)
                            {
                                _outQueue.InsertRange(0, queued);
                                _outBytes += queued.Sum(w => (long)w.Length);
                            }
                            SleepQuiet((int)Math.Min(wait, 250));
                            continue;
                        }
                    }
                    else
                    {
                        idleStreak = 0;
                    }
                    byte[] ackWire = currentPeer.AckOnly();
                    if (ms.Length + 2 + ackWire.Length <= _mtuCur)
                    {
                        ms.WriteByte((byte)(ackWire.Length >> 8));
                        ms.WriteByte((byte)ackWire.Length);
                        ms.Write(ackWire, 0, ackWire.Length);
                    }
                    if (ms.Length + 6 <= _mtuCur)
                    {
                        ms.WriteByte(0xFF); ms.WriteByte(0xFF);
                        var nonce = new byte[4];
                        _rng.GetBytes(nonce);
                        ms.Write(nonce, 0, 4);
                    }
                    up = ms.ToArray();
                }
                byte[] down;
                try
                {
                    down = Exchange(up);
                }
                catch (Exception e)
                {
                    if (_stopping) break;
                    Interlocked.Increment(ref _errors);
                    LastError = e.Message;
                    lock (_stateLock)
                    {
                        var back = packed.Where(w => queued.Contains(w)).ToList();
                        _outQueue.InsertRange(0, back);
                        _outBytes += back.Sum(w => (long)w.Length);
                    }
                    SleepQuiet(150 + (int)(rnd.NextDouble() * 150));
                    continue;
                }
                Interlocked.Add(ref _bytesUp, up.Length);
                Interlocked.Add(ref _bytesDown, down.Length);
                if (StartsWithAscii(down, "TX1E"))
                {
                    string text = Encoding.UTF8.GetString(down);
                    LastError = text;
                    if (text.Contains("unknown-session")) Reconnect(generation);
                    else SleepQuiet(400);
                }
                else if (StartsWithAscii(down, "TX1."))
                {
                }
                else
                {
                    bool deliveredAny = false;
                    int off = 0;
                    while (off + 2 <= down.Length)
                    {
                        int len = U16BE(down, off);
                        off += 2;
                        if (off + len > down.Length) break;
                        byte[] w = Slice(down, off, len);
                        off += len;
                        if (w.Length == 0) continue;
                        // serialize receive+dispatch across parallel workers
                        lock (_deliverLock)
                        {
                            List<Peer.Frame> delivered;
                            try { delivered = currentPeer.Receive(w); }
                            catch { continue; }
                            foreach (Peer.Frame frame in delivered)
                            {
                                deliveredAny = true;
                                HandleFrame(frame.Ftype, frame.Stream,
                                    frame.Payload);
                            }
                        }
                    }
                    downFull = down.Length > 400;
                    if (deliveredAny) idleStreak = 0;
                }
            }
        }

        private static void SleepQuiet(int ms)
        {
            try { Thread.Sleep(ms); }
            catch (ThreadInterruptedException) { }
        }

        // -- SOCKS5 ----------------------------------------------------------
        private void AcceptLoop(TcpListener listener)
        {
            while (!_stopping)
            {
                TcpClient client;
                try { client = listener.AcceptTcpClient(); }
                catch
                {
                    if (_stopping) break;
                    SleepQuiet(50);
                    continue;
                }
                var thread = new Thread(() => SocksConn(client))
                {
                    IsBackground = true, Name = "tirexnet-dns-socks-conn"
                };
                thread.Start();
            }
        }

        private void SocksConn(TcpClient client)
        {
            int streamId = 0;
            bool handedOff = false;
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
                if (req[1] != 1)
                {
                    stream.Write(new byte[] { 5, 7, 0, 1, 0, 0, 0, 0, 0, 0 },
                        0, 10);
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
                        stream.Write(
                            new byte[] { 5, 8, 0, 1, 0, 0, 0, 0, 0, 0 }, 0, 10);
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
                    }) { IsBackground = true, Name = "tirexnet-dns-watchdog" };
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
            string domain = GetString(root, "domain", "").Trim().Trim('.')
                .ToLowerInvariant();
            if (domain.Length == 0 || domain.Contains(" ") ||
                domain.Contains(".."))
                throw new ArgumentException("config domain is invalid");
            string token = GetString(root, "token", "");
            if (token.Length == 0)
                throw new ArgumentException("config token is empty");
            List<string> resolvers = GetStringList(root, "resolvers");
            List<string> queryTypes = GetStringList(root, "query_types")
                .Where(q => QTypes.ContainsKey(q.ToUpperInvariant())).ToList();
            string dnsTcp = GetString(root, "dns_tcp", "auto");
            bool hasDoh = root.TryGetProperty("doh", out _);
            List<string> doh = hasDoh
                ? GetStringList(root, "doh")
                    .Where(u => u.StartsWith("https://")).ToList()
                : DefaultDoh.ToList();
            return new TirexNetDnsConfig
            {
                Name = GetString(root, "name", ""),
                Domain = domain,
                Pubkey = pubkey,
                Token = token,
                Resolvers = resolvers.Count > 0
                    ? resolvers : DefaultResolvers.ToList(),
                QueryTypes = queryTypes.Count > 0
                    ? queryTypes : DefaultQueryTypes.ToList(),
                Mtu = Math.Clamp((int)GetLong(root, "mtu", 110), 50, 220),
                DnsTcp = dnsTcp.Length > 0 ? dnsTcp : "auto",
                Mode = GetString(root, "mode", "nin"),
                Version = (int)GetLong(root, "v", 1),
                Quota = GetLong(root, "quota", 0),
                Expiry = GetLong(root, "expiry", 0),
                MtuMin = Math.Clamp((int)GetLong(root, "mtu_min", 70), 50, 220),
                MtuMax = Math.Clamp((int)GetLong(root, "mtu_max", 180), 50, 220),
                Parallel = Math.Clamp((int)GetLong(root, "parallel", 2), 1, 4),
                HedgeMs = Math.Clamp((int)GetLong(root, "hedge_ms", 350), 50, 3000),
                Fec = Math.Clamp((int)GetLong(root, "fec", 4), 0, 16),
                KeepaliveMs = Math.Clamp(
                    GetLong(root, "keepalive_ms", 15000), 2000, 120000),
                Doh = doh
            };
        }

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
                $"\"mtu\":{config.Mtu},\"mtu_min\":{config.MtuMin}," +
                $"\"mtu_max\":{config.MtuMax},\"parallel\":{config.Parallel}," +
                $"\"hedge_ms\":{config.HedgeMs},\"fec\":{config.Fec}," +
                $"\"keepalive_ms\":{config.KeepaliveMs}," +
                $"\"doh\":{Arr(config.Doh)}," +
                $"\"dns_tcp\":{Q(config.DnsTcp)}," +
                $"\"mode\":{Q(config.Mode)},\"quota\":{config.Quota}," +
                $"\"expiry\":{config.Expiry}}}";
            return "tirexnet://" +
                Base64UrlEncode(Encoding.UTF8.GetBytes(json)) + "#tirexnet";
        }

        private static string GetString(JsonElement root, string name,
            string fallback)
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
                HkdfSha256(key, Encoding.UTF8.GetBytes("hello"), 32),
                "32b6383e517864cc458610b4ca5aaca095b961f0834c23c2653b5c3112eb130a");
            byte[] labelData = new byte[] { 0, 1, 2, 3 }
                .Concat(Encoding.ASCII.GetBytes("hello")).ToArray();
            if (Labels(labelData, "t.test") != "000g40r8clm6oro.t.test")
                throw new InvalidOperationException("SelfTest labels mismatch");
            byte[] roundTrip = Unlabels(
                Labels(Encoding.ASCII.GetBytes("TX1H").Concat(key).ToArray(),
                    "t.test"), "t.test");
            if (!roundTrip.SequenceEqual(
                    Encoding.ASCII.GetBytes("TX1H").Concat(key).ToArray()))
                throw new InvalidOperationException(
                    "SelfTest labels round-trip mismatch");
            var cfg = new TirexNetDnsConfig
            {
                Name = "alice", Domain = "t.test", Pubkey = key,
                Token = "tx_abc", Version = 2, Parallel = 3, Fec = 6
            };
            TirexNetDnsConfig parsed = ParseUri(ToUri(cfg));
            if (parsed.Domain != "t.test" || parsed.Token != "tx_abc" ||
                !parsed.Pubkey.SequenceEqual(key) ||
                parsed.Parallel != 3 || parsed.Fec != 6)
                throw new InvalidOperationException(
                    "SelfTest URI round-trip mismatch");
            // FEC: lose 1 of 4, parity recovers it in order
            var a = new Peer(Enumerable.Repeat((byte)65, 32).ToArray(),
                Enumerable.Repeat((byte)66, 32).ToArray(), 0, fecN: 4);
            var b = new Peer(Enumerable.Repeat((byte)66, 32).ToArray(),
                Enumerable.Repeat((byte)65, 32).ToArray(), 1, fecN: 4);
            var wires = Enumerable.Range(0, 4)
                .Select(i => a.Make(TData, 1,
                    Encoding.ASCII.GetBytes($"m{i}"))).ToList();
            List<byte[]> parity = a.DrainParity();
            if (parity.Count != 1)
                throw new InvalidOperationException("SelfTest fec parity");
            var outFrames = new List<Peer.Frame>();
            foreach (byte[] w in wires.Skip(1)) outFrames.AddRange(b.Receive(w));
            if (outFrames.Count != 0)
                throw new InvalidOperationException("SelfTest fec early");
            outFrames.AddRange(b.Receive(parity[0]));
            if (!outFrames.Select(f => Encoding.ASCII.GetString(f.Payload))
                    .SequenceEqual(new[] { "m0", "m1", "m2", "m3" }) ||
                b.FecRecovered != 1)
                throw new InvalidOperationException(
                    "SelfTest fec recovery mismatch");
            List<Peer.Frame> got = a.Receive(b.AckOnly());
            if (a.UnackedCount() != 0 || got.Count == 0 || got[0].Ftype != TAck)
                throw new InvalidOperationException(
                    "SelfTest ack sentinel mismatch");
            return true;
        }

        // -- reliable ordered frame layer (mirrors engine.Peer v2) -------------
        private sealed class Peer
        {
            public sealed class Frame
            {
                public int Ftype { get; }
                public int Stream { get; }
                public byte[] Payload { get; }
                public Frame(int ftype, int stream, byte[] payload)
                {
                    Ftype = ftype; Stream = stream; Payload = payload;
                }
            }

            private sealed class Unacked
            {
                public byte[] Wire { get; }
                public long SentAtMs;
                public int Retries;
                public bool Fast;
                public int DupAcks;
                public Unacked(byte[] wire, long sentAtMs)
                {
                    Wire = wire; SentAtMs = sentAtMs;
                }
            }

            private readonly byte[] _keySend;
            private readonly byte[] _keyRecv;
            private readonly int _dirSend;
            private readonly int _fecN;
            private readonly object _lock = new object();
            private long _seq;
            private long _recvNext;
            private long _counter;
            private readonly Dictionary<long, Frame> _recvBuf =
                new Dictionary<long, Frame>();
            private readonly Dictionary<long, Unacked> _unacked =
                new Dictionary<long, Unacked>();
            private readonly List<KeyValuePair<long, byte[]>> _group =
                new List<KeyValuePair<long, byte[]>>();
            private readonly List<byte[]> _parityOut = new List<byte[]>();
            private readonly Dictionary<long, byte[]> _rawCache =
                new Dictionary<long, byte[]>();
            private double _srttMs = -1;
            private double _rttvarMs;
            public long FecRecovered { get; private set; }
            public long RetransmitCount { get; private set; }
            public long DupCount { get; private set; }

            public Peer(byte[] keySend, byte[] keyRecv, int dirSend,
                int fecN = 4)
            {
                _keySend = keySend;
                _keyRecv = keyRecv;
                _dirSend = dirSend;
                _fecN = fecN;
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

            public long RtoMs() =>
                _srttMs < 0 ? 1200
                    : Math.Max(350, Math.Min(4000,
                        (long)(_srttMs + 4 * _rttvarMs)));

            public int UnackedCount()
            {
                lock (_lock) { return _unacked.Count; }
            }

            public byte[] Make(int ftype, int stream, byte[] payload,
                bool reliable = true)
            {
                lock (_lock)
                {
                    long mySeq;
                    if (reliable)
                    {
                        mySeq = _seq;
                        _seq = (_seq + 1) & 0xFFFFFFFFL;
                    }
                    else
                    {
                        mySeq = 0xFFFFFFFFL;
                    }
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
                        _unacked[mySeq] =
                            new Unacked(wire, Environment.TickCount64);
                        if (_fecN > 0)
                        {
                            _group.Add(
                                new KeyValuePair<long, byte[]>(mySeq, wire));
                            if (_group.Count >= _fecN)
                            {
                                _parityOut.Add(ParityWire(_group));
                                _group.Clear();
                            }
                        }
                    }
                    return wire;
                }
            }

            private static byte[] ParityWire(
                List<KeyValuePair<long, byte[]>> group)
            {
                int m = group.Max(kv => kv.Value.Length);
                var acc = new byte[m];
                foreach (var kv in group)
                    for (int i = 0; i < kv.Value.Length; i++)
                        acc[i] ^= kv.Value[i];
                using var ms = new MemoryStream();
                ms.WriteByte(0xF0);
                WriteU32(ms, group[0].Key);
                ms.WriteByte((byte)group.Count);
                foreach (var kv in group) WriteU16(ms, kv.Value.Length);
                ms.Write(acc, 0, acc.Length);
                return ms.ToArray();
            }

            public List<byte[]> DrainParity()
            {
                lock (_lock)
                {
                    var outList = _parityOut.ToList();
                    _parityOut.Clear();
                    return outList;
                }
            }

            public byte[] AckOnly() =>
                Make(TAck, 0, Array.Empty<byte>(), reliable: false);

            private void AckLocked(long ack, long ackBits)
            {
                long now = Environment.TickCount64;
                var done = _unacked.Keys.Where(s =>
                    s < ack ||
                    (s >= ack && s < ack + 32 &&
                     ((ackBits >> (int)(s - ack)) & 1L) == 1L)).ToList();
                foreach (long s in done)
                {
                    Unacked u = _unacked[s];
                    _unacked.Remove(s);
                    if (u.Retries == 0)
                    {
                        double r = Math.Max(1, now - u.SentAtMs);
                        if (_srttMs < 0) { _srttMs = r; _rttvarMs = r / 2; }
                        else
                        {
                            _rttvarMs = 0.75 * _rttvarMs +
                                0.25 * Math.Abs(_srttMs - r);
                            _srttMs = 0.875 * _srttMs + 0.125 * r;
                        }
                    }
                }
                foreach (var kv in _unacked)
                {
                    long s = kv.Key;
                    Unacked u = kv.Value;
                    if (s >= ack && s < ack + 32 &&
                        (ackBits >> (int)Math.Max(0, s - ack + 1)) != 0)
                    {
                        u.DupAcks++;
                        if (u.DupAcks >= 4 && now - u.SentAtMs >
                            Math.Max(80, (long)(Math.Max(0, _srttMs) / 2)))
                            u.Fast = true;
                    }
                }
            }

            public List<Frame> Receive(byte[] wire)
            {
                if (wire.Length > 0 && wire[0] == 0xF0)
                    return ReceiveParity(wire);
                if (wire.Length < 4 + 16 + 15)
                    throw new IOException("short frame wire");
                long ctr = U32BE(wire, 0);
                byte[] plain = ChaChaPolyOpen(_keyRecv,
                    Nonce(1 - _dirSend, ctr),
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
                    AckLocked(ack, ackBits);
                    if (frameSeq == 0xFFFFFFFFL)
                        return new List<Frame>
                            { new Frame(ftype, stream, payload) };
                    if (frameSeq < _recvNext ||
                        _recvBuf.ContainsKey(frameSeq))
                    {
                        DupCount++;
                        return new List<Frame>();
                    }
                    if (frameSeq - _recvNext > 4096)
                        return new List<Frame>();
                    _recvBuf[frameSeq] = new Frame(ftype, stream, payload);
                    _rawCache[frameSeq] = wire;
                    var outFrames = new List<Frame>();
                    while (_recvBuf.TryGetValue(_recvNext, out Frame? next))
                    {
                        _recvBuf.Remove(_recvNext);
                        outFrames.Add(next);
                        _recvNext++;
                    }
                    foreach (long old in _rawCache.Keys
                                 .Where(k => k < _recvNext - 128).ToList())
                        _rawCache.Remove(old);
                    return outFrames;
                }
            }

            private List<Frame> ReceiveParity(byte[] wire)
            {
                byte[] recovered;
                lock (_lock)
                {
                    try
                    {
                        if (wire.Length < 6) return new List<Frame>();
                        long baseSeq = U32BE(wire, 1);
                        int count = wire[5];
                        if (count < 2 || count > 16)
                            return new List<Frame>();
                        var lens = Enumerable.Range(0, count)
                            .Select(i => U16BE(wire, 6 + 2 * i)).ToList();
                        byte[] body = Slice(wire, 6 + 2 * count,
                            wire.Length - 6 - 2 * count);
                        if (body.Length < lens.Max())
                            return new List<Frame>();
                        var missing = Enumerable.Range(0, count)
                            .Select(i => baseSeq + i)
                            .Where(s => s >= _recvNext &&
                                        !_rawCache.ContainsKey(s)).ToList();
                        var have = Enumerable.Range(0, count)
                            .Select(i => baseSeq + i)
                            .Where(s => _rawCache.ContainsKey(s)).ToList();
                        if (missing.Count != 1 || have.Count != count - 1)
                            return new List<Frame>();
                        byte[] acc = Slice(body, 0, lens.Max());
                        foreach (long s in have)
                        {
                            byte[] w = _rawCache[s];
                            for (int i = 0; i < w.Length; i++) acc[i] ^= w[i];
                        }
                        recovered = Slice(acc, 0,
                            lens[(int)(missing[0] - baseSeq)]);
                        FecRecovered++;
                    }
                    catch
                    {
                        return new List<Frame>();
                    }
                }
                try { return Receive(recovered); }
                catch { return new List<Frame>(); }
            }

            public List<byte[]> Retransmits(int cap = 3)
            {
                long now = Environment.TickCount64;
                long baseRto = RtoMs();
                lock (_lock)
                {
                    var outWires = new List<byte[]>();
                    foreach (long s in _unacked.Keys.OrderBy(k => k))
                    {
                        Unacked u = _unacked[s];
                        double backoff = baseRto *
                            Math.Pow(1.5, Math.Min(u.Retries, 4));
                        if ((u.Fast || now - u.SentAtMs > backoff) &&
                            outWires.Count < cap)
                        {
                            u.SentAtMs = now;
                            u.Retries++;
                            u.Fast = false;
                            u.DupAcks = 0;
                            outWires.Add(u.Wire);
                            RetransmitCount++;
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
