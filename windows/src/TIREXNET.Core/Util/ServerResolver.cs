using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TIREXNET.Core;

/// <summary>
/// Fast, robust IPv4 resolution of a server host name before the tunnel exists.
/// All sources run in PARALLEL and the first answer wins: system DNS, public resolvers over UDP/53 and over HTTPS (DoH, port 443,
/// which still works where UDP/53 is filtered). The last good answer is cached on disk (keyed by a hash of the host name, never the
/// name itself), so reconnecting is instant and works even when every resolver is unreachable.
/// </summary>
public static class ServerResolver
{
    private static readonly object Gate = new();
    private static Dictionary<string, CacheEntry>? _cache;
    private sealed class CacheEntry { public List<string> Ips { get; set; } = new(); public long Ticks { get; set; } }
    private static string CacheFile => Path.Combine(AppPaths.DataDir, "dnscache.json");
    private static readonly string[] UdpResolvers = { "1.1.1.1", "8.8.8.8", "9.9.9.9", "4.2.2.4" };
    private static readonly string[] DohUrls =
    {
        "https://1.1.1.1/dns-query?name={0}&type=A",
        "https://8.8.8.8/resolve?name={0}&type=A",
        "https://9.9.9.9:5053/dns-query?name={0}&type=A",
    };

    /// <summary>How long to wait for a FRESH answer before falling back to a cached one (if there is one).</summary>
    internal static readonly TimeSpan CacheGrace = TimeSpan.FromMilliseconds(1500);
    internal static readonly TimeSpan TotalBudget = TimeSpan.FromSeconds(9);

    public static async Task<List<IPAddress>> ResolveAsync(string host, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host)) return new List<IPAddress>();
        host = host.Trim().TrimEnd('.');
        if (NetUtil.TryParseIp(host, out var literal))
            return literal.AddressFamily == AddressFamily.InterNetwork ? new List<IPAddress> { literal } : new List<IPAddress>();

        var cached = LoadCached(host);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TotalBudget);
        var tasks = new List<Task<List<IPAddress>>> { Guarded(() => SystemDnsAsync(host, cts.Token)) };
        foreach (var r in UdpResolvers) { var res = r; tasks.Add(Guarded(() => NetUtil.QueryDnsAAsync(host, IPAddress.Parse(res), cts.Token))); }
        foreach (var u in DohUrls) { var url = string.Format(u, Uri.EscapeDataString(host)); tasks.Add(Guarded(() => DohAsync(url, cts.Token))); }

        Task grace = cached.Count > 0 ? Task.Delay(CacheGrace, ct) : Task.Delay(Timeout.Infinite, cts.Token);
        var pending = new List<Task<List<IPAddress>>>(tasks);
        List<IPAddress> result = new();
        try
        {
            while (pending.Count > 0)
            {
                var done = await Task.WhenAny(pending.Cast<Task>().Append(grace)).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
                if (ReferenceEquals(done, grace))
                {
                    if (cached.Count > 0) { Log.Info($"DNS: using the cached address for the server (fresh lookup still running)."); result = cached; break; }
                    break;   // budget exhausted and nothing cached
                }
                var t = (Task<List<IPAddress>>)done;
                pending.Remove(t);
                var got = t.Result;
                if (got.Count > 0) { result = got; Save(host, got); break; }
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { /* budget exhausted */ }
        cts.Cancel();   // stop the losers
        if (result.Count == 0 && cached.Count > 0) { Log.Warn("DNS: no resolver answered; using the last known address."); result = cached; }
        return result;
    }

    private static async Task<List<IPAddress>> Guarded(Func<Task<List<IPAddress>>> f)
    {
        try { return Only4(await f().ConfigureAwait(false)); }
        catch (Exception) { return new List<IPAddress>(); }
    }

    private static List<IPAddress> Only4(IEnumerable<IPAddress> a) =>
        a.Where(x => x.AddressFamily == AddressFamily.InterNetwork && !x.Equals(IPAddress.Any)).Distinct().ToList();

    private static async Task<List<IPAddress>> SystemDnsAsync(string host, CancellationToken ct) =>
        (await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false)).ToList();

    private static readonly HttpClient Http = new(new SocketsHttpHandler { UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(4) }) { Timeout = TimeSpan.FromSeconds(5) };

    private static async Task<List<IPAddress>> DohAsync(string url, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.TryAddWithoutValidation("accept", "application/dns-json");
        using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
        var list = new List<IPAddress>();
        if (doc.RootElement.TryGetProperty("Answer", out var ans) && ans.ValueKind == JsonValueKind.Array)
            foreach (var a in ans.EnumerateArray())
                if (a.TryGetProperty("type", out var t) && t.GetInt32() == 1 && a.TryGetProperty("data", out var d) && IPAddress.TryParse(d.GetString(), out var ip))
                    list.Add(ip);
        return list;
    }

    // ------------------------------------------------------------------ cache (hash of the host name -> addresses)

    private static string Key(string host) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(host.ToLowerInvariant())))[..32];

    private static Dictionary<string, CacheEntry> Load()
    {
        lock (Gate)
        {
            if (_cache != null) return _cache;
            try { if (File.Exists(CacheFile)) _cache = JsonSerializer.Deserialize<Dictionary<string, CacheEntry>>(File.ReadAllText(CacheFile)); }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException) { }
            return _cache ??= new Dictionary<string, CacheEntry>();
        }
    }

    /// <summary>Forgets every saved server address (Settings → Clear server address cache).</summary>
    public static void ClearCache()
    {
        lock (Gate)
        {
            _cache = new Dictionary<string, CacheEntry>();
            try { if (File.Exists(CacheFile)) File.Delete(CacheFile); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    internal static List<IPAddress> LoadCached(string host)
    {
        lock (Gate)
        {
            if (!Load().TryGetValue(Key(host), out var e)) return new List<IPAddress>();
            return e.Ips.Select(s => IPAddress.TryParse(s, out var ip) ? ip : null).Where(i => i != null).Select(i => i!).ToList();
        }
    }

    private static void Save(string host, List<IPAddress> ips)
    {
        lock (Gate)
        {
            var c = Load();
            c[Key(host)] = new CacheEntry { Ips = ips.Select(i => i.ToString()).ToList(), Ticks = DateTime.UtcNow.Ticks };
            if (c.Count > 200) foreach (var k in c.OrderBy(x => x.Value.Ticks).Take(c.Count - 200).Select(x => x.Key).ToList()) c.Remove(k);
            try { File.WriteAllText(CacheFile, JsonSerializer.Serialize(c)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }
}
