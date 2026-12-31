using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>
/// Makes a WireGuard / AmneziaWG tunnel come up immediately, like the official client: the server host name is turned into an IP
/// address BEFORE the tunnel service starts (parallel system DNS + DoH, last good answer cached), so a slow, filtered or flaky DNS can
/// no longer stall or fail the start. A keepalive is added when the profile has none so NAT mappings survive on weak links.
/// </summary>
internal static class WgEndpoints
{
    public static async Task PinAsync(WgConfig cfg, CancellationToken ct)
    {
        foreach (var peer in cfg.Peers)
        {
            var ep = WgConfig.Get(peer, "Endpoint");
            if (string.IsNullOrWhiteSpace(ep)) continue;
            var first = ep.Split(',')[0].Trim();
            if (!ProfileParser.TryHostPort(first, out var host, out var port) || NetUtil.TryParseIp(host, out _)) { EnsureKeepalive(peer); continue; }
            try
            {
                var ips = await ServerResolver.ResolveAsync(host, ct).ConfigureAwait(false);
                if (ips.Count > 0)
                {
                    // IPv6 endpoints must stay bracketed or the tunnel service rejects them.
                    var ipText = ips[0].AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "[" + ips[0] + "]" : ips[0].ToString();
                    WgConfig.Set(peer, "Endpoint", $"{ipText}:{port.ToString(System.Globalization.CultureInfo.InvariantCulture)}");
                    Log.Info("WireGuard: the server address was resolved before connecting.");
                }
                else Log.Warn("WireGuard: could not resolve the server name; the tunnel service will try by itself.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Log.Warn("WireGuard: server name lookup failed: " + ex.Message);
            }
            EnsureKeepalive(peer);
        }
    }

    private static void EnsureKeepalive(List<(string Key, string Value)> peer)
    {
        if (WgConfig.Get(peer, "PersistentKeepalive") == null) peer.Add(("PersistentKeepalive", "25"));
    }
}
