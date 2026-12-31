using System.Net;
using System.Net.Sockets;

namespace TIREXNET.Core.Engines;

/// <summary>
/// Bounded plain-DNS probe for resolvers the bundled client's scanner
/// cannot check itself (custom port / IPv6 — its scanner probes IPv4:53
/// with a real decodable-metadata check, and that stays the primary
/// scan). One small TXT question for the config's own domain; a resolver
/// counts as answering only when a well-formed response with the matching
/// transaction id comes back. Light: one packet, short timeout, and the
/// caller caps how many run at once.
/// </summary>
public static class TheFeedDnsProbe
{
    public static byte[] BuildQuery(ushort id, string domain)
    {
        var labels = domain.Trim().TrimEnd('.')
            .Split('.', StringSplitOptions.RemoveEmptyEntries);
        var bytes = new List<byte>
        {
            (byte)(id >> 8), (byte)id,
            0x01, 0x00, // recursion desired
            0x00, 0x01, // one question
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };
        foreach (var label in labels)
        {
            var raw = System.Text.Encoding.ASCII.GetBytes(label);
            bytes.Add((byte)Math.Min(raw.Length, 63));
            bytes.AddRange(raw.Take(63));
        }
        bytes.Add(0);
        bytes.AddRange(new byte[] { 0x00, 0x10, 0x00, 0x01 }); // TXT, IN
        return bytes.ToArray();
    }

    /// <summary>True for a DNS response (QR set) echoing our transaction id.</summary>
    public static bool IsResponse(ReadOnlySpan<byte> packet, ushort id) =>
        packet.Length >= 12 &&
        packet[0] == (byte)(id >> 8) && packet[1] == (byte)id &&
        (packet[2] & 0x80) != 0;

    public static bool TryParseEndpoint(string resolver, out IPEndPoint endpoint)
    {
        endpoint = new IPEndPoint(IPAddress.None, 53);
        var e = (resolver ?? "").Trim();
        string host;
        var port = 53;
        if (e.StartsWith('['))
        {
            var close = e.IndexOf(']');
            if (close <= 1) return false;
            host = e[1..close];
            if (close < e.Length - 1 &&
                (e[close + 1] != ':' || !int.TryParse(e[(close + 2)..], out port)))
                return false;
        }
        else if (IPAddress.TryParse(e, out _))
        {
            host = e;
        }
        else
        {
            var colon = e.LastIndexOf(':');
            if (colon <= 0 || !int.TryParse(e[(colon + 1)..], out port)) return false;
            host = e[..colon];
        }
        if (port is < 1 or > 65535 || !IPAddress.TryParse(host, out var ip)) return false;
        endpoint = new IPEndPoint(ip, port);
        return true;
    }

    /// <summary>Probes one resolver; returns latency ms, or null when it
    /// does not answer in time.</summary>
    public static async Task<double?> ProbeAsync(
        string resolver, string domain, TimeSpan timeout, CancellationToken ct = default)
    {
        if (!TryParseEndpoint(resolver, out var endpoint)) return null;
        var id = (ushort)Random.Shared.Next(0, 65536);
        using var udp = new UdpClient(endpoint.AddressFamily);
        var started = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var query = BuildQuery(id, domain);
            await udp.SendAsync(query, endpoint, ct).ConfigureAwait(false);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(timeout);
            while (true)
            {
                var received = await udp.ReceiveAsync(deadline.Token).ConfigureAwait(false);
                if (IsResponse(received.Buffer, id))
                    return started.Elapsed.TotalMilliseconds;
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException)
        {
            ct.ThrowIfCancellationRequested();
            return null;
        }
    }
}
