using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TIREXNET.Core;

public static class NetUtil
{
    public static bool TryParseIp(string? s, out IPAddress ip)
    {
        ip = IPAddress.None;
        if (string.IsNullOrWhiteSpace(s)) return false;
        s = s.Trim();
        if (s.StartsWith('[') && s.EndsWith(']')) s = s[1..^1];
        // Reject forms like "1" or "1.2" that IPAddress would accept.
        if (!s.Contains(':') && s.Count(c => c == '.') != 3) return false;
        return IPAddress.TryParse(s, out ip!);
    }

    /// <summary>Accepts "10.0.0.0/8" or "10.0.0.1". Prefix is 32 when omitted.</summary>
    public static bool TryParseCidrV4(string? s, out uint network, out int prefix)
    {
        network = 0; prefix = 32;
        if (string.IsNullOrWhiteSpace(s)) return false;
        var parts = s.Trim().Split('/');
        if (parts.Length > 2) return false;
        if (!TryParseIp(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        if (parts.Length == 2 && (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > 32)) return false;
        var b = ip.GetAddressBytes();
        var value = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        var mask = PrefixToMask(prefix);
        network = value & mask;
        return true;
    }

    public static uint PrefixToMask(int prefix) => prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);

    public static string ToDotted(uint value) => $"{(value >> 24) & 255}.{(value >> 16) & 255}.{(value >> 8) & 255}.{value & 255}";

    /// <summary>Validates a CIDR / address for either family (used for WireGuard Address and AllowedIPs).</summary>
    public static bool IsValidCidrAny(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return false;
        var parts = s.Trim().Split('/');
        if (parts.Length > 2) return false;
        if (!TryParseIp(parts[0], out var ip)) return false;
        if (parts.Length == 1) return true;
        var max = ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
        return int.TryParse(parts[1], out var p) && p >= 0 && p <= max;
    }

    public static bool IsValidHostName(string? host)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253) return false;
        if (TryParseIp(host, out _)) return true;
        foreach (var label in host.Split('.'))
        {
            if (label.Length == 0 || label.Length > 63) return false;
            foreach (var c in label)
            {
                if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_')) return false;
            }
        }
        return true;
    }

    public static bool IsPortFree(int port)
    {
        try
        {
            var l = new TcpListener(IPAddress.Loopback, port);
            l.Start();
            l.Stop();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    public static int FindFreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    public static async Task<bool> WaitForPortAsync(int port, TimeSpan timeout, Func<bool> stillAlive, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (!stillAlive()) return false;
            try
            {
                using var c = new TcpClient();
                var connect = c.ConnectAsync(IPAddress.Loopback, port);
                if (await Task.WhenAny(connect, Task.Delay(400, ct)) == connect && c.Connected) return true;
            }
            catch (SocketException)
            {
                // not listening yet
            }
            await Task.Delay(150, ct);
        }
        return false;
    }

    /// **Summary:**

    /// Resolves A records with system DNS, then public resolvers (1.1.1.1 / 8.8.8.8 / 9.9.9.9).
    /// Needed when the OS resolver is poisoned, offline, or filtered before the tunnel is up.
    /// 
    public static async Task<List<IPAddress>> ResolveIpv4AddressesAsync(string host, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host)) return new List<IPAddress>();
        host = host.Trim().TrimEnd('.');
        if (TryParseIp(host, out var literal))
            return literal.AddressFamily == AddressFamily.InterNetwork
                ? new List<IPAddress> { literal } : new List<IPAddress>();

        var found = new List<IPAddress>();
        void AddRange(IEnumerable<IPAddress> addrs)
        {
            foreach (var a in addrs)
                if (a.AddressFamily == AddressFamily.InterNetwork && !found.Any(x => x.Equals(a)))
                    found.Add(a);
        }

        // 1) System DNS (a few attempts)
        for (var attempt = 0; attempt < 3 && found.Count == 0; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var addrs = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
                AddRange(addrs);
            }
            catch (SocketException) { /* try public resolvers */ }
            if (found.Count == 0 && attempt < 2)
                await Task.Delay(200 * (attempt + 1), ct).ConfigureAwait(false);
        }

        // 2) Public DNS over UDP (A query) — works when system DNS is broken
        if (found.Count == 0)
        {
            foreach (var resolver in new[] { "1.1.1.1", "8.8.8.8", "9.9.9.9", "4.2.2.4" })
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var ips = await QueryDnsAAsync(host, IPAddress.Parse(resolver), ct).ConfigureAwait(false);
                    AddRange(ips);
                    if (found.Count > 0) break;
                }
                catch (Exception) { /* next resolver */ }
            }
        }
        return found;
    }

    private static async Task<List<IPAddress>> QueryDnsAAsync(string host, IPAddress resolver, CancellationToken ct)
    {
        // Minimal DNS query (RFC 1035) for type A
        var labels = host.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var q = new List<byte>();
        var id = (ushort)Random.Shared.Next(1, 65535);
        q.Add((byte)(id >> 8)); q.Add((byte)(id & 0xff));
        q.Add(0x01); q.Add(0x00); // standard query, recursion desired
        q.Add(0x00); q.Add(0x01); // QDCOUNT=1
        q.Add(0x00); q.Add(0x00); q.Add(0x00); q.Add(0x00); q.Add(0x00); q.Add(0x00);
        foreach (var label in labels)
        {
            var bytes = System.Text.Encoding.ASCII.GetBytes(label);
            if (bytes.Length > 63) continue;
            q.Add((byte)bytes.Length);
            q.AddRange(bytes);
        }
        q.Add(0x00);
        q.Add(0x00); q.Add(0x01); // type A
        q.Add(0x00); q.Add(0x01); // class IN

        using var udp = new UdpClient();
        udp.Client.ReceiveTimeout = 3000;
        udp.Client.SendTimeout = 3000;
        await udp.SendAsync(q.ToArray(), IPEndPoint.Parse(resolver + ":53")).WaitAsync(ct).ConfigureAwait(false);
        var result = await udp.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
        var data = result.Buffer;
        var list = new List<IPAddress>();
        if (data.Length < 12) return list;
        var anCount = (data[6] << 8) | data[7];
        var pos = 12;
        // skip question
        while (pos < data.Length && data[pos] != 0) { pos += data[pos] + 1; }
        pos += 5; // zero + type + class
        for (var i = 0; i < anCount && pos + 12 <= data.Length; i++)
        {
            // name (pointer or labels)
            if ((data[pos] & 0xC0) == 0xC0) pos += 2;
            else { while (pos < data.Length && data[pos] != 0) pos += data[pos] + 1; pos++; }
            if (pos + 10 > data.Length) break;
            var type = (data[pos] << 8) | data[pos + 1];
            var rdlen = (data[pos + 8] << 8) | data[pos + 9];
            pos += 10;
            if (type == 1 && rdlen == 4 && pos + 4 <= data.Length)
            {
                list.Add(new IPAddress(data.AsSpan(pos, 4).ToArray()));
            }
            pos += rdlen;
        }
        return list;
    }


}
