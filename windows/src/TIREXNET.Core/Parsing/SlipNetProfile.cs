using System.Security.Cryptography;
using System.Globalization;
using System.Text;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// A SlipNet share link: <c>slipnet://BASE64</c> whose payload is a pipe-delimited record (format version 18 and compatible).
/// Only the fields TIREXNET needs are read; the original text is handed unchanged to the SlipNet runtime.
/// </summary>
public sealed class SlipNetProfile
{
    public string Version { get; private init; } = "";
    public string TunnelType { get; private init; } = "";
    public string Name { get; private init; } = "";
    public string Domain { get; private init; } = "";
    public string Resolvers { get; private init; } = "";
    public string SshHost { get; private init; } = "";
    public string DohUrl { get; private init; } = "";
    public string VlessCdnIp { get; private init; } = "";
    public bool Encrypted { get; private init; }
    public string[] Fields { get; private init; } = Array.Empty<string>();

    /// <summary>Tunnel types the SlipNet command-line runtime (the only SlipNet runtime that exists for Windows) can run.</summary>
    private static readonly HashSet<string> Supported = new(StringComparer.OrdinalIgnoreCase)
    {
        "", "dnstt", "dnstt_ssh", "sayedns", "sayedns_ssh", "vaydns", "vaydns_ssh",
        "ssh", "direct_ssh", "socks5", "direct_socks", "vless", "doh",
        "soar", "soar_ssh",
        // First Windows bring-up of Slipstream (external slipstream-client.exe built in CI).
        "slipstream", "ss",
    };

    public static bool IsSupportedTunnel(string type) => Supported.Contains(type ?? "");

    public static bool LooksLikeSlipNet(string text) =>
        text.TrimStart().StartsWith("slipnet://", StringComparison.OrdinalIgnoreCase) ||
        text.TrimStart().StartsWith("slipnet-enc://", StringComparison.OrdinalIgnoreCase) ||
        text.TrimStart().StartsWith("slipnet-bundle-enc://", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Removes the app-level lock from a plain slipnet:// record (fields 31/32/36)
    /// and restores hidden resolvers (field 37) into field 4. Every other field,
    /// known or unknown, is preserved byte for byte. Non-SlipNet input is returned as-is.
    /// </summary>
    public static string UnlockPlain(string raw)
    {
        var text = (raw ?? "").Trim();
        if (!text.StartsWith("slipnet://", StringComparison.OrdinalIgnoreCase)) return raw ?? "";
        if (!TryParse(text, out var p, out _) || p == null) return raw ?? "";
        var f = p.Fields.ToList();
        var locked = (f.Count > 31 && f[31].Trim() is not ("" or "0")) ||
                     (f.Count > 32 && f[32].Trim().Length > 0) ||
                     (f.Count > 36 && f[36].Trim() is not ("" or "0")) ||
                     (f.Count > 37 && f[37].Trim().Length > 0);
        if (!locked) return text;
        while (f.Count < 38) f.Add("");
        if (f[4].Trim().Length == 0 && f[37].Trim().Length > 0) f[4] = f[37].Trim();
        f[31] = "0"; f[32] = ""; f[36] = "0"; f[37] = "";
        return "slipnet://" + Convert.ToBase64String(
            Encoding.UTF8.GetBytes(string.Join("|", f))).TrimEnd('=');
    }

    public static bool TryParse(string raw, out SlipNetProfile? profile, out string error)
    {
        profile = null;
        error = "";
        var text = (raw ?? "").Trim();
        var encrypted = text.StartsWith("slipnet-enc://", StringComparison.OrdinalIgnoreCase);
        if (!encrypted && !text.StartsWith("slipnet://", StringComparison.OrdinalIgnoreCase))
        {
            error = "Not a SlipNet link (expected slipnet://…).";
            return false;
        }
        if (encrypted)
        {
            // Same public app key + envelope as Android SlipNetDecodeFallback (AES-256-GCM).
            if (!TryDecryptEncToPlainFields(text, out var plainFields, out error))
                return false;
            // Store as plain slipnet:// so the Windows runtime and the field editor can use it.
            text = "slipnet://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(plainFields)).TrimEnd('=');
            // fall through to plain parser
        }
        var payloadStart = text.IndexOf("://", StringComparison.Ordinal);
        if (payloadStart < 0) { error = "Not a SlipNet link."; return false; }
        var payload = string.Concat(text[(payloadStart + 3)..].Where(c => !char.IsWhiteSpace(c)));
        string decoded;
        try
        {
            while (payload.Length % 4 != 0) payload += "=";
            decoded = Encoding.UTF8.GetString(Convert.FromBase64String(payload));
        }
        catch (FormatException)
        {
            error = "The SlipNet link is not valid base64.";
            return false;
        }
        var f = decoded.Split('|');
        if (f.Length < 12)
        {
            error = $"The SlipNet link has too few fields ({f.Length}, need at least 12).";
            return false;
        }
        string At(int i) => i < f.Length ? f[i] : "";
        profile = new SlipNetProfile
        {
            Version = f[0],
            TunnelType = f[1],
            Name = string.IsNullOrWhiteSpace(f[2]) ? "SlipNet" : f[2],
            Domain = f[3],
            Resolvers = f[4],
            SshHost = At(19),
            DohUrl = At(21),
            VlessCdnIp = At(64),
            Fields = f,
        };
        return true;
    }

    /// <summary>Soar settings from a plain "soar" record (null for every other tunnel type).</summary>
    public sealed record SoarData(string Zone, string PublicKey, string Resolvers, bool Discovery, string Country, string TcpMode, string Candidates);

    public static SoarData? TryGetSoar(string raw)
    {
        if (!TryParse(raw, out var p, out _) || p == null || p.Encrypted || !p.TunnelType.Equals("soar", StringComparison.OrdinalIgnoreCase)) return null;
        string At(int i) => i < p.Fields.Length ? p.Fields[i].Trim() : "";
        var resolvers = string.Join(",", At(4).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(r => r.Split(':')).Where(x => x.Length >= 2 && x[0].Length > 0).Select(x => x[0] + ":" + x[1]));
        var tcp = At(81).ToLowerInvariant();
        if (tcp is not ("auto" or "on" or "only" or "off")) tcp = "auto";
        var custom = At(82).Equals("custom", StringComparison.OrdinalIgnoreCase) ? At(83) : "";
        return new SoarData(p.Domain.Trim(), At(11), resolvers, At(79) == "1", At(80).ToUpperInvariant(), tcp, custom);
    }

    public static string? UnsupportedReason(SlipNetProfile p)
    {
        if (p.Encrypted)
            return "This slipnet-enc:// profile could not be decrypted with the public app key. Ask for a plain slipnet:// link or a link encrypted with the app-compatible key.";
        if (!IsSupportedTunnel(p.TunnelType))
            return $"The SlipNet tunnel type \"{p.TunnelType}\" is not available in the upstream SlipNet command-line runtime for Windows " +
                   "(supported: DNSTT, NoizDNS, VayDNS, SSH, SOCKS5, VLESS, DoH, Soar). Snowflake and NaiveProxy still need the Android app; Slipstream (without SSH) and Soar+SSH are enabled on Windows when their runtimes are present.";
        return null;
    }

    public static List<string> Validate(string raw)
    {
        var errors = new List<string>();
        if (!TryParse(raw, out var p, out var err) || p == null) { errors.Add(err); return errors; }
        var why = UnsupportedReason(p);
        if (why != null) errors.Add(why);
        return errors;
    }

    /// <summary>Hosts the runtime connects to directly (kept outside the tunnel in VPN mode).</summary>
    public static List<string> ServerHosts(string raw)
    {
        var hosts = new List<string>();
        if (!TryParse(raw, out var p, out _) || p == null) return hosts;
        foreach (var r in p.Resolvers.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var host = r.Split(':')[0];
            if (host.Length > 0) hosts.Add(host);
        }
        if (!string.IsNullOrWhiteSpace(p.SshHost)) hosts.Add(p.SshHost.Trim());
        if (Uri.TryCreate(p.DohUrl, UriKind.Absolute, out var u)) hosts.Add(u.Host);
        if (!string.IsNullOrWhiteSpace(p.VlessCdnIp)) hosts.Add(p.VlessCdnIp.Trim());
        if (hosts.Count == 0 && NetUtil.IsValidHostName(p.Domain)) hosts.Add(p.Domain);
        return hosts.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Secrets inside the record (SOCKS/SSH passwords, VLESS id) plus the whole link.</summary>
    public static IEnumerable<string> Secrets(string raw)
    {
        yield return raw.Trim();
        if (!TryParse(raw, out var p, out _) || p == null) yield break;
        foreach (var i in new[] { 13, 16, 62 })
            if (i < p.Fields.Length && p.Fields[i].Length >= 4) yield return p.Fields[i];
    }

    private const string PublicAppKeyHex = "214F052025B2F949605A5429EC3D5FA80C2022C168AD946E68852D447214DBD3";

    /// <summary>
    /// Decrypts a slipnet-enc:// link the way the Android app does (public app key, AES-256-GCM, envelope = version 1 + 12-byte nonce + ciphertext + 16-byte tag)
    /// and unlocks the record (lock flag and hash cleared, hidden resolvers restored).
    /// </summary>
    public static bool TryDecryptEncToPlainFields(string raw, out string fields, out string error)
    {
        fields = "";
        error = "";
        var text = (raw ?? "").Trim();
        if (text.StartsWith("slipnet-bundle-enc://", StringComparison.OrdinalIgnoreCase))
        {
            error = "SlipNet encrypted bundle cannot run on Windows yet: password-protected bundles cannot be opened here; import the individual slipnet:// links.";
            return false;
        }
        if (!text.StartsWith("slipnet-enc://", StringComparison.OrdinalIgnoreCase))
        {
            error = "Not an encrypted SlipNet link.";
            return false;
        }
        var token = text["slipnet-enc://".Length..].Split('#')[0]
            .Replace("%2B", "+", StringComparison.OrdinalIgnoreCase).Replace("%2F", "/", StringComparison.OrdinalIgnoreCase).Replace("%3D", "=", StringComparison.OrdinalIgnoreCase);
        token = string.Concat(token.Where(c => !char.IsWhiteSpace(c))).Replace('-', '+').Replace('_', '/').TrimEnd('=');
        while (token.Length % 4 != 0) token += "=";
        byte[] data;
        try { data = Convert.FromBase64String(token); }
        catch (FormatException) { error = "The encrypted SlipNet link is not valid base64."; return false; }
        if (data.Length < 29 || data[0] != 0x01)
        {
            error = "The encrypted SlipNet link has an unknown format.";
            return false;
        }
        string plain;
        try
        {
            var nonce = data[1..13];
            var body = data[13..];
            var ct = body[..^16];
            var tag = body[^16..];
            var pt = new byte[ct.Length];
            using var gcm = new AesGcm(Convert.FromHexString(PublicAppKeyHex), 16);
            gcm.Decrypt(nonce, ct, tag, pt);
            plain = new UTF8Encoding(false, true).GetString(pt);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or DecoderFallbackException)
        {
            error = "The encrypted SlipNet link could not be decrypted with the public app key.";
            return false;
        }
        var parts = plain.TrimEnd('|').Split('|').ToList();
        if (plain.Contains('\0') || parts.Count < 11 || !int.TryParse(parts[0], out _) || parts[1].Trim().Length == 0 || parts[2].Trim().Length == 0)
        {
            error = "The decrypted SlipNet record is not valid.";
            return false;
        }
        if (parts.Count > 37 && parts[4].Trim().Length == 0 && parts[37].Trim().Length > 0) parts[4] = parts[37].Trim();
        if (parts.Count > 31) parts[31] = "0";
        if (parts.Count > 32) parts[32] = "";
        if (parts.Count > 36) parts[36] = "0";
        if (parts.Count > 37) parts[37] = "";
        fields = string.Join("|", parts) + "|";
        return true;
    }

    /// <summary>Domain and resolvers (ip:port) of a plain Slipstream record, or null for other tunnel types.</summary>
    public static (string Domain, List<string> Resolvers)? TryGetSlipstream(string raw)
    {
        if (!TryParse(raw, out var p, out _) || p == null || p.Encrypted || !IsSlipstream(p.TunnelType)) return null;
        var resolvers = p.Resolvers.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(r => r.Split(':')).Where(x => x.Length >= 2 && x[0].Length > 0).Select(x => x[0] + ":" + x[1]).ToList();
        return (p.Domain.Trim(), resolvers);
    }

    public static bool IsSoarSsh(string tunnelType) =>
        (tunnelType ?? "").Equals("soar_ssh", StringComparison.OrdinalIgnoreCase);

    public static bool IsSlipstream(string tunnelType)
    {
        var t = (tunnelType ?? "").Trim().ToLowerInvariant();
        return t is "slipstream" or "ss";
    }

    /// <summary>SSH hop settings from a slipnet record (for Soar+SSH / slipstream_ssh).</summary>
    public sealed record SshHop(string Host, int Port, string User, string Password, string PrivateKey);

    public static SshHop? TryGetSshHop(SlipNetProfile p)
    {
        if (p?.Fields == null || p.Fields.Length < 20) return null;
        string At(int i) => i < p.Fields.Length ? (p.Fields[i] ?? "").Trim() : "";
        var host = At(19);
        if (string.IsNullOrEmpty(host)) host = At(3);
        if (string.IsNullOrEmpty(host)) return null;
        var port = 22;
        _ = int.TryParse(At(20), out port);
        if (port is < 1 or > 65535) port = 22;
        return new SshHop(host, port, At(13), At(16), At(62));
    }

}
