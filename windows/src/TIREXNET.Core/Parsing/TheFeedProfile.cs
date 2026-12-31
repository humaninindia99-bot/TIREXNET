using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// TheFeed (Telegram over DNS) configuration: thefeed://domain/passphrase?n=name&amp;sk=serverkey&amp;d=extra,domains&amp;r=resolvers
/// Format documented by the upstream MIT-licensed project (sartoopjj/thefeed,
/// README-FA.md): feed channels, Mirror, end-to-end chat, Telegram (MTProto
/// over DNS), resolver bank and settings all run against a TheFeed server
/// reached through encrypted DNS TXT queries. Unknown query parameters are
/// preserved verbatim so a config never loses a field on import/edit/export.
/// </summary>
public sealed class TheFeedConfig
{
    public string Name { get; set; } = "";
    public string Domain { get; set; } = "";
    /// <summary>Encryption passphrase shared with the server (secret).</summary>
    public string Key { get; set; } = "";
    /// <summary>Pinned server signing public key (sk=, base64url ed25519). Empty = unverified.</summary>
    public string ServerKey { get; set; } = "";
    public List<string> ExtraDomains { get; set; } = new();
    /// <summary>Chat sub-domains (c=), when the server enables the messenger separately.</summary>
    public List<string> ChatDomains { get; set; } = new();
    /// <summary>Telegram MTProto-over-DNS sub-domains (m=), when enabled on the server.</summary>
    public List<string> MtprotoDomains { get; set; } = new();
    /// <summary>TirexNet Feed HTTP API base (api=), e.g. http://116.203.60.242:2088.</summary>
    public string ApiBase { get; set; } = "";
    public List<string> Resolvers { get; set; } = new();
    /// <summary>Unknown query parameters, preserved in order as raw key=value pairs.</summary>
    public List<KeyValuePair<string, string>> ExtraParams { get; set; } = new();

    public string BuildUri()
    {
        var parts = new List<string>();
        var name = TheFeedProfile.SanitizeName(Name);
        if (name.Length > 0 && !name.Equals(Domain, StringComparison.OrdinalIgnoreCase))
            parts.Add("n=" + Uri.EscapeDataString(name));
        if (ServerKey.Trim().Length > 0) parts.Add("sk=" + ServerKey.Trim());
        if (ExtraDomains.Count > 0)
            parts.Add("d=" + Uri.EscapeDataString(string.Join(",", ExtraDomains)));
        if (ChatDomains.Count > 0)
            parts.Add("c=" + Uri.EscapeDataString(string.Join(",", ChatDomains)));
        if (MtprotoDomains.Count > 0)
            parts.Add("m=" + Uri.EscapeDataString(string.Join(",", MtprotoDomains)));
        if (ApiBase.Trim().Length > 0)
            parts.Add("api=" + Uri.EscapeDataString(ApiBase.Trim().TrimEnd('/')));
        foreach (var kv in ExtraParams)
            parts.Add(Uri.EscapeDataString(kv.Key) + "=" + Uri.EscapeDataString(kv.Value));
        // Resolvers last (upstream convention): a truncated URI only loses resolvers.
        if (Resolvers.Count > 0)
            parts.Add("r=" + Uri.EscapeDataString(string.Join(",", Resolvers.Select(CompactResolver))).Replace("%3A", ":", StringComparison.Ordinal));
        var uri = "thefeed://" + Uri.EscapeDataString(Domain.Trim()) + "/" + Uri.EscapeDataString(Key);
        return parts.Count == 0 ? uri : uri + "?" + string.Join("&", parts);
    }

    private static string CompactResolver(string r) =>
        r.EndsWith(":53", StringComparison.Ordinal) ? r[..^3] : r;
}

public static class TheFeedProfile
{
    public const string ProtocolName = "thefeed";

    /// <summary>
    /// Default TheFeed server config offered in Settings / Telegram page.
    /// Empty until the TIREXNET server config is published; the bundled
    /// TheFeed client also ships its own built-in public configs, and any
    /// thefeed:// config can be pasted/imported. Set this (or the Settings
    /// field, which wins) to the TIREXNET server's thefeed:// URI.
    /// </summary>
    public const string DefaultServerConfig = "";

    /// <summary>The owner's TirexNet Feed server (HTTP API; feed/Mirror/chat live,
    /// Telegram MTProto-over-DNS reported honestly by /api/v1/meta).</summary>
    public const string DefaultApiBase = "http://116.203.60.242:2088";
    public const string DefaultDomain = "f.hrm.qzz.io";

    public static bool IsScheme(string? text)
    {
        var t = (text ?? "").TrimStart();
        return t.StartsWith("thefeed://", StringComparison.OrdinalIgnoreCase)
            || t.StartsWith("tirexnet://feed/", StringComparison.OrdinalIgnoreCase)
            || t.StartsWith("tirexnet-feed://", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Upstream nickname rule: strip control/bidi chars, collapse space, cap 32.</summary>
    public static string SanitizeName(string? raw)
    {
        var v = new string((raw ?? "").Where(c =>
            c >= 0x20 && c != 0x7F && !(c >= 0x200B && c <= 0x200F) && c != 0x2028 && c != 0x2029 && c != 0xFEFF).ToArray());
        v = string.Join(" ", v.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Trim();
        return v.Length <= 32 ? v : v[..32].Trim();
    }

    public static bool TryDecode(string? raw, out TheFeedConfig? config, out string error)
    {
        config = null;
        error = "";
        var text = (raw ?? "").Trim();
        if (!IsScheme(text)) { error = "Not a thefeed:// config."; return false; }
        var body = text.StartsWith("tirexnet://feed/", StringComparison.OrdinalIgnoreCase)
            ? text["tirexnet://feed/".Length..]
            : text.StartsWith("tirexnet-feed://", StringComparison.OrdinalIgnoreCase)
                ? text["tirexnet-feed://".Length..]
                : text["thefeed://".Length..];
        // A #fragment is not part of the upstream format; keep it as a preserved param.
        string fragment = "";
        var hash = body.IndexOf('#');
        if (hash >= 0) { fragment = body[(hash + 1)..]; body = body[..hash]; }
        var q = body.IndexOf('?');
        var path = q >= 0 ? body[..q] : body;
        var query = q >= 0 ? body[(q + 1)..] : "";
        var segments = path.Split('/');
        string domain, key;
        try
        {
            domain = Uri.UnescapeDataString(segments.ElementAtOrDefault(0) ?? "").Trim().TrimEnd('.');
            key = Uri.UnescapeDataString(segments.ElementAtOrDefault(1) ?? "");
        }
        catch (UriFormatException)
        {
            error = "The thefeed:// config has invalid percent-encoding.";
            return false;
        }
        if (domain.Length == 0) { error = "The thefeed:// config has no server domain."; return false; }
        if (!NetUtil.IsValidHostName(domain)) { error = $"\"{domain}\" is not a valid TheFeed server domain."; return false; }
        if (key.Length == 0) { error = "The thefeed:// config has no passphrase (thefeed://domain/passphrase)."; return false; }

        var cfg = new TheFeedConfig { Domain = domain, Key = key };
        if (segments.Length > 2)
            cfg.ExtraParams.Add(new("path", string.Join("/", segments.Skip(2))));
        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            var k = eq >= 0 ? pair[..eq] : pair;
            var v = eq >= 0 ? pair[(eq + 1)..] : "";
            string decoded;
            try { decoded = Uri.UnescapeDataString(v.Replace("+", " ", StringComparison.Ordinal)); }
            catch (UriFormatException) { decoded = v; }
            switch (k.ToLowerInvariant())
            {
                case "n": cfg.Name = SanitizeName(decoded); break;
                case "sk": cfg.ServerKey = decoded.Trim(); break;
                case "d":
                    cfg.ExtraDomains = SplitList(decoded);
                    break;
                case "c":
                    cfg.ChatDomains = SplitList(decoded);
                    break;
                case "m":
                    cfg.MtprotoDomains = SplitList(decoded);
                    break;
                case "api":
                    cfg.ApiBase = decoded.Trim().TrimEnd('/');
                    break;
                case "r":
                    cfg.Resolvers = SplitList(decoded);
                    break;
                default:
                    cfg.ExtraParams.Add(new(k, decoded));
                    break;
            }
        }
        if (fragment.Length > 0) cfg.ExtraParams.Add(new("fragment", fragment));
        foreach (var d in cfg.ExtraDomains.Concat(cfg.ChatDomains).Concat(cfg.MtprotoDomains))
            if (!NetUtil.IsValidHostName(d)) { error = $"\"{d}\" is not a valid TheFeed sub-domain (d=/c=/m=)."; return false; }
        if (cfg.ApiBase.Length > 0 &&
            (!Uri.TryCreate(cfg.ApiBase, UriKind.Absolute, out var apiUri) ||
             apiUri.Scheme is not ("http" or "https")))
        { error = "The TirexNet Feed API base (api=) must be an http:// or https:// address."; return false; }
        if (cfg.ServerKey.Length > 0 && !IsServerKey(cfg.ServerKey))
        {
            error = "The pinned server key (sk=) is not a 32-byte base64url ed25519 key.";
            return false;
        }
        foreach (var r in cfg.Resolvers)
            if (!IsResolver(r)) { error = $"\"{r}\" is not a valid DNS resolver (use IP or IP:port)."; return false; }
        config = cfg;
        return true;
    }

    public static bool IsServerKey(string? sk)
    {
        if (string.IsNullOrWhiteSpace(sk)) return false;
        var b = sk.Trim().Replace('-', '+').Replace('_', '/');
        while (b.Length % 4 != 0) b += "=";
        try { return Convert.FromBase64String(b).Length == 32; }
        catch (FormatException) { return false; }
    }

    public static bool IsResolver(string entry)
    {
        var e = (entry ?? "").Trim();
        if (e.Length == 0) return false;
        if (e.StartsWith('['))
        {
            var close = e.IndexOf(']');
            return close > 1 && System.Net.IPAddress.TryParse(e[1..close], out _)
                   && (close == e.Length - 1 || (e[close + 1] == ':' && int.TryParse(e[(close + 2)..], out var p6) && p6 is >= 1 and <= 65535));
        }
        if (System.Net.IPAddress.TryParse(e, out _)) return true;
        var colon = e.LastIndexOf(':');
        return colon > 0 && e.Count(c => c == ':') == 1
               && System.Net.IPAddress.TryParse(e[..colon], out _)
               && int.TryParse(e[(colon + 1)..], out var p) && p is >= 1 and <= 65535;
    }

    private static List<string> SplitList(string text) =>
        text.Split(new[] { ',', '\n', '\r', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(x => x.TrimEnd('.')).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    public static bool TryCreate(string uri, out Profile? profile, out string error)
    {
        profile = null;
        if (!TryDecode(uri, out var cfg, out error) || cfg == null) return false;
        profile = new Profile
        {
            Name = cfg.Name.Length > 0 ? cfg.Name : cfg.Domain,
            Engine = EngineKind.TheFeed,
            Protocol = ProtocolName,
            Server = cfg.Domain,
            Port = 53,
            Raw = cfg.BuildUri(),
            DnsResolvers = cfg.Resolvers.ToList(),
            SelectedResolver = cfg.Resolvers.FirstOrDefault() ?? "",
        };
        error = "";
        return true;
    }
}
