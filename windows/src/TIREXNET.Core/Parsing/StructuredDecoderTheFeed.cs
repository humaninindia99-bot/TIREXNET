namespace TIREXNET.Core.Parsing;

/// <summary>TheFeed (thefeed://) section of the structured decoder: every field
/// of the config decoded separately, unknown parameters preserved.</summary>
public static partial class StructuredDecoder
{
    private static DecodedProfile DecodeTheFeed(string raw)
    {
        if (!TheFeedProfile.TryDecode(raw, out var cfg, out var err) || cfg == null)
            throw new ArgumentException(err);
        var fields = new List<FieldSpec>
        {
            new() { Key = "name", Label = "Name (n=)", Hint = "Optional nickname shown in the profile list" },
            new() { Key = "domain", Label = "Server domain", Required = true, Hint = "Feed domain delegated to the TheFeed server, e.g. t.example.com" },
            new() { Key = "key", Label = "Passphrase", Required = true, Kind = FieldKind.Secret, Hint = "Encryption passphrase shared with the server" },
            new() { Key = "serverKey", Label = "Pinned server key (sk=)", Hint = "Base64url ed25519 public key; empty = unverified server" },
            new() { Key = "extraDomains", Label = "Extra domains (d=)", Kind = FieldKind.Multiline, Hint = "One extra feed sub-domain per line", Advanced = true },
            new() { Key = "resolvers", Label = "DNS resolvers (r=)", Kind = FieldKind.Multiline, Hint = "One resolver IP or IP:port per line; merged into the resolver bank", Advanced = true },
            new() { Key = "chatDomains", Label = "Chat domains (c=)", Kind = FieldKind.Multiline, Hint = "One chat sub-domain per line", Advanced = true },
            new() { Key = "mtprotoDomains", Label = "Telegram domains (m=)", Kind = FieldKind.Multiline, Hint = "One MTProto-over-DNS sub-domain per line", Advanced = true },
            new() { Key = "apiBase", Label = "TirexNet Feed API base (api=)", Hint = "http://116.203.60.242:2088", Advanced = true },
        };
        var values = new Dictionary<string, string>
        {
            ["name"] = cfg.Name,
            ["domain"] = cfg.Domain,
            ["key"] = cfg.Key,
            ["serverKey"] = cfg.ServerKey,
            ["extraDomains"] = string.Join("\n", cfg.ExtraDomains),
            ["resolvers"] = string.Join("\n", cfg.Resolvers),
            ["chatDomains"] = string.Join("\n", cfg.ChatDomains),
            ["mtprotoDomains"] = string.Join("\n", cfg.MtprotoDomains),
            ["apiBase"] = cfg.ApiBase,
        };
        foreach (var kv in cfg.ExtraParams)
        {
            var fieldKey = "extra_" + kv.Key;
            if (values.ContainsKey(fieldKey)) continue;
            fields.Add(Preserved(fieldKey, $"Preserved parameter {kv.Key}="));
            values[fieldKey] = kv.Value;
        }
        return new DecodedProfile
        {
            ProtocolId = "thefeed",
            Label = "Telegram · TheFeed (thefeed://)",
            Fields = fields,
            Values = values,
            OriginalRaw = raw,
            Note = "Feed, Mirror, chat and Telegram run against this server over encrypted DNS. " +
                   "Chat and Telegram need their own sub-domains enabled on the server; the pinned " +
                   "server key (sk=) is what lets the client verify signed server capabilities.",
        };
    }

    private static ManualResult RebuildTheFeed(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var cfg = new TheFeedConfig
        {
            Name = Get(values, "name"),
            Domain = Get(values, "domain").TrimEnd('.'),
            Key = RawGet(values, "key"),
            ServerKey = Get(values, "serverKey"),
            ExtraDomains = Lines(Get(values, "extraDomains")),
            Resolvers = Lines(Get(values, "resolvers")),
            ChatDomains = Lines(Get(values, "chatDomains")),
            MtprotoDomains = Lines(Get(values, "mtprotoDomains")),
            ApiBase = Get(values, "apiBase"),
        };
        foreach (var f in d.Fields.Where(f => f.Preserved && f.Key.StartsWith("extra_", StringComparison.Ordinal)))
        {
            var v = RawGet(values, f.Key);
            if (v.Length > 0) cfg.ExtraParams.Add(new(f.Key["extra_".Length..], v));
        }
        var uri = cfg.BuildUri();
        return TheFeedProfile.TryDecode(uri, out _, out var err)
            ? new ManualResult { Raw = uri }
            : Fail(err);
    }

    private static List<string> Lines(string text) =>
        text.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
}
