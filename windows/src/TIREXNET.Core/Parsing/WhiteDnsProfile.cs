using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// The nested "whitedns.profile" share shape used by soar://, cottendns:// and
/// masterdns:// samples:
///   scheme://base64url(JSON)
///   JSON = {"profile":{...},"schema":"whitedns.profile","version":1}
/// with nested server / settings / resolvers / encryption sections. Field names
/// differ between exporters (domain|host, public_key|pk, settings|soarSettings,
/// resolvers as strings or objects, encryption as object or flat keys), so every
/// known alias is read here, in one place, for import, the structured decoder
/// and the runtime conversion. Unknown leaves stay in <see cref="WhiteDnsData.Root"/>
/// and are surfaced by the decoder as preserved fields; nothing is dropped.
/// </summary>
public sealed record WhiteDnsData(
    string Scheme,
    string Name,
    IReadOnlyList<string> Domains,
    string PublicKey,
    int? EncryptionMethod,
    string EncryptionKey,
    IReadOnlyList<string> Resolvers,
    IReadOnlyDictionary<string, string> Settings,
    JsonObject Root);

public static class WhiteDnsProfile
{
    public static readonly string[] Schemes = { "soar", "cottendns", "masterdns", "stormdns" };

    private static readonly Regex HostRx = new(
        @"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$",
        RegexOptions.Compiled);

    public static string? SchemeOf(string? raw)
    {
        if (raw == null) return null;
        var text = raw.TrimStart();
        foreach (var s in Schemes)
            if (text.StartsWith(s + "://", StringComparison.OrdinalIgnoreCase)) return s;
        return null;
    }

    /// <summary>The decoded JSON document, or null when the payload is not base64 JSON.</summary>
    public static JsonObject? TryDecodeJsonObject(string raw)
    {
        var scheme = SchemeOf(raw);
        if (scheme == null) return null;
        var payload = raw.Trim()[(scheme.Length + 3)..].Split('#')[0].Split('?')[0].Trim();
        if (!ProfileParser.TryDecodeBase64(payload, out var decoded) ||
            !decoded.TrimStart().StartsWith('{')) return null;
        try { return JsonNode.Parse(decoded) as JsonObject; }
        catch (JsonException) { return null; }
    }

    /// <summary>True for the nested whitedns.profile shape (as opposed to the flat/TOML wrappers).</summary>
    public static bool IsWhiteDns(string raw)
    {
        var root = TryDecodeJsonObject(raw);
        if (root == null) return false;
        var schema = Str(Find(root, "schema"));
        if (schema.Contains("whitedns", StringComparison.OrdinalIgnoreCase)) return true;
        return Find(root, "profile") is JsonObject profile &&
               (Find(profile, "server", "settings", "soarSettings", "encryption") != null ||
                schema.Contains("profile", StringComparison.OrdinalIgnoreCase));
    }

    public static string Encode(string scheme, JsonObject root) =>
        scheme + "://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(root.ToJsonString()))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static bool TryDecode(string raw, out WhiteDnsData? data, out string error)
    {
        data = null;
        error = "The profile data is damaged.";
        var scheme = SchemeOf(raw);
        if (scheme == null) { error = "Not a soar/cottendns/masterdns link."; return false; }
        var root = TryDecodeJsonObject(raw);
        if (root == null) { error = $"The {scheme}:// payload is not valid base64 JSON."; return false; }

        var schema = Str(Find(root, "schema"));
        if (schema.Length > 0 && !schema.Contains("profile", StringComparison.OrdinalIgnoreCase) &&
            !schema.Contains("whitedns", StringComparison.OrdinalIgnoreCase))
        { error = $"Unsupported {scheme} profile schema \"{schema}\"."; return false; }
        var versionNode = Find(root, "version");
        if (versionNode != null && int.TryParse(Str(versionNode), out var version) && version != 1)
        { error = $"Unsupported {scheme} profile version {version}."; return false; }

        var profile = Find(root, "profile") as JsonObject ?? root;
        var serverNode = Find(profile, "server");
        var server = serverNode as JsonObject;
        var settingsObj = (Find(profile, "settings", "soarSettings", "options") as JsonObject)
                          ?? (server != null ? Find(server, "settings", "options") as JsonObject : null);
        var encryptionObj = (Find(profile, "encryption", "crypto") as JsonObject)
                            ?? (settingsObj != null ? Find(settingsObj, "encryption", "crypto") as JsonObject : null)
                            ?? (server != null ? Find(server, "encryption", "crypto") as JsonObject : null);

        // -- name (fragment wins, it is what the sender labelled the link)
        var fragment = raw.Contains('#')
            ? Uri.UnescapeDataString(raw[(raw.IndexOf('#') + 1)..].Trim()) : "";
        var name = fragment.Length > 0 ? fragment
            : FirstStr(profile, "name", "title", "remark", "remarks", "label");

        // -- domains
        var domains = new List<string>();
        void AddDomains(JsonNode? node)
        {
            foreach (var d in StrList(node))
            {
                var clean = d.Trim().Trim('.').Split('/')[0].Split(':')[0].ToLowerInvariant();
                if (clean.Length > 0 && !domains.Contains(clean)) domains.Add(clean);
            }
        }
        if (serverNode is JsonValue) AddDomains(serverNode);
        if (server != null) AddDomains(Find(server, "domains", "domain", "host", "address", "endpoint", "zone"));
        AddDomains(Find(profile, "domains", "domain", "host", "address", "zone"));
        if (settingsObj != null) AddDomains(Find(settingsObj, "domains", "domain"));
        if (domains.Count == 0)
        { error = $"The {scheme} profile has no server domain (profile.server.domain)."; return false; }
        var badDomain = domains.FirstOrDefault(d => !HostRx.IsMatch(d));
        if (badDomain != null)
        { error = $"The {scheme} server domain \"{badDomain}\" is not valid."; return false; }

        // -- public key
        var publicKey = NormalizeKey(
            (server != null ? FirstStr(server, "public_key", "publicKey", "pk", "key") : "") is { Length: > 0 } sk ? sk :
            FirstStr(profile, "public_key", "publicKey", "pk") is { Length: > 0 } pk ? pk :
            encryptionObj != null ? FirstStr(encryptionObj, "public_key", "publicKey", "pk") : "");

        // -- encryption (object or flat keys, in profile / settings / server)
        int? method = null;
        var encKey = "";
        if (encryptionObj != null)
        {
            method = ParseMethod(Find(encryptionObj, "method", "type", "mode", "algorithm", "data_encryption_method"));
            encKey = FirstStr(encryptionObj, "key", "encryption_key", "encryptionKey", "password", "secret", "shared_key");
        }
        method ??= ParseMethod(Find(profile, "encryption_method", "data_encryption_method", "encryptionMethod"));
        if (encKey.Length == 0)
            encKey = FirstStr(profile, "encryption_key", "encryptionKey", "shared_key");
        if (settingsObj != null)
        {
            method ??= ParseMethod(Find(settingsObj, "encryption_method", "data_encryption_method", "encryptionMethod", "method"));
            if (encKey.Length == 0)
                encKey = FirstStr(settingsObj, "encryption_key", "encryptionKey", "key", "shared_key");
        }
        if (scheme == "soar")
        {
            if (publicKey.Length == 0 && encKey.Length > 0) publicKey = NormalizeKey(encKey);
            if (!Is32ByteKey(publicKey))
            { error = "The Soar profile has no valid 32-byte public key (profile.server.public_key)."; return false; }
        }
        else
        {
            // MasterDNS/CottenDNS runtimes need the shared key; some exporters only
            // carry it as the server public_key. Use it rather than refusing import.
            if (encKey.Length == 0 && publicKey.Length > 0) encKey = publicKey;
            method ??= encKey.Length > 0 ? 1 : 0;
            if (method is < 0 or > 5)
            { error = $"The {scheme} encryption method {method} is not supported (0-5)."; return false; }
            if (method != 0 && encKey.Length == 0)
            { error = $"The {scheme} profile has no encryption key (profile.encryption.key)."; return false; }
        }

        // -- resolvers (strings, objects, or a separated string, in any section)
        var resolvers = new List<string>();
        void AddResolvers(JsonNode? node)
        {
            foreach (var r in StrList(node))
            {
                var clean = r.Trim();
                if (clean.Length > 0 && !resolvers.Contains(clean)) resolvers.Add(clean);
            }
        }
        AddResolvers(Find(profile, "resolvers", "dns_resolvers", "resolver", "dns"));
        if (settingsObj != null) AddResolvers(Find(settingsObj, "resolvers", "dns_resolvers", "resolver", "dns"));
        if (server != null) AddResolvers(Find(server, "resolvers", "dns_resolvers", "resolver"));
        if (resolvers.Count == 0)
        { error = $"The {scheme} profile has no DNS resolver (profile.resolvers)."; return false; }
        var badResolver = resolvers.FirstOrDefault(r => !ValidResolver(r));
        if (badResolver != null)
        { error = $"Invalid {scheme} resolver: {badResolver}"; return false; }

        // -- settings leaves (scalar values, alias-normalised keys kept as-is too)
        var settings = new Dictionary<string, string>(StringComparer.Ordinal);
        void CollectSettings(JsonObject? obj)
        {
            if (obj == null) return;
            foreach (var kv in obj)
            {
                if (kv.Value is JsonObject or JsonArray) continue;
                settings[kv.Key] = Str(kv.Value);
            }
        }
        CollectSettings(settingsObj);
        if (server != null) CollectSettings(Find(server, "settings", "options") as JsonObject);

        data = new WhiteDnsData(scheme,
            name.Length > 0 ? name : domains[0],
            domains, publicKey, method, encKey, resolvers, settings, root);
        error = "";
        return true;
    }

    /// <summary>Setting lookup across alias spellings (snake_case / camelCase).</summary>
    public static string Setting(WhiteDnsData data, params string[] names)
    {
        foreach (var n in names)
        {
            if (data.Settings.TryGetValue(n, out var v) && v.Length > 0) return v;
            foreach (var kv in data.Settings)
                if (kv.Key.Equals(n, StringComparison.OrdinalIgnoreCase) && kv.Value.Length > 0)
                    return kv.Value;
        }
        return "";
    }

    public static int SettingInt(WhiteDnsData data, int fallback, params string[] names) =>
        int.TryParse(Setting(data, names), out var v) ? v : fallback;

    // ------------------------------------------------------------------ helpers

    internal static JsonNode? Find(JsonObject obj, params string[] names)
    {
        foreach (var n in names)
            if (obj.TryGetPropertyValue(n, out var exact) && exact != null) return exact;
        foreach (var kv in obj)
            foreach (var n in names)
                if (kv.Key.Equals(n, StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                    return kv.Value;
        return null;
    }

    internal static string Str(JsonNode? node) => node switch
    {
        null => "",
        JsonValue v when v.GetValueKind() == JsonValueKind.String => (v.GetValue<string>() ?? "").Trim(),
        JsonValue v when v.GetValueKind() is JsonValueKind.True => "true",
        JsonValue v when v.GetValueKind() is JsonValueKind.False => "false",
        _ => node.ToJsonString().Trim('"').Trim(),
    };

    private static string FirstStr(JsonObject obj, params string[] names) => Str(Find(obj, names));

    /// <summary>Strings from a string, a separated string, an array of strings, or an array of objects.</summary>
    internal static List<string> StrList(JsonNode? node)
    {
        var list = new List<string>();
        switch (node)
        {
            case null: break;
            case JsonArray arr:
                foreach (var item in arr) list.AddRange(StrList(item));
                break;
            case JsonObject obj:
            {
                var host = FirstStr(obj, "address", "host", "ip", "endpoint", "domain", "name", "value");
                var port = FirstStr(obj, "port");
                if (host.Length > 0)
                    list.Add(port.Length > 0 && !host.Contains(':') ? host + ":" + port : host);
                break;
            }
            default:
                foreach (var part in Str(node).Split(
                             new[] { '\n', '\r', ',', ';', ' ' },
                             StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    list.Add(part);
                break;
        }
        return list;
    }

    private static int? ParseMethod(JsonNode? node)
    {
        if (node == null) return null;
        var text = Str(node).Trim().ToLowerInvariant();
        if (text.Length == 0) return null;
        if (int.TryParse(text, out var n)) return n;
        return text switch
        {
            "none" or "off" or "plain" => 0,
            "xor" => 1,
            "aes" or "aes-128" or "aes128" or "aes-128-gcm" => 2,
            "aes-256" or "aes256" or "aes-256-gcm" => 3,
            "chacha" or "chacha20" or "chacha20-poly1305" => 4,
            "xchacha" or "xchacha20" or "xchacha20-poly1305" => 5,
            _ => null,
        };
    }

    /// <summary>32-byte key as standard base64 (accepts base64url without padding and hex).</summary>
    public static string NormalizeKey(string key)
    {
        var k = (key ?? "").Trim();
        if (k.Length == 64 && k.All(Uri.IsHexDigit))
            return Convert.ToBase64String(Convert.FromHexString(k));
        var s = k.Replace('-', '+').Replace('_', '/').TrimEnd('=');
        if (s.Length == 43)
        {
            try
            {
                var bytes = Convert.FromBase64String(s + "=");
                if (bytes.Length == 32) return Convert.ToBase64String(bytes);
            }
            catch (FormatException) { /* keep original */ }
        }
        return k;
    }

    public static bool Is32ByteKey(string key)
    {
        try { return Convert.FromBase64String(NormalizeKey(key)).Length == 32; }
        catch (FormatException) { return false; }
    }

    internal static bool ValidResolver(string value)
    {
        var v = value.Trim();
        var slash = v.IndexOf('/');
        if (slash >= 0) v = v[..slash]; // CIDR resolver ranges are kept as-is for the runtime
        if (v.StartsWith('['))
        {
            var close = v.IndexOf(']');
            return close > 1 && System.Net.IPAddress.TryParse(v[1..close], out _);
        }
        if (System.Net.IPAddress.TryParse(v, out _)) return true;
        var colon = v.LastIndexOf(':');
        if (colon > 0 && v.Count(c => c == ':') == 1)
        {
            var host = v[..colon];
            return int.TryParse(v[(colon + 1)..], out var p) && p is >= 1 and <= 65535 &&
                   (System.Net.IPAddress.TryParse(host, out _) || HostRx.IsMatch(host));
        }
        return HostRx.IsMatch(v);
    }
}
