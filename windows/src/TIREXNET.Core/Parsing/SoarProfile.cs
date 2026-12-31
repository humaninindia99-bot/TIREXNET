using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// Soar / WhiteDNS share links, same two forms as the Android app (SoarProfile.kt):
///  1. soar://&lt;base64(JSON)&gt;  {"schema":"whitedns.profile","version":1,"profile":{...}}
///  2. soar://&lt;domain&gt;?pk=&lt;public key&gt;&amp;resolvers=a,b&amp;country=XX#&lt;name&gt;
/// Importing converts the link to a SlipNet "soar" record (the Windows runtime that runs it);
/// the structured decoder can also edit the soar:// form itself, preserving unknown fields.
/// </summary>
public sealed record SoarData(
    string Name, string Domain, string PublicKey,
    IReadOnlyList<string> Resolvers, string Country,
    IReadOnlyDictionary<string, string> Settings, bool JsonForm);

public static class SoarProfile
{
    public const string Scheme = "soar://";

    private static readonly Regex HostRx = new(
        @"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$",
        RegexOptions.Compiled);
    private static readonly Regex KeyRx = new(@"^[A-Za-z0-9+/]{43}=$", RegexOptions.Compiled);

    public static bool IsScheme(string? raw) =>
        raw != null && raw.TrimStart().StartsWith(Scheme, StringComparison.OrdinalIgnoreCase);

    public static bool TryDecode(string raw, out SoarData? data, out string error)
    {
        data = null;
        error = "Soar profile is invalid.";
        if (!IsScheme(raw)) return false;
        var body = raw.Trim()[Scheme.Length..];
        if (string.IsNullOrWhiteSpace(body)) { error = "The Soar link is empty."; return false; }
        var payload = body.Split('#')[0].Split('?')[0];
        string? json = null;
        if (ProfileParser.TryDecodeBase64(payload, out var decoded) && decoded.TrimStart().StartsWith('{'))
            json = decoded.Trim();
        return json != null ? TryDecodeJson(json, out data, out error) : TryDecodeUrl(body, out data, out error);
    }

    /// <summary>The decoded JSON document of the base64 form (for preserved-field editing), or null for the URL form.</summary>
    public static JsonObject? TryDecodeJsonObject(string raw)
    {
        if (!IsScheme(raw)) return null;
        var payload = raw.Trim()[Scheme.Length..].Split('#')[0].Split('?')[0];
        if (!ProfileParser.TryDecodeBase64(payload, out var decoded) || !decoded.TrimStart().StartsWith('{')) return null;
        try { return JsonNode.Parse(decoded) as JsonObject; }
        catch (JsonException) { return null; }
    }

    public static string EncodeJson(JsonObject root) =>
        Scheme + Convert.ToBase64String(Encoding.UTF8.GetBytes(root.ToJsonString()))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static bool TryDecodeJson(string json, out SoarData? data, out string error)
    {
        // Nested whitedns.profile shape, all alias spellings (see WhiteDnsProfile).
        data = null;
        var link = Scheme + Convert.ToBase64String(Encoding.UTF8.GetBytes(json))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        if (!WhiteDnsProfile.TryDecode(link, out var wd, out error) || wd == null)
            return false;
        var settings = new Dictionary<string, string>(wd.Settings, StringComparer.Ordinal);
        var country = WhiteDnsProfile.Setting(wd, "country");
        settings.Remove("country");
        return Build(wd.Name, wd.Domains[0], wd.PublicKey,
            wd.Resolvers.ToList(), country, settings, jsonForm: true, out data, out error);
    }

    private static bool TryDecodeUrl(string body, out SoarData? data, out string error)
    {
        var fragment = body.Contains('#') ? body[(body.IndexOf('#') + 1)..] : "";
        var noFrag = body.Split('#')[0];
        var domain = noFrag.Split('?')[0].Trim('/');
        var query = noFrag.Contains('?') ? noFrag[(noFrag.IndexOf('?') + 1)..] : "";
        var parms = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0) continue;
            parms[pair[..eq].ToLowerInvariant()] = Uri.UnescapeDataString(pair[(eq + 1)..].Replace("+", "%2B"));
        }
        var resolvers = (parms.GetValueOrDefault("resolvers", ""))
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var name = Uri.UnescapeDataString(fragment.Replace("+", "%2B")).Trim();
        return Build(name, domain, parms.GetValueOrDefault("pk", ""), resolvers,
            parms.GetValueOrDefault("country", ""), new Dictionary<string, string>(),
            jsonForm: false, out data, out error);
    }

    private static bool Build(string name, string domain, string key, List<string> resolvers,
        string country, Dictionary<string, string> settings, bool jsonForm,
        out SoarData? data, out string error)
    {
        data = null;
        domain = (domain ?? "").Trim().Trim('.').Split(':')[0];
        key = WhiteDnsProfile.NormalizeKey(key ?? "");
        if (domain.Length == 0) { error = "The Soar profile has no server domain."; return false; }
        if (!HostRx.IsMatch(domain)) { error = "The Soar server domain is not valid."; return false; }
        if (key.Length == 0) { error = "The Soar profile has no public key."; return false; }
        if (!KeyRx.IsMatch(key)) { error = "The Soar public key is not a valid 32-byte base64 key."; return false; }
        if (resolvers.Count == 0) { error = "The Soar profile has no DNS resolver."; return false; }
        var bad = resolvers.FirstOrDefault(r => !ValidResolver(r));
        if (bad != null) { error = $"Invalid Soar resolver: {bad}"; return false; }
        country = (country ?? "").Trim();
        if (country.Length > 0 && !Regex.IsMatch(country, "^[A-Za-z]{2}$"))
        { error = "The Soar country code is not valid."; return false; }
        data = new SoarData(
            string.IsNullOrWhiteSpace(name) ? domain : name.Trim(),
            domain, key, resolvers, country.ToUpperInvariant(), settings, jsonForm);
        error = "";
        return true;
    }

    private static bool ValidResolver(string value)
    {
        var host = value.Split(':')[0];
        var port = value.Contains(':') ? value[(value.IndexOf(':') + 1)..] : "";
        var okPort = port.Length == 0 || (int.TryParse(port, out var p) && p is >= 1 and <= 65535);
        var okHost = DnsChangerProfile.IsValidIpv4(host) || value.StartsWith('[') || HostRx.IsMatch(host);
        return okPort && okHost;
    }

    private static string Str(JsonObject o, string k) =>
        o[k]?.GetValueKind() == JsonValueKind.String ? (o[k]!.GetValue<string>() ?? "").Trim() : "";

    /// <summary>
    /// Converts a soar:// link to the SlipNet v30 "soar" record the Windows runtime runs
    /// (same field layout the manual SlipNet builder writes).
    /// </summary>
    public static bool TryConvertToSlipNet(string raw, out string slipNetLink, out string error)
    {
        slipNetLink = "";
        if (!TryDecode(raw, out var d, out error) || d == null) return false;
        string Setting(string k, string fallback)
        {
            foreach (var candidate in new[] { k, ToSnake(k) })
                if (d.Settings.TryGetValue(candidate, out var v) && v.Length > 0) return v;
            foreach (var kv in d.Settings)
                if (kv.Key.Equals(k, StringComparison.OrdinalIgnoreCase) && kv.Value.Length > 0)
                    return kv.Value;
            return fallback;
        }
        static string ToSnake(string s) =>
            System.Text.RegularExpressions.Regex.Replace(s, "(?<!^)([A-Z])", "_$1").ToLowerInvariant();
        var values = ManualProfile.Defaults("slipnet-soar");
        values["name"] = d.Name;
        values["domain"] = d.Domain;
        values["publicKey"] = d.PublicKey;
        values["resolvers"] = string.Join("\n", d.Resolvers.Select(r =>
            r.Contains(':') && !r.StartsWith('[') ? r : r + ":53"));
        values["dnsTransport"] = Setting("dnsTransport", "udp");
        values["resolverMode"] = Setting("resolverMode", "roundrobin");
        values["keepAlive"] = Setting("keepAlive", "5000");
        values["tcpListenPort"] = Setting("tcpListenPort", "1080");
        values["dnsPayloadSize"] = Setting("dnsPayloadSize", "0");
        values["soarDiscovery"] = Setting("soarDiscovery", "off") is "1" or "on" ? "on" : "off";
        values["soarCountry"] = d.Country;
        values["soarTcpMode"] = Setting("soarTcpMode", "auto");
        values["soarDiscoveryList"] = Setting("soarDiscoveryList", "soar");
        values["soarDiscoveryCustom"] = Setting("soarDiscoveryCustom", "");
        var built = ManualProfile.Build("slipnet-soar", values);
        if (!built.Ok) { error = built.Error ?? "The Soar profile could not be converted."; return false; }
        slipNetLink = built.Raw!;
        error = "";
        return true;
    }
}
