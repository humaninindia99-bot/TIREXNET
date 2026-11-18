using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

/// <summary>Decoded <c>snispoof://</c> (Patterniha rootless SNI) profile: an Xray TLS/Reality profile whose outbound is routed through a local SNISPF relay.</summary>
public sealed record SniSpoofData(string Name, string BaseProfile, string ConnectIp, int ConnectPort, string FakeSni, int ListenPort);

public static class SniSpoofProfile
{
    public const string Scheme = "snispoof://";
    public const string ProtocolName = "snispoof";

    public static bool IsScheme(string raw) => raw.TrimStart().StartsWith(Scheme, StringComparison.OrdinalIgnoreCase);

    public static bool TryDecode(string raw, out SniSpoofData? data, out string error)
    {
        data = null;
        error = "Patterniha profile is invalid. Recreate it from a TLS or Reality server profile.";
        try
        {
            raw = raw.Trim();
            if (!IsScheme(raw)) return false;
            if (!ProfileParser.TryDecodeBase64(raw[Scheme.Length..].Trim(), out var json)) return false;
            using var doc = JsonDocument.Parse(json);
            var o = doc.RootElement;
            if (o.ValueKind != JsonValueKind.Object) return false;
            string S(string k, string d = "") => o.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? d).Trim() : d;
            int I(string k, int d) => o.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n) ? n : d;

            var baseProfile = S("base_profile");
            var ip = S("connect_ip");
            var port = I("connect_port", 443);
            var sni = S("fake_sni").ToLowerInvariant();
            var listen = I("listen_port", 40443);
            if (!ProfileParser.TryParseEndpoint(baseProfile, out var ep, out var epError) || ep == null)
            { error = "The base profile is not a valid Xray link: " + epError; return false; }
            if (!string.Equals(ep.Security, "tls", StringComparison.OrdinalIgnoreCase) && !string.Equals(ep.Security, "reality", StringComparison.OrdinalIgnoreCase))
            { error = "The base profile must use TLS or Reality."; return false; }
            if (!Regex.IsMatch(ip, @"^\d{1,3}(\.\d{1,3}){3}$") || ip.Split('.').Any(p => int.Parse(p, CultureInfo.InvariantCulture) > 255))
            { error = "The upstream address must be an IPv4 address."; return false; }
            if (port is < 1 or > 65535) { error = "The upstream port is not valid."; return false; }
            if (listen is < 1024 or > 65535) { error = "The local relay port must be between 1024 and 65535."; return false; }
            if (sni.Length is 0 or > 253 || !Regex.IsMatch(sni, @"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"))
            { error = "The website / SNI is not valid."; return false; }
            var name = S("name", "Patterniha SNI");
            if (name.Length == 0) name = "Patterniha SNI";
            data = new SniSpoofData(name.Length > 80 ? name[..80] : name, baseProfile, ip, port, sni, listen);
            return true;
        }
        catch (JsonException) { return false; }
        catch (FormatException) { return false; }
    }

    public static bool TryCreate(string raw, out Profile? profile, out string error)
    {
        profile = null;
        if (!TryDecode(raw, out var data, out error) || data == null) return false;
        profile = new Profile
        {
            Name = data.Name,
            Engine = EngineKind.Xray,
            Protocol = ProtocolName,
            Server = data.ConnectIp,
            Port = data.ConnectPort,
            Raw = raw.Trim(),
        };
        return true;
    }

    /// <summary>The Xray-side profile: the same credentials, but its server is the local SNISPF relay and the TLS server name is the chosen website.</summary>
    public static Profile ToXrayProfile(SniSpoofData data, string displayName)
    {
        if (!ProfileParser.TryParseEndpoint(data.BaseProfile, out var ep, out var err) || ep == null)
            throw new InvalidOperationException(err);
        ep.Host = "127.0.0.1";
        ep.Port = data.ListenPort;
        ep.Sni = data.FakeSni;
        var link = ProfileParser.FormatEndpoint(ep);
        return new Profile { Name = displayName, Engine = EngineKind.Xray, Protocol = ep.Protocol, Server = "127.0.0.1", Port = data.ListenPort, Raw = link };
    }

    /// <summary>SNISPF configuration (fragment method: works without raw-socket injection and without administrator rights).</summary>
    public static string BuildRelayConfig(SniSpoofData data, double fragmentDelay = 0.08, string strategy = "sni_split") =>
        JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["LISTEN_HOST"] = "127.0.0.1",
            ["LISTEN_PORT"] = data.ListenPort,
            ["CONNECT_IP"] = data.ConnectIp,
            ["CONNECT_PORT"] = data.ConnectPort,
            ["FAKE_SNI"] = data.FakeSni,
            ["BYPASS_METHOD"] = "fragment",
            ["FRAGMENT_STRATEGY"] = strategy,
            ["FRAGMENT_DELAY"] = fragmentDelay,
            ["USE_TTL_TRICK"] = false,
            ["INTERFACE"] = "",
            ["UTLS"] = "firefox",
            ["AUTOSTART"] = false,
        }, new JsonSerializerOptions { WriteIndented = true });

    public static IEnumerable<string> Secrets(string raw)
    {
        if (TryDecode(raw, out var data, out _) && data != null && ProfileParser.TryParseEndpoint(data.BaseProfile, out var ep, out _) && ep != null && !string.IsNullOrEmpty(ep.Id))
            yield return ep.Id;
    }
}
