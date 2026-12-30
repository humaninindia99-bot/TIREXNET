using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// DNS Changer profiles, byte-compatible with the Android app (DnsChangerProfiles.kt):
/// <c>dnschanger://&lt;base64url(JSON)&gt;</c> with version/name/ipv4_primary/ipv4_secondary/
/// ipv6_primary/ipv6_secondary. Unknown JSON fields are preserved by the structured decoder
/// through <see cref="Encode(JsonObject)"/>.
/// </summary>
public sealed record DnsChangerData(
    string Name, string Ipv4Primary, string Ipv4Secondary, string Ipv6Primary, string Ipv6Secondary)
{
    public IReadOnlyList<string> Addresses => new[] { Ipv4Primary, Ipv4Secondary, Ipv6Primary, Ipv6Secondary }
        .Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => x.Trim())
        .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
}

public static class DnsChangerProfile
{
    public const string Scheme = "dnschanger://";
    public const string ProtocolName = "dnschanger";

    public static bool IsScheme(string? raw) =>
        raw != null && raw.TrimStart().StartsWith(Scheme, StringComparison.OrdinalIgnoreCase);

    public static bool IsValidIpv4(string value)
    {
        var parts = (value ?? "").Trim().Split('.');
        return parts.Length == 4 && parts.All(p =>
            p.Length is >= 1 and <= 3 && p.All(char.IsDigit) &&
            int.TryParse(p, out var n) && n is >= 0 and <= 255);
    }

    public static bool IsValidIpv6(string value)
    {
        var candidate = (value ?? "").Trim();
        return candidate.Contains(':') && !candidate.Contains('%') && candidate.Length <= 45 &&
               IPAddress.TryParse(candidate, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6;
    }

    public static string Encode(DnsChangerData d) => Encode(ToJson(d));

    public static JsonObject ToJson(DnsChangerData d) => new()
    {
        ["version"] = 1,
        ["name"] = string.IsNullOrWhiteSpace(d.Name) ? "DNS Profile" : d.Name.Trim()[..Math.Min(80, d.Name.Trim().Length)],
        ["ipv4_primary"] = (d.Ipv4Primary ?? "").Trim(),
        ["ipv4_secondary"] = (d.Ipv4Secondary ?? "").Trim(),
        ["ipv6_primary"] = (d.Ipv6Primary ?? "").Trim(),
        ["ipv6_secondary"] = (d.Ipv6Secondary ?? "").Trim(),
    };

    public static string Encode(JsonObject json)
    {
        var bytes = Encoding.UTF8.GetBytes(json.ToJsonString());
        return Scheme + Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static bool TryDecodeJson(string raw, out JsonObject? json, out string error)
    {
        json = null;
        error = "DNS Changer profile is invalid.";
        if (!IsScheme(raw)) return false;
        var payload = raw.Trim()[Scheme.Length..].Split('#')[0].Trim();
        if (payload.Length == 0 || payload.Length > 32_000) return false;
        if (!ProfileParser.TryDecodeBase64(payload, out var text)) return false;
        try
        {
            json = JsonNode.Parse(text) as JsonObject;
            if (json == null) return false;
        }
        catch (JsonException) { return false; }
        error = "";
        return true;
    }

    public static bool TryDecode(string raw, out DnsChangerData? data, out string error)
    {
        data = null;
        if (!TryDecodeJson(raw, out var json, out error) || json == null) return false;
        string S(string k) => json[k]?.GetValueKind() == JsonValueKind.String
            ? (json[k]!.GetValue<string>() ?? "").Trim() : "";
        var version = json["version"] is JsonValue v && v.TryGetValue<int>(out var vi) ? vi : 0;
        if (version != 1) { error = $"Unsupported DNS Changer profile version {version}."; return false; }
        var d = new DnsChangerData(
            S("name") is { Length: > 0 } n ? n[..Math.Min(80, n.Length)] : "DNS Profile",
            S("ipv4_primary"), S("ipv4_secondary"), S("ipv6_primary"), S("ipv6_secondary"));
        if (d.Addresses.Count == 0) { error = "DNS Changer needs at least one DNS server address."; return false; }
        if (d.Ipv4Primary.Length > 0 && !IsValidIpv4(d.Ipv4Primary)) { error = "IPv4 primary DNS is not a valid IPv4 address."; return false; }
        if (d.Ipv4Secondary.Length > 0 && !IsValidIpv4(d.Ipv4Secondary)) { error = "IPv4 secondary DNS is not a valid IPv4 address."; return false; }
        if (d.Ipv6Primary.Length > 0 && !IsValidIpv6(d.Ipv6Primary)) { error = "IPv6 primary DNS is not a valid IPv6 address."; return false; }
        if (d.Ipv6Secondary.Length > 0 && !IsValidIpv6(d.Ipv6Secondary)) { error = "IPv6 secondary DNS is not a valid IPv6 address."; return false; }
        data = d;
        error = "";
        return true;
    }

    public static bool TryCreate(string raw, out Profile? profile, out string error)
    {
        profile = null;
        if (!TryDecode(raw, out var data, out error) || data == null) return false;
        profile = new Profile
        {
            Name = data.Name,
            Engine = EngineKind.DnsChanger,
            Protocol = ProtocolName,
            Server = data.Addresses.FirstOrDefault() ?? "",
            Raw = raw.Trim(),
        };
        return true;
    }
}
