using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// One profile decoded into editable fields: every known part of the format as its own
/// field, plus every unknown/extra part as a preserved field (Advanced / Preserved fields
/// in the UI). <see cref="Rebuild"/> writes the edited values back without dropping
/// anything that was in the original config.
/// </summary>
public sealed class DecodedProfile
{
    public required string ProtocolId { get; init; }
    public required string Label { get; init; }
    public required IReadOnlyList<FieldSpec> Fields { get; init; }
    public required Dictionary<string, string> Values { get; init; }
    /// <summary>File name for file-based formats (WireGuard/OpenVPN/Xray JSON), else "".</summary>
    public string FileName { get; init; } = "";
    public string Note { get; init; } = "";
    public string OriginalRaw { get; init; } = "";
    /// <summary>Link form variant ("uri" for URL-style vmess, "whitedns" for nested profile JSON).</summary>
    public string Form { get; init; } = "";

    // Original structure, kept so rebuild starts from it and only overwrites edited parts.
    internal JsonObject? BaseJson { get; init; }
    internal string[]? SlipFields { get; init; }
    internal WgConfig? Wg { get; init; }
    internal Dictionary<string, string> OriginalValues { get; init; } = new(StringComparer.Ordinal);

    public ManualResult Rebuild(IReadOnlyDictionary<string, string> values) =>
        StructuredDecoder.Rebuild(this, values);
}

/// <summary>
/// The structured decoder for every format the app recognises: VLESS, VMess, Trojan,
/// Shadowsocks, WireGuard/AmneziaWG, SlipNet (all tunnel types, incl. slipnet-enc),
/// Soar, MasterDNS, StormDNS, CottenDNS, MHRV, Patterniha, DNS Changer, Xray JSON,
/// OpenVPN, TIREXNET DNS (tirexnet://…#tirexnet) and tirexnet://share/ links.
/// A supported format never answers "no structured decoder".
/// </summary>
public static partial class StructuredDecoder
{
    public static bool TryDecode(string? raw, string? fileName, out DecodedProfile? decoded, out string error)
    {
        decoded = null;
        error = "";
        var text = (raw ?? "").Trim().TrimStart('﻿');
        if (text.Length == 0) { error = "Nothing to decode: the input is empty."; return false; }
        try
        {
            decoded =
                TirexShare.IsShare(text) ? DecodeShare(text) :
                TheFeedProfile.IsScheme(text) ? DecodeTheFeed(text) :
                TirexNetDnsProfile.IsScheme(text) ? DecodeTirexNetDns(text) :
                DnsChangerProfile.IsScheme(text) ? DecodeDnsChanger(text) :
                SoarProfile.IsScheme(text) ? DecodeSoar(text) :
                SlipNetProfile.LooksLikeSlipNet(text) ? DecodeSlipNet(text) :
                text.StartsWith("masterdns://", StringComparison.OrdinalIgnoreCase) ?
                    WhiteDnsProfile.IsWhiteDns(text) ? DecodeWhiteDns(text, "masterdns") : DecodeMasterDns(text) :
                text.StartsWith("stormdns://", StringComparison.OrdinalIgnoreCase) ?
                    WhiteDnsProfile.IsWhiteDns(text) ? DecodeWhiteDns(text, "stormdns") : DecodeTomlTunnel(text, "stormdns") :
                text.StartsWith("cottendns://", StringComparison.OrdinalIgnoreCase) ?
                    WhiteDnsProfile.IsWhiteDns(text) ? DecodeWhiteDns(text, "cottendns") : DecodeTomlTunnel(text, "cottendns") :
                MhrvProfile.IsScheme(text) ? DecodeMhrv(text) :
                SniSpoofProfile.IsScheme(text) ? DecodePatterniha(text) :
                text.StartsWith("vless://", StringComparison.OrdinalIgnoreCase) ? DecodeXrayUri(text, "vless") :
                text.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase) ? DecodeXrayUri(text, "trojan") :
                text.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase) ? DecodeVmess(text) :
                text.StartsWith("ss://", StringComparison.OrdinalIgnoreCase) ? DecodeShadowsocks(text) :
                text.StartsWith("socks5h://", StringComparison.OrdinalIgnoreCase) ||
                text.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase) ||
                text.StartsWith("socks://", StringComparison.OrdinalIgnoreCase) ? DecodeProxyUri(text, "socks") :
                text.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                text.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? DecodeProxyUri(text, "http") :
                WgConfig.LooksLikeWireGuard(text) ? DecodeWireGuard(text, fileName) :
                OpenVpnConfig.LooksLikeOpenVpn(text) ? DecodeOpenVpn(text, fileName) :
                text.StartsWith('{') || text.StartsWith('[') ? DecodeXrayJson(text, fileName) :
                null;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or JsonException or ShareException or InvalidOperationException)
        {
            error = ex.Message;
            return false;
        }
        if (decoded == null)
        {
            error = "This format is not recognised. Supported: vless://, vmess://, trojan://, ss://, socks://, socks5://, http://, https:// (proxy), " +
                    "WireGuard/AmneziaWG .conf, slipnet://, soar://, masterdns://, stormdns://, cottendns://, " +
                    "mhrv-rs://, snispoof://, dnschanger://, thefeed:// (Telegram / TheFeed), tirexnet:// (TIREXNET DNS), tirexnet://share/v1/…, " +
                    "Xray JSON and OpenVPN .ovpn.";
            return false;
        }
        foreach (var f in decoded.Fields)
            decoded.Values.TryAdd(f.Key, f.Default);
        decoded.OriginalValues.Clear();
        foreach (var kv in decoded.Values) decoded.OriginalValues[kv.Key] = kv.Value;
        return true;
    }

    public static ManualResult Rebuild(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        // Required-field check, same rule as the manual form.
        foreach (var f in d.Fields)
        {
            if (f.Required && Get(values, f.Key).Length == 0 && (f.ShowWhen == null || f.ShowWhen(values)))
                return Fail($"{f.Label} is required.", f.Key);
        }
        var result = d.ProtocolId switch
        {
            "vless" or "trojan" or "socks" or "http" => RebuildXrayUri(d, values),
            "vmess" => RebuildVmess(d, values),
            "shadowsocks" => RebuildShadowsocks(d, values),
            "wireguard" or "amneziawg" => RebuildWireGuard(d, values),
            "tirexnetdns" => ManualProfile.Build("tirexnetdns", values),
            "dnschanger" => ManualProfile.Build("dnschanger", values),
            "thefeed" => RebuildTheFeed(d, values),
            "tirexnet-share" => RebuildShare(d, values),
            "soar" => RebuildSoar(d, values),
            _ when d.ProtocolId.StartsWith("slipnet", StringComparison.Ordinal) => RebuildSlipNet(d, values),
            "masterdns" => d.Form == "whitedns" ? RebuildWhiteDns(d, values) : RebuildMasterDns(d, values),
            "stormdns" or "cottendns" => d.Form == "whitedns" ? RebuildWhiteDns(d, values) : RebuildTomlTunnel(d, values),
            "mhrv" => RebuildMhrv(d, values),
            "patterniha" => RebuildPatterniha(d, values),
            "openvpn" => RebuildOpenVpn(d, values),
            "xray-json" => RebuildXrayJson(d, values),
            _ => Fail($"No structured decoder for \"{d.ProtocolId}\"."),
        };
        if (!result.Ok) return result;
        // The rebuilt config must parse again as the same kind of profile.
        var check = ValidateRebuilt(d, result.Raw!);
        return check ?? result;
    }

    private static ManualResult? ValidateRebuilt(DecodedProfile d, string raw)
    {
        if (d.ProtocolId == "soar")
            return SoarProfile.TryDecode(raw, out _, out var soarErr) ? null : Fail(soarErr);
        if (d.ProtocolId == "tirexnet-share")
        {
            try { TirexShare.Decode(raw); return null; }
            catch (ShareException ex) { return Fail(ex.Message); }
        }
        if (d.ProtocolId.StartsWith("slipnet", StringComparison.Ordinal))
        {
            // Slipstream+SSH / unknown tunnel types rebuild fine even when this Windows
            // runtime cannot run them; the link stays valid for Android.
            return SlipNetProfile.TryParse(raw, out _, out var slipErr) ? null : Fail(slipErr);
        }
        if (d.ProtocolId == "shadowsocks")
        {
            // A preserved plugin/custom cipher rebuilds fine; the runtime validator is
            // what explains if this build cannot run it, the decoder must not lose it.
            var core = raw.Split('#')[0].Split('?')[0];
            return ProfileParser.TryParseEndpoint(core, out _, out var ssErr) ? null : Fail(ssErr);
        }
        var parsed = ProfileParser.ParseText(raw, string.IsNullOrEmpty(d.FileName) ? null : d.FileName);
        if (parsed.Profiles.Count != 1)
            return Fail(parsed.Errors.FirstOrDefault() ?? "The edited configuration could not be parsed again.");
        var problems = ConfigValidator.Validate(parsed.Profiles[0]);
        return problems.Count > 0 ? Fail(problems[0]) : null;
    }

    // ------------------------------------------------------------------ helpers

    internal static string Get(IReadOnlyDictionary<string, string> v, string key) =>
        v.TryGetValue(key, out var x) ? (x ?? "").Trim() : "";

    internal static string RawGet(IReadOnlyDictionary<string, string> v, string key) =>
        v.TryGetValue(key, out var x) ? x ?? "" : "";

    internal static ManualResult Fail(string message, string? key = null) =>
        new() { Error = message, ErrorKey = key };

    internal static FieldSpec Preserved(string key, string label, bool multiline = false, bool secret = false) => new()
    {
        Key = key,
        Label = label,
        Kind = secret ? FieldKind.Secret : multiline ? FieldKind.Multiline : FieldKind.Text,
        Advanced = true,
        Preserved = true,
        Hint = "Preserved from the original config; edit or clear it here",
    };

    internal static string B64Url(string text) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static JsonObject WrapperJson(string raw, string scheme)
    {
        var token = raw.Trim()[scheme.Length..].Split('#')[0].Trim();
        if (!ProfileParser.TryDecodeBase64(token, out var text) ||
            JsonNode.Parse(text) is not JsonObject json)
            throw new ArgumentException($"The {scheme} payload is not valid base64 JSON.");
        return json;
    }

    internal static string JsonText(JsonNode? node) =>
        node == null ? "null" :
        node.GetValueKind() == JsonValueKind.String ? node.GetValue<string>() ?? "" :
        node.ToJsonString();

    internal static JsonNode? ParseJsonValue(string text, JsonNode? original)
    {
        if (original?.GetValueKind() == JsonValueKind.String) return text;
        try { return JsonNode.Parse(text); }
        catch (JsonException) { return text; }
    }

    /// <summary>Preserved fields for every top-level JSON key not in <paramref name="known"/>.</summary>
    internal static void AddPreservedJsonFields(
        List<FieldSpec> fields, Dictionary<string, string> values,
        JsonObject json, string prefix, IReadOnlySet<string> known, string labelPrefix = "")
    {
        foreach (var kv in json)
        {
            if (known.Contains(kv.Key)) continue;
            var key = $"preserved:{prefix}{kv.Key}";
            var multiline = kv.Value is JsonObject or JsonArray;
            fields.Add(Preserved(key, $"{labelPrefix}{kv.Key}", multiline));
            values[key] = multiline ? kv.Value!.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) : JsonText(kv.Value);
        }
    }

    /// <summary>Writes preserved:&lt;prefix&gt;&lt;key&gt; values back into a JSON object (empty value removes the key).</summary>
    internal static void ApplyPreservedJson(JsonObject json, IReadOnlyDictionary<string, string> values, string prefix)
    {
        foreach (var kv in values)
        {
            if (!kv.Key.StartsWith("preserved:" + prefix, StringComparison.Ordinal)) continue;
            var path = kv.Key[("preserved:" + prefix).Length..];
            if (path.Length == 0 || path.Contains('.') || path.Contains('[')) continue;
            if (string.IsNullOrWhiteSpace(kv.Value)) { json.Remove(path); continue; }
            json[path] = ParseJsonValue(kv.Value.Trim(), json[path]);
        }
    }

    // ------------------------------------------------------------------ Xray URIs

    private static readonly HashSet<string> KnownQueryKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "encryption", "flow", "type", "security", "sni", "peer", "alpn", "fp", "pbk", "sid", "spx",
        "path", "host", "serviceName", "mode", "headerType", "seed", "extra", "allowInsecure", "insecure",
        "username", "user", "password", "pass", "udp", "headers", "fingerprint", "pcs", "pinnedPeerCertSha256", "vcn", "verifyPeerCertByName",
    };

    private static (Dictionary<string, string> Query, string UriPath, string Fragment) SplitLink(string raw, string scheme)
    {
        var rest = raw.Trim()[scheme.Length..];
        var fragment = "";
        var hash = rest.IndexOf('#');
        if (hash >= 0) { fragment = Uri.UnescapeDataString(rest[(hash + 1)..]); rest = rest[..hash]; }
        var query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var q = rest.IndexOf('?');
        if (q >= 0)
        {
            foreach (var pair in rest[(q + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = pair.IndexOf('=');
                var k = eq < 0 ? pair : pair[..eq];
                var v = eq < 0 ? "" : pair[(eq + 1)..];
                query[Uri.UnescapeDataString(k)] = Uri.UnescapeDataString(v);
            }
            rest = rest[..q];
        }
        var slash = rest.IndexOf('/');
        var uriPath = slash >= 0 ? rest[slash..] : "";
        return (query, uriPath, fragment);
    }

    private static DecodedProfile DecodeXrayUri(string raw, string protocol)
    {
        if (!ProfileParser.TryParseEndpoint(raw, out var ep, out var err) || ep == null)
            throw new ArgumentException(err);
        var (query, uriPath, _) = SplitLink(raw, protocol + "://");
        var fields = ManualProfile.Fields(protocol).ToList();
        var values = ManualProfile.FromEndpoint(ep);
        AddQueryPreserved(fields, values, query, uriPath);
        return new DecodedProfile
        {
            ProtocolId = protocol,
            Label = protocol == "vless" ? "VLESS" : "Trojan",
            Fields = fields,
            Values = values,
            OriginalRaw = raw,
        };
    }

    private static DecodedProfile DecodeProxyUri(string raw, string protocol)
    {
        if (!ProfileParser.TryParseEndpoint(raw, out var ep, out var err) || ep == null)
            throw new ArgumentException(err);
        var scheme = raw.Trim()[..(raw.Trim().IndexOf("://", StringComparison.Ordinal) + 3)];
        var (query, uriPath, _) = SplitLink(raw, scheme);
        var fields = ManualProfile.Fields(protocol).ToList();
        var values = ManualProfile.FromEndpoint(ep);
        AddQueryPreserved(fields, values, query, uriPath);
        return new DecodedProfile
        {
            ProtocolId = protocol,
            Label = protocol == "socks" ? "SOCKS5 proxy" : ep.Security == "tls" ? "HTTPS proxy" : "HTTP proxy",
            Fields = fields,
            Values = values,
            OriginalRaw = raw,
        };
    }

    private static void AddQueryPreserved(List<FieldSpec> fields, Dictionary<string, string> values,
        Dictionary<string, string> query, string uriPath)
    {
        foreach (var kv in query)
        {
            if (KnownQueryKeys.Contains(kv.Key)) continue;
            // header.<Name>=… is decoded into the editable headers field.
            if (kv.Key.StartsWith("header.", StringComparison.OrdinalIgnoreCase)) continue;
            var key = "preserved:query:" + kv.Key;
            fields.Add(Preserved(key, $"Query parameter \"{kv.Key}\""));
            values[key] = kv.Value;
        }
        if (uriPath.Length > 0)
        {
            fields.Add(Preserved("preserved:uriPath", "URI path"));
            values["preserved:uriPath"] = uriPath;
        }
    }

    private static string AppendPreservedQuery(string link, IReadOnlyDictionary<string, string> values)
    {
        var extra = new List<string>();
        foreach (var kv in values)
        {
            if (!kv.Key.StartsWith("preserved:query:", StringComparison.Ordinal)) continue;
            var name = kv.Key["preserved:query:".Length..];
            if (name.Length == 0) continue;
            extra.Add($"{Uri.EscapeDataString(name)}={Uri.EscapeDataString(kv.Value ?? "")}");
        }
        var uriPath = RawGet(values, "preserved:uriPath").Trim();
        if (uriPath.Length > 0 && !uriPath.StartsWith('/')) uriPath = "/" + uriPath;
        var hash = link.IndexOf('#');
        var head = hash >= 0 ? link[..hash] : link;
        var tail = hash >= 0 ? link[hash..] : "";
        if (uriPath.Length > 0 && !head.Contains('?')) head += uriPath;
        else if (uriPath.Length > 0)
        {
            var q = head.IndexOf('?');
            head = head[..q] + uriPath + head[q..];
        }
        if (extra.Count > 0)
            head += (head.Contains('?') ? "&" : "?") + string.Join("&", extra);
        return head + tail;
    }

    private static ManualResult RebuildXrayUri(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var built = ManualProfile.Build(d.ProtocolId, values);
        if (!built.Ok) return built;
        return new ManualResult { Raw = AppendPreservedQuery(built.Raw!, values) };
    }

    private static DecodedProfile DecodeVmess(string raw)
    {
        var rest = raw.Trim()["vmess://".Length..];
        if (rest.Split('#')[0].Contains('@'))
        {
            // vmess://uuid@host:port?... (standard URI form)
            if (!ProfileParser.TryParseEndpoint(raw, out var epUri, out var errUri) || epUri == null)
                throw new ArgumentException(errUri);
            var (query, uriPath, _) = SplitLink(raw, "vmess://");
            var uriFields = ManualProfile.Fields("vmess").ToList();
            var uriValues = ManualProfile.FromEndpoint(epUri);
            AddQueryPreserved(uriFields, uriValues, query, uriPath);
            return new DecodedProfile
            {
                ProtocolId = "vmess", Label = "VMess (URL form)", Fields = uriFields, Values = uriValues,
                OriginalRaw = raw, Form = "uri",
                Note = "URL-style vmess://uuid@host:port link; saving keeps this form.",
            };
        }
        if (!ProfileParser.TryParseEndpoint(raw, out var ep, out var err) || ep == null)
            throw new ArgumentException(err);
        var payload = rest.Split('#')[0].Trim();
        if (!ProfileParser.TryDecodeBase64(payload, out var jsonText) ||
            JsonNode.Parse(jsonText) is not JsonObject json)
            throw new ArgumentException("Invalid vmess link: payload is not valid base64 JSON.");
        var fields = ManualProfile.Fields("vmess").ToList();
        var values = ManualProfile.FromEndpoint(ep);
        var known = new HashSet<string>(StringComparer.Ordinal)
            { "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp", "extra", "mode", "pcs", "vcn", "pinnedPeerCertSha256", "verifyPeerCertByName" };
        // "v" (payload version) and the raw "type" are surfaced too: nothing is hidden.
        fields.Add(Preserved("preserved:vmess:v", "Payload version (v)"));
        values["preserved:vmess:v"] = JsonText(json["v"]);
        if (json["type"] != null && ep.Network != "xhttp")
        {
            fields.Add(Preserved("preserved:vmess:type", "Header type (type)"));
            values["preserved:vmess:type"] = JsonText(json["type"]);
        }
        AddPreservedJsonFields(fields, values, json, "vmess:", known);
        return new DecodedProfile
        {
            ProtocolId = "vmess", Label = "VMess", Fields = fields, Values = values,
            OriginalRaw = raw, BaseJson = json,
        };
    }

    private static ManualResult RebuildVmess(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        if (d.Form == "uri" || d.BaseJson == null)
        {
            // URL form rebuilds as a URL (never silently converted to base64 JSON),
            // unknown query parameters preserved.
            var host = Get(values, "host");
            if (host.Length == 0) return Fail("Address is required.", "host");
            if (!int.TryParse(Get(values, "port"), out var port) || port is < 1 or > 65535)
                return Fail("Port must be between 1 and 65535.", "port");
            if (Get(values, "id").Length == 0) return Fail("UUID is required.", "id");
            var q = new List<string>();
            void Add(string k, string v) { if (v.Length > 0) q.Add(k + "=" + Uri.EscapeDataString(v)); }
            Add("encryption", Get(values, "vmessSecurity") is { Length: > 0 } scyU ? scyU : "auto");
            if (Get(values, "alterId") is { Length: > 0 } aidU && aidU != "0") Add("aidU", aidU);
            Add("type", Get(values, "netUwork") is { Length: > 0 } netU ? ProfileParser.NormalizeNetwork(netU) : "tcp");
            Add("security", Get(values, "security").ToLowerInvariant() is { Length: > 0 } sec ? sec : "none");
            Add("sni", Get(values, "sni"));
            Add("alpn", Get(values, "alpn"));
            Add("fp", Get(values, "fingerprint"));
            Add("pbk", Get(values, "publicKey"));
            Add("sid", Get(values, "shortId"));
            Add("spx", Get(values, "spiderX"));
            Add("path", Get(values, "netUwork") == "grpc" ? Get(values, "serviceName") : Get(values, "path"));
            Add("host", Get(values, "hostHeader"));
            Add("serviceName", Get(values, "serviceName"));
            Add("mode", Get(values, "mode"));
            Add("headerType", Get(values, "headerType") is { Length: > 0 } ht && ht != "none" ? ht : "");
            Add("seed", Get(values, "seed"));
            Add("extra", Get(values, "extra"));
            if (Get(values, "allowInsecure").Equals("true", StringComparison.OrdinalIgnoreCase))
                Add("allowInsecure", "1");
            Add("pcs", Get(values, "pinnedPeerCertSha256"));
            Add("vcn", Get(values, "verifyPeerCertByName"));
            var hostText = host.Contains(':') && !host.StartsWith('[') ? "[" + host + "]" : host;
            var uriLink = $"vmess://{Uri.EscapeDataString(Get(values, "id"))}@{hostText}:{port}?" +
                       string.Join("&", q);
            if (Get(values, "name").Length > 0)
                uriLink += "#" + Uri.EscapeDataString(Get(values, "name"));
            return new ManualResult { Raw = AppendPreservedQuery(uriLink, values) };
        }
        var built = ManualProfile.Build("vmess", values);
        if (!built.Ok) return built;
        // Start from the original payload so unknown keys survive, overwrite known ones.
        var json = (JsonObject)d.BaseJson.DeepClone();
        // Keep the original JSON types (numeric port/aid/v stay numeric).
        JsonNode Typed(string key, string text) =>
            d.BaseJson![key]?.GetValueKind() == JsonValueKind.Number &&
            long.TryParse(text, out var num) ? JsonValue.Create(num) : text;
        json["v"] = Typed("v", Get(values, "preserved:vmess:v") is { Length: > 0 } ver ? ver : "2");
        json["ps"] = Get(values, "name");
        json["add"] = Get(values, "host");
        json["port"] = Typed("port", Get(values, "port"));
        json["id"] = Get(values, "id");
        json["aid"] = Typed("aid", Get(values, "alterId") is { Length: > 0 } aid ? aid : "0");
        if (Get(values, "allowInsecure").Equals("true", StringComparison.OrdinalIgnoreCase))
            json["allowInsecure"] = true;
        else json.Remove("allowInsecure");
        if (Get(values, "pinnedPeerCertSha256").Length > 0) json["pcs"] = Get(values, "pinnedPeerCertSha256");
        else json.Remove("pcs");
        if (Get(values, "verifyPeerCertByName").Length > 0) json["vcn"] = Get(values, "verifyPeerCertByName");
        else json.Remove("vcn");
        json["scy"] = Get(values, "vmessSecurity") is { Length: > 0 } scy ? scy : "auto";
        var network = Get(values, "network") is { Length: > 0 } net ? ProfileParser.NormalizeNetwork(net) : "tcp";
        json["net"] = network;
        json["host"] = Get(values, "hostHeader");
        json["path"] = network == "grpc" ? Get(values, "serviceName") : Get(values, "path");
        var security = Get(values, "security").ToLowerInvariant();
        json["tls"] = security is "tls" or "reality" ? security : "";
        json["sni"] = Get(values, "sni");
        json["alpn"] = Get(values, "alpn");
        json["fp"] = Get(values, "fingerprint");
        if (network == "xhttp")
        {
            json["type"] = Get(values, "mode");
            if (Get(values, "extra").Length > 0) json["extra"] = Get(values, "extra"); else json.Remove("extra");
        }
        else
        {
            json["type"] = values.TryGetValue("preserved:vmess:type", out var t) && t.Trim().Length > 0
                ? t.Trim() : Get(values, "headerType") is { Length: > 0 } ht ? ht : "none";
        }
        ApplyPreservedJson(json, values, "vmess:");
        var link = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json.ToJsonString())).TrimEnd('=');
        if (Get(values, "name").Length > 0) link += "#" + Uri.EscapeDataString(Get(values, "name"));
        return new ManualResult { Raw = link };
    }

    private static DecodedProfile DecodeShadowsocks(string raw)
    {
        // Plugins (obfs/v2ray-plugin) are preserved as query fields instead of rejected here;
        // the runtime validator still explains if this build cannot run them.
        var (query, uriPath, _) = SplitLink(raw, "ss://");
        var core = raw.Trim().Split('#')[0].Split('?')[0];
        if (!ProfileParser.TryParseEndpoint(core, out var ep, out var err) || ep == null)
            throw new ArgumentException(err);
        var fields = ManualProfile.Fields("shadowsocks").ToList();
        var values = ManualProfile.FromEndpoint(ep);
        var hash = raw.Trim().IndexOf('#');
        if (hash >= 0) values["name"] = Uri.UnescapeDataString(raw.Trim()[(hash + 1)..]);
        foreach (var kv in query)
        {
            var key = "preserved:query:" + kv.Key;
            fields.Add(Preserved(key, kv.Key.Equals("plugin", StringComparison.OrdinalIgnoreCase)
                ? "Plugin (plugin)" : $"Query parameter \"{kv.Key}\""));
            values[key] = kv.Value;
        }
        if (uriPath.Length > 0)
        {
            fields.Add(Preserved("preserved:uriPath", "URI path"));
            values["preserved:uriPath"] = uriPath;
        }
        return new DecodedProfile
        {
            ProtocolId = "shadowsocks", Label = "Shadowsocks", Fields = fields, Values = values, OriginalRaw = raw,
        };
    }

    private static ManualResult RebuildShadowsocks(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        // Method may be a non-listed cipher from the original link; keep it editable.
        var method = Get(values, "method").ToLowerInvariant();
        ManualResult built;
        if (ManualProfile.SsMethods.Contains(method))
        {
            built = ManualProfile.Build("shadowsocks", values);
            if (!built.Ok) return built;
        }
        else
        {
            var host = Get(values, "host");
            if (host.Length == 0 || !int.TryParse(Get(values, "port"), out var port) || port is < 1 or > 65535)
                return Fail("Address and a valid port are required.", "host");
            if (Get(values, "id").Length == 0) return Fail("Password is required.", "id");
            var ep = new XrayEndpoint
            {
                Protocol = "shadowsocks", Host = host, Port = port,
                Method = method, Id = RawGet(values, "id"), Name = Get(values, "name"),
            };
            built = new ManualResult { Raw = ProfileParser.FormatEndpoint(ep) };
        }
        return new ManualResult { Raw = AppendPreservedQuery(built.Raw!, values) };
    }

    // ------------------------------------------------------------------ WireGuard / AmneziaWG

    private static DecodedProfile DecodeWireGuard(string raw, string? fileName)
    {
        if (!WgConfig.TryParse(raw, out var cfg, out var err))
            throw new ArgumentException(err);
        var amnezia = AmneziaConfig.HasObfuscation(cfg);
        var protocol = amnezia ? "amneziawg" : "wireguard";
        var fields = ManualProfile.Fields(protocol).ToList();
        var values = ManualProfile.Defaults(protocol);
        var stem = string.IsNullOrEmpty(fileName) ? null : Path.GetFileNameWithoutExtension(fileName);
        values["name"] = cfg.Name ?? stem ?? "";
        values["privateKey"] = cfg.GetInterface("PrivateKey") ?? "";
        values["address"] = cfg.GetInterface("Address") ?? "";
        values["dns"] = cfg.GetInterface("DNS") ?? "";
        values["mtu"] = cfg.GetInterface("MTU") ?? "";
        var peer = cfg.Peers.FirstOrDefault() ?? new List<(string, string)>();
        values["publicKey"] = WgConfig.Get(peer, "PublicKey") ?? "";
        values["presharedKey"] = WgConfig.Get(peer, "PresharedKey") ?? "";
        values["allowedIps"] = WgConfig.Get(peer, "AllowedIPs") ?? "0.0.0.0/0";
        values["endpoint"] = WgConfig.Get(peer, "Endpoint") ?? "";
        values["keepalive"] = WgConfig.Get(peer, "PersistentKeepalive") ?? "";
        foreach (var k in WgConfig.AmneziaKeys)
            if (values.ContainsKey(k)) values[k] = cfg.GetInterface(k) ?? "";

        var knownInterface = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "PrivateKey", "Address", "DNS", "MTU" };
        foreach (var k in WgConfig.AmneziaKeys) knownInterface.Add(k);
        var knownPeer = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive" };
        AddWgPreserved(fields, values, cfg.Interface, "Interface", knownInterface);
        for (var i = 0; i < cfg.Peers.Count; i++)
            AddWgPreserved(fields, values, cfg.Peers[i], $"Peer{i + 1}",
                i == 0 ? knownPeer : new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        var comments = raw.Replace("\r", "").Split('\n')
            .Select(l => l.Trim())
            .Where(l => (l.StartsWith('#') || l.StartsWith(';')) &&
                        !l.TrimStart('#', ';').Trim().StartsWith("Name", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (comments.Count > 0)
        {
            fields.Add(Preserved("preserved:wg:comments", "Comments", multiline: true));
            values["preserved:wg:comments"] = string.Join("\n", comments);
        }
        return new DecodedProfile
        {
            ProtocolId = protocol,
            Label = amnezia ? "AmneziaWG" : "WireGuard",
            Fields = fields,
            Values = values,
            FileName = (values["name"].Length > 0 ? values["name"] : protocol) + ".conf",
            OriginalRaw = raw,
            Wg = cfg,
        };
    }

    private static void AddWgPreserved(List<FieldSpec> fields, Dictionary<string, string> values,
        List<(string Key, string Value)> section, string sectionName, HashSet<string> known)
    {
        var seen = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in section)
        {
            if (known.Contains(key) && !seen.ContainsKey(key)) { seen[key] = 1; continue; }
            var n = seen.TryGetValue(key, out var c) ? c + 1 : 1;
            seen[key] = n;
            var fieldKey = $"preserved:wg:{sectionName}:{key}" + (n > 1 ? $"#{n}" : "");
            if (values.ContainsKey(fieldKey)) continue;
            fields.Add(Preserved(fieldKey, $"[{sectionName}] {key}"));
            values[fieldKey] = value;
        }
    }

    private static ManualResult RebuildWireGuard(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var cfg = new WgConfig { Name = Get(values, "name") };
        // Start from the original sections (order + unknown keys), overwrite known ones.
        if (d.Wg != null)
        {
            cfg.Interface.AddRange(d.Wg.Interface);
            foreach (var p in d.Wg.Peers) cfg.Peers.Add(p.ToList());
        }
        if (cfg.Peers.Count == 0) cfg.Peers.Add(new List<(string, string)>());
        void SetInterface(string key, string value)
        {
            if (value.Length == 0) WgConfig.Remove(cfg.Interface, key);
            else WgConfig.Set(cfg.Interface, key, value);
        }
        void SetPeer(string key, string value)
        {
            if (value.Length == 0) WgConfig.Remove(cfg.Peers[0], key);
            else WgConfig.Set(cfg.Peers[0], key, value);
        }
        SetInterface("PrivateKey", Get(values, "privateKey"));
        SetInterface("Address", Get(values, "address"));
        SetInterface("DNS", Get(values, "dns"));
        SetInterface("MTU", Get(values, "mtu"));
        foreach (var k in WgConfig.AmneziaKeys)
            if (values.ContainsKey(k)) SetInterface(k, Get(values, k));
        SetPeer("PublicKey", Get(values, "publicKey"));
        SetPeer("PresharedKey", Get(values, "presharedKey"));
        SetPeer("AllowedIPs", Get(values, "allowedIps") is { Length: > 0 } a ? a : "0.0.0.0/0");
        SetPeer("Endpoint", Get(values, "endpoint"));
        SetPeer("PersistentKeepalive", Get(values, "keepalive"));
        // Preserved keys: edited values win, cleared values remove the line.
        foreach (var kv in values)
        {
            if (!kv.Key.StartsWith("preserved:wg:", StringComparison.Ordinal) ||
                kv.Key == "preserved:wg:comments") continue;
            var rest = kv.Key["preserved:wg:".Length..];
            var colon = rest.IndexOf(':');
            if (colon < 0) continue;
            var sectionName = rest[..colon];
            var key = rest[(colon + 1)..].Split('#')[0];
            List<(string Key, string Value)>? section =
                sectionName == "Interface" ? cfg.Interface :
                sectionName.StartsWith("Peer") && int.TryParse(sectionName[4..], out var idx) &&
                idx >= 1 && idx <= cfg.Peers.Count ? cfg.Peers[idx - 1] : null;
            if (section == null) continue;
            if (string.IsNullOrWhiteSpace(kv.Value)) WgConfig.Remove(section, key);
            else WgConfig.Set(section, key, kv.Value.Trim());
        }
        var sb = new StringBuilder();
        if (cfg.Name is { Length: > 0 } name) sb.AppendLine("# Name = " + name);
        var comments = RawGet(values, "preserved:wg:comments").Trim();
        if (comments.Length > 0) sb.AppendLine(comments);
        sb.Append(cfg.Serialize());
        var raw = sb.ToString();
        return new ManualResult
        {
            Raw = raw,
            FileName = (Get(values, "name") is { Length: > 0 } n ? n : d.ProtocolId) + ".conf",
        };
    }

    // ------------------------------------------------------------------ TIREXNET DNS / DNS Changer

    private static DecodedProfile DecodeTirexNetDns(string raw)
    {
        if (!TirexNetDnsProfile.TryDecode(raw, out var config, out var err) || config == null)
            throw new ArgumentException(err);
        var json = WrapperJson(TirexNetDnsProfile.Normalize(raw), "tirexnet://");
        var fields = ManualProfile.Fields("tirexnetdns").ToList();
        var values = ManualProfile.Defaults("tirexnetdns");
        values["name"] = config.Name;
        values["domain"] = config.Domain;
        values["pubkey"] = Convert.ToBase64String(config.Pubkey).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        values["token"] = config.Token;
        values["resolvers"] = string.Join("\n", config.Resolvers);
        values["queryTypes"] = string.Join(", ", config.QueryTypes);
        values["mtu"] = config.Mtu.ToString();
        values["dnsTcp"] = config.DnsTcp;
        values["mode"] = config.Mode;
        values["v"] = config.Version.ToString();
        values["tag"] = JsonText(json["tag"]) is { Length: > 0 } t ? t : "tirexnet";
        values["quota"] = config.Quota.ToString();
        values["expiry"] = config.Expiry.ToString();
        var known = new HashSet<string>(StringComparer.Ordinal)
            { "v", "tag", "name", "domain", "pubkey", "token", "resolvers", "query_types", "mtu", "dns_tcp", "mode", "quota", "expiry" };
        AddPreservedJsonFields(fields, values, json, "tirexnetdns:", known);
        return new DecodedProfile
        {
            ProtocolId = "tirexnetdns", Label = "TIREXNET DNS", Fields = fields, Values = values,
            OriginalRaw = raw, BaseJson = json,
            Note = "tirexnet:// DNS config (not a tirexnet://share/ link).",
        };
    }

    private static DecodedProfile DecodeDnsChanger(string raw)
    {
        if (!DnsChangerProfile.TryDecode(raw, out var data, out var err) || data == null)
            throw new ArgumentException(err);
        var json = WrapperJson(raw, DnsChangerProfile.Scheme);
        var fields = ManualProfile.Fields("dnschanger").ToList();
        var values = ManualProfile.Defaults("dnschanger");
        values["name"] = data.Name;
        values["ipv4Primary"] = data.Ipv4Primary;
        values["ipv4Secondary"] = data.Ipv4Secondary;
        values["ipv6Primary"] = data.Ipv6Primary;
        values["ipv6Secondary"] = data.Ipv6Secondary;
        values["version"] = JsonText(json["version"]) is { Length: > 0 } v ? v : "1";
        var known = new HashSet<string>(StringComparer.Ordinal)
            { "version", "name", "ipv4_primary", "ipv4_secondary", "ipv6_primary", "ipv6_secondary" };
        AddPreservedJsonFields(fields, values, json, "dnschanger:", known);
        return new DecodedProfile
        {
            ProtocolId = "dnschanger", Label = "DNS Changer", Fields = fields, Values = values,
            OriginalRaw = raw, BaseJson = json,
        };
    }

    // ------------------------------------------------------------------ tirexnet://share/

    private static DecodedProfile DecodeShare(string raw)
    {
        var payload = TirexShare.Decode(raw); // ShareException carries the readable reason
        // A protected share must not be opened in the decoder: that would
        // show/edit the very config the sender locked. Import it instead;
        // it then connects normally but stays hidden. (Creating a protected
        // link is still possible: decode a normal link, set Protected=true.)
        if (payload.Protected)
            throw new ArgumentException("This is a protected share: the sender locked it, so its configuration cannot be viewed or edited. Import the link to use it.");
        var fields = new List<FieldSpec>
        {
            new() { Key = "name", Label = "Profile name", Required = true },
            new() { Key = "engine", Label = "Engine (Android ConfigEngine)" },
            new() { Key = "innerRaw", Label = "Inner configuration", Kind = FieldKind.Multiline, Required = true,
                Hint = "The wrapped config itself; decode it separately to edit its fields" },
            new() { Key = "protected", Label = "Protected share — recipient cannot view or edit the config", Kind = FieldKind.Choice,
                Choices = new[] { "false", "true" }, Default = "false" },
            new() { Key = "origin", Label = "Origin", Advanced = true },
            new() { Key = "country", Label = "Country code", Advanced = true },
            new() { Key = "dnsResolvers", Label = "DNS resolvers (one per line)", Kind = FieldKind.Multiline, Advanced = true },
            new() { Key = "selectedResolver", Label = "Selected resolver", Advanced = true },
            new() { Key = "customSettings", Label = "Custom settings (key=value per line)", Kind = FieldKind.Multiline, Advanced = true },
            new() { Key = "createdAt", Label = "Created at (unix ms)", Kind = FieldKind.Number, Advanced = true },
            new() { Key = "schemaVersion", Label = "Schema version (v)", Kind = FieldKind.Number, Advanced = true, Default = "1" },
        };
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["name"] = payload.Name,
            ["engine"] = payload.Engine,
            ["innerRaw"] = payload.Raw,
            ["protected"] = payload.Protected ? "true" : "false",
            ["origin"] = payload.Origin,
            ["country"] = payload.Country,
            ["dnsResolvers"] = string.Join("\n", payload.DnsResolvers),
            ["selectedResolver"] = payload.SelectedResolver,
            ["customSettings"] = string.Join("\n", payload.CustomSettings.Select(kv => kv.Key + "=" + kv.Value)),
            ["createdAt"] = payload.CreatedAt.ToString(),
            ["schemaVersion"] = payload.SchemaVersion.ToString(),
        };
        foreach (var kv in payload.Extra)
        {
            var key = "preserved:share:" + kv.Key;
            fields.Add(Preserved(key, kv.Key));
            values[key] = kv.Value;
        }
        return new DecodedProfile
        {
            ProtocolId = "tirexnet-share", Label = "TIREXNET share link", Fields = fields, Values = values,
            OriginalRaw = raw,
            Note = "Share link: it wraps another profile. It is separate from a tirexnet:// DNS config.",
        };
    }

    private static ManualResult RebuildShare(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var inner = RawGet(values, "innerRaw").Trim();
        if (inner.Length == 0) return Fail("The inner configuration is empty.", "innerRaw");
        if (inner.Contains("tirexnet://share/", StringComparison.OrdinalIgnoreCase))
            return Fail("A share link cannot contain another share link.", "innerRaw");
        var custom = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in RawGet(values, "customSettings").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = line.IndexOf('=');
            if (eq > 0) custom[line[..eq].Trim()] = line[(eq + 1)..];
        }
        var extra = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var kv in values)
            if (kv.Key.StartsWith("preserved:share:", StringComparison.Ordinal) && kv.Value.Trim().Length > 0)
                extra[kv.Key["preserved:share:".Length..]] = kv.Value.Trim();
        try
        {
            var link = TirexShare.Encode(new TirexShare.Payload
            {
                Name = Get(values, "name") is { Length: > 0 } n ? n : "Imported profile",
                Engine = Get(values, "engine") is { Length: > 0 } e ? e : "UNKNOWN",
                Raw = inner,
                Origin = Get(values, "origin") is { Length: > 0 } o ? o : "IMPORTED_TIREXNET",
                DnsResolvers = RawGet(values, "dnsResolvers")
                    .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(),
                SelectedResolver = Get(values, "selectedResolver"),
                CustomSettings = custom,
                Country = Get(values, "country"),
                CreatedAt = long.TryParse(Get(values, "createdAt"), out var ts) ? ts : 0,
                Protected = Get(values, "protected").Equals("true", StringComparison.OrdinalIgnoreCase),
                Extra = extra,
            });
            return new ManualResult { Raw = link };
        }
        catch (ShareException ex) { return Fail(ex.Message); }
    }

    // ------------------------------------------------------------------ Soar

    private static DecodedProfile DecodeSoar(string raw)
    {
        if (!SoarProfile.TryDecode(raw, out var data, out var err) || data == null)
            throw new ArgumentException(err);
        var fields = new List<FieldSpec>
        {
            new() { Key = "name", Label = "Profile name" },
            new() { Key = "domain", Label = "Tunnel domain", Required = true },
            new() { Key = "publicKey", Label = "Soar Ed25519 public key", Kind = FieldKind.Secret, Required = true },
            new() { Key = "resolvers", Label = "DNS resolvers (one per line)", Kind = FieldKind.Multiline, Required = true },
            new() { Key = "country", Label = "Discovery country", Advanced = true },
            new() { Key = "encryptionMethod", Label = "Encryption method", Advanced = true },
            new() { Key = "encryptionKey", Label = "Encryption key", Kind = FieldKind.Secret, Advanced = true },
            new() { Key = "form", Label = "Link form", Kind = FieldKind.Choice, Choices = new[] { "json", "url" }, Advanced = true },
        };
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["name"] = data.Name,
            ["domain"] = data.Domain,
            ["publicKey"] = data.PublicKey,
            ["resolvers"] = string.Join("\n", data.Resolvers),
            ["country"] = data.Country,
            ["form"] = data.JsonForm ? "json" : "url",
            ["encryptionMethod"] = "",
            ["encryptionKey"] = "",
        };
        if (data.JsonForm && WhiteDnsProfile.TryDecode(raw, out var wdSoar, out _) && wdSoar != null)
        {
            values["encryptionMethod"] = wdSoar.EncryptionMethod?.ToString() ?? "";
            values["encryptionKey"] = wdSoar.EncryptionKey;
        }
        foreach (var kv in data.Settings)
        {
            var key = "preserved:soar-setting:" + kv.Key;
            fields.Add(Preserved(key, $"Soar setting \"{kv.Key}\""));
            values[key] = kv.Value;
        }
        var json = SoarProfile.TryDecodeJsonObject(raw);
        if (json != null)
        {
            // Every other leaf of the JSON document stays visible and editable.
            var mapped = new HashSet<string>(StringComparer.Ordinal)
            {
                "profile.name", "profile.country", "profile.server.domain", "profile.server.public_key",
                "profile.resolvers",
            };
            foreach (var (path, node) in FlattenJson(json))
            {
                if (mapped.Contains(path)) continue;
                // soarSettings leaves already shown as named settings above.
                if (path.StartsWith("profile.soarSettings.", StringComparison.Ordinal) &&
                    data.Settings.ContainsKey(path["profile.soarSettings.".Length..])) continue;
                var key = "preserved:soar-json:" + path;
                fields.Add(Preserved(key, path));
                values[key] = JsonText(node);
            }
        }
        else
        {
            var body = raw.Trim()[SoarProfile.Scheme.Length..];
            var query = body.Split('#')[0].Contains('?') ? body.Split('#')[0].Split('?', 2)[1] : "";
            foreach (var pair in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = pair.IndexOf('=');
                if (eq <= 0) continue;
                var name = pair[..eq].ToLowerInvariant();
                if (name is "pk" or "resolvers" or "country") continue;
                var key = "preserved:soar-query:" + name;
                fields.Add(Preserved(key, $"Query parameter \"{name}\""));
                values[key] = Uri.UnescapeDataString(pair[(eq + 1)..]);
            }
        }
        return new DecodedProfile
        {
            ProtocolId = "soar", Label = "Soar", Fields = fields, Values = values,
            OriginalRaw = raw, BaseJson = json,
        };
    }

    private static ManualResult RebuildSoar(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var resolvers = RawGet(values, "resolvers")
            .Split(new[] { '\n', '\r', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        if (Get(values, "form") == "json" && d.BaseJson != null)
        {
            var root = (JsonObject)d.BaseJson.DeepClone();
            var profile = root["profile"] as JsonObject ?? new JsonObject();
            root["profile"] = profile;
            var server = profile["server"] as JsonObject ?? new JsonObject();
            profile["server"] = server;
            profile["name"] = Get(values, "name");
            if (Get(values, "country").Length > 0) profile["country"] = Get(values, "country").ToUpperInvariant();
            else profile.Remove("country");
            server["domain"] = Get(values, "domain");
            server["public_key"] = Get(values, "publicKey");
            profile["resolvers"] = new JsonArray(resolvers.Select(r => (JsonNode)r).ToArray());
            var settings = profile["soarSettings"] as JsonObject ?? new JsonObject();
            foreach (var kv in values)
            {
                if (!kv.Key.StartsWith("preserved:soar-setting:", StringComparison.Ordinal)) continue;
                var name = kv.Key["preserved:soar-setting:".Length..];
                if (string.IsNullOrWhiteSpace(kv.Value)) settings.Remove(name);
                else settings[name] = ParseJsonValue(kv.Value.Trim(), settings[name]);
            }
            if (settings.Count > 0) profile["soarSettings"] = settings; else profile.Remove("soarSettings");
            if (Get(values, "encryptionMethod").Length > 0 || RawGet(values, "encryptionKey").Length > 0)
            {
                var enc = profile["encryption"] as JsonObject ?? new JsonObject();
                if (int.TryParse(Get(values, "encryptionMethod"), out var encMethod))
                    enc["method"] = encMethod;
                if (RawGet(values, "encryptionKey").Length > 0)
                    enc["key"] = RawGet(values, "encryptionKey");
                profile["encryption"] = enc;
            }
            foreach (var kv in values)
            {
                if (!kv.Key.StartsWith("preserved:soar-json:", StringComparison.Ordinal)) continue;
                var path = kv.Key["preserved:soar-json:".Length..];
                if (d.OriginalValues.TryGetValue(kv.Key, out var original) && original == kv.Value) continue;
                SetJsonPath(root, path, kv.Value);
            }
            var link = SoarProfile.EncodeJson(root);
            return SoarProfile.TryDecode(link, out _, out var err)
                ? new ManualResult { Raw = link } : Fail(err);
        }
        var query = new List<string>
        {
            "pk=" + Uri.EscapeDataString(Get(values, "publicKey")),
            "resolvers=" + Uri.EscapeDataString(string.Join(",", resolvers)),
        };
        if (Get(values, "country").Length > 0)
            query.Add("country=" + Uri.EscapeDataString(Get(values, "country").ToUpperInvariant()));
        foreach (var kv in values)
            if (kv.Key.StartsWith("preserved:soar-query:", StringComparison.Ordinal))
                query.Add(Uri.EscapeDataString(kv.Key["preserved:soar-query:".Length..]) + "=" +
                          Uri.EscapeDataString(kv.Value ?? ""));
        var url = SoarProfile.Scheme + Get(values, "domain") + "?" + string.Join("&", query);
        if (Get(values, "name").Length > 0) url += "#" + Uri.EscapeDataString(Get(values, "name"));
        return SoarProfile.TryDecode(url, out _, out var urlErr)
            ? new ManualResult { Raw = url } : Fail(urlErr);
    }

    // ------------------------------------------------------------------ generic JSON paths

    internal static IEnumerable<(string Path, JsonNode? Node)> FlattenJson(JsonNode? node, string prefix = "")
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var kv in obj)
                    foreach (var leaf in FlattenJson(kv.Value, prefix.Length == 0 ? kv.Key : prefix + "." + kv.Key))
                        yield return leaf;
                break;
            case JsonArray arr when arr.Any(x => x is JsonObject or JsonArray):
                for (var i = 0; i < arr.Count; i++)
                    foreach (var leaf in FlattenJson(arr[i], $"{prefix}[{i}]"))
                        yield return leaf;
                break;
            default:
                if (prefix.Length > 0) yield return (prefix, node);
                break;
        }
    }

    internal static void SetJsonPath(JsonObject root, string path, string text)
    {
        var segments = new List<object>();
        foreach (var part in path.Split('.'))
        {
            var bracket = part.IndexOf('[');
            if (bracket < 0) { segments.Add(part); continue; }
            if (bracket > 0) segments.Add(part[..bracket]);
            var rest = part[bracket..];
            foreach (var indexText in rest.Split(new[] { '[', ']' }, StringSplitOptions.RemoveEmptyEntries))
                if (int.TryParse(indexText, out var index)) segments.Add(index);
        }
        JsonNode? current = root;
        for (var i = 0; i < segments.Count - 1; i++)
        {
            current = segments[i] switch
            {
                string key when current is JsonObject obj => obj[key] ??= new JsonObject(),
                int index when current is JsonArray arr && index < arr.Count => arr[index],
                _ => null,
            };
            if (current == null) return;
        }
        var last = segments[^1];
        if (string.IsNullOrWhiteSpace(text))
        {
            if (last is string removeKey && current is JsonObject removeObj) removeObj.Remove(removeKey);
            return;
        }
        switch (last)
        {
            case string key when current is JsonObject obj:
                obj[key] = ParseJsonValue(text.Trim(), obj[key]);
                break;
            case int index when current is JsonArray arr && index < arr.Count:
                arr[index] = ParseJsonValue(text.Trim(), arr[index]);
                break;
        }
    }
}
