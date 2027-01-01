using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

public sealed class ParseResult
{
    public List<Profile> Profiles { get; } = new();
    public List<string> Errors { get; } = new();
}

public static class ProfileParser
{
    private static readonly string[] UriSchemes = { "vless://", "vmess://", "trojan://", "ss://", "socks5h://", "socks5://", "socks://", "http://", "https://", "masterdns://", "cottendns://", "stormdns://", "tirexnet://", "dnschanger://", "thefeed://", "soar://", "snispoof://", "mhrv-rs://", "slipnet://", "slipnet-enc://", "slipnet-bundle-enc://" };

    /// <summary>Parses pasted text, a subscription body (plain or base64), an Xray JSON document or a WireGuard .conf.</summary>
    public static ParseResult ParseText(string? text, string? fileName = null)
    {
        var result = new ParseResult();
        if (string.IsNullOrWhiteSpace(text))
        {
            result.Errors.Add("Nothing to import: the input is empty.");
            return result;
        }
        text = text.Trim().TrimStart('﻿');
        var stem = string.IsNullOrEmpty(fileName) ? null : Path.GetFileNameWithoutExtension(fileName);

        if (text.Contains("tirexnet://share/", StringComparison.OrdinalIgnoreCase))
        {
            ParseTirexShares(text, result);
            if (result.Profiles.Count > 0 || result.Errors.Count > 0) return result;
        }

        // TIREXNET DNS configs pasted from chat apps are often wrapped across
        // lines or embedded in surrounding text. Extract every tirexnet://
        // DNS link (payload may contain whitespace from wrapping) first.
        if (text.Contains("tirexnet://", StringComparison.OrdinalIgnoreCase)
            && !text.Contains("tirexnet://share/", StringComparison.OrdinalIgnoreCase)
            && !text.Contains("tirexnet://feed/", StringComparison.OrdinalIgnoreCase))
        {
            var matches = System.Text.RegularExpressions.Regex.Matches(text,
                @"tirexnet://[A-Za-z0-9\-_+/=%\s\u200b-\u200f\u202a-\u202e\u2066-\u2069]{20,}(?:#[^\s<>""'`]*)?",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (matches.Count > 0)
            {
                var rest = text;
                foreach (System.Text.RegularExpressions.Match m in matches)
                {
                    // The greedy match may swallow the first word of the next
                    // line; trim trailing whitespace-separated tokens until
                    // the config decodes.
                    var candidate = m.Value;
                    Profile? dns = null;
                    var dnsErr = "";
                    while (candidate.Length > 0)
                    {
                        if (TirexNetDnsProfile.TryCreate(candidate, out dns, out dnsErr)) break;
                        var cut = candidate.TrimEnd();
                        var sp = cut.LastIndexOfAny(new[] { ' ', '\t', '\r', '\n' });
                        if (sp < 0) { candidate = ""; break; }
                        candidate = cut[..sp];
                    }
                    if (dns != null) result.Profiles.Add(dns);
                    else result.Errors.Add(dnsErr);
                    rest = rest.Replace(dns != null && candidate.Length > 0 ? candidate : m.Value, "\n");
                }
                var restLines = SplitLines(rest).Where(HasKnownScheme).ToList();
                foreach (var line in restLines)
                {
                    if (TryParseUri(line, out var up, out var upErr)) result.Profiles.Add(up!);
                    else result.Errors.Add(upErr);
                }
                if (result.Profiles.Count > 0) { result.Errors.Clear(); return result; }
                return result;
            }
        }

        if (WgConfig.LooksLikeWireGuard(text))
        {
            if (TryParseWireGuard(text, stem, out var wg, out var err)) result.Profiles.Add(wg!);
            else result.Errors.Add(err);
            return result;
        }

        if (OpenVpnConfig.LooksLikeOpenVpn(text))
        {
            if (TryParseOpenVpn(text, stem, out var ovpn, out var err)) result.Profiles.Add(ovpn!);
            else result.Errors.Add(err);
            return result;
        }

        if (text.StartsWith('{') || text.StartsWith('['))
        {
            ParseJsonText(text, stem, result);
            return result;
        }

        var lines = SplitLines(text);
        if (lines.Any(SlipNetProfile.LooksLikeSlipNet))
        {
            foreach (var line in lines)
            {
                if (SlipNetProfile.LooksLikeSlipNet(line))
                {
                    if (TryParseSlipNet(line, out var sn, out var snErr)) result.Profiles.Add(sn!);
                    else result.Errors.Add(snErr);
                }
                else if (HasKnownScheme(line))
                {
                    if (TryParseUri(line, out var up, out var upErr)) result.Profiles.Add(up!);
                    else result.Errors.Add(upErr);
                }
                else result.Errors.Add(UnrecognizedMessage(line));
            }
            return result;
        }
        if (lines.Count == 1 && !HasKnownScheme(lines[0]))
        {
            // Possibly a base64 subscription body.
            if (TryDecodeBase64(lines[0], out var decoded) && !string.IsNullOrWhiteSpace(decoded))
            {
                var inner = SplitLines(decoded);
                if (inner.Any(HasKnownScheme)) lines = inner;
            }
        }

        foreach (var line in lines)
        {
            if (!HasKnownScheme(line))
            {
                result.Errors.Add(UnrecognizedMessage(line));
                continue;
            }
            if (TryParseUri(line, out var profile, out var error)) result.Profiles.Add(profile!);
            else result.Errors.Add(error);
        }
        if (result.Profiles.Count == 0 && result.Errors.Count == 0)
            result.Errors.Add("No supported profile found. Supported: vless://, vmess://, trojan://, ss://, socks://, socks5://, http://, https:// (proxy), slipnet://, soar://, masterdns://, stormdns://, cottendns://, mhrv-rs://, snispoof://, dnschanger://, tirexnet:// (TIREXNET DNS), thefeed:// (Telegram / TheFeed), tirexnet://share/v1/…, Xray JSON, WireGuard/AmneziaWG .conf and OpenVPN .ovpn.");
        return result;
    }

    /// <summary>Opens tirexnet://share/v1/… links (alone or among other lines), then imports the embedded configuration through the normal parser.</summary>
    private static void ParseTirexShares(string text, ParseResult result)
    {
        var links = new List<string>();
        var rest = new List<string>();
        foreach (var line in SplitLines(text))
        {
            var found = System.Text.RegularExpressions.Regex.Matches(line, @"tirexnet://share/[^\s<>""']+", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (found.Count == 0) rest.Add(line);
            else foreach (System.Text.RegularExpressions.Match m in found) links.Add(m.Value);
        }
        foreach (var link in links)
        {
            TirexShare.Payload payload;
            try { payload = TirexShare.Decode(link); }
            catch (ShareException ex) { result.Errors.Add(ex.Message); continue; }

            if (payload.Raw.Contains("tirexnet://share/", StringComparison.OrdinalIgnoreCase))
            {
                result.Errors.Add("A share link cannot contain another share link.");
                continue;
            }
            // The opened configuration is secret material: from now on it is masked in every log line.
            Redactor.AddSecret(link);
            Redactor.AddSecret(payload.Raw);
            var inner = ParseText(payload.Raw);
            if (inner.Profiles.Count == 0)
            {
                var why = inner.Errors.FirstOrDefault() ?? "unsupported content";
                result.Errors.Add($"The shared \"{payload.Name}\" profile ({payload.Engine}) cannot be imported: {why}");
                continue;
            }
            foreach (var p in inner.Profiles)
            {
                if (inner.Profiles.Count == 1 || string.IsNullOrWhiteSpace(p.Name)) p.Name = payload.Name;
                p.AndroidEngine = payload.Engine;
                p.DnsResolvers = payload.DnsResolvers.ToList();
                p.SelectedResolver = payload.SelectedResolver;
                p.Country = payload.Country;
                p.Origin = payload.Origin;
                p.CustomSettings = new Dictionary<string, string>(payload.CustomSettings);
                // Only a share whose sender enabled Protected share locks
                // the recipient's copy (no view/edit/copy/re-share). Every
                // config the user imports themselves stays fully editable.
                p.Protected = payload.Protected;
                result.Profiles.Add(p);
            }
            foreach (var e in inner.Errors) result.Errors.Add(e);
        }
        if (rest.Count > 0 && links.Count > 0)
            foreach (var r in rest.Where(HasKnownScheme)) { if (TryParseUri(r, out var up, out var err)) result.Profiles.Add(up!); else result.Errors.Add(err); }
    }

    private static List<string> SplitLines(string text) =>
        text.Replace("\r", "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();

    private static bool HasKnownScheme(string line) =>
        UriSchemes.Any(s => line.StartsWith(s, StringComparison.OrdinalIgnoreCase));

    private static string UnrecognizedMessage(string line) =>
        AndroidOnlyLinks.TryIdentify(line, out _, out var msg) ? msg : $"Unsupported or unrecognized entry: {Truncate(line, 40)}";

    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n] + "…";

    // ---------------------------------------------------------------- URIs

    public static bool TryParseUri(string uri, out Profile? profile, out string error)
    {
        profile = null;
        // Patterniha (SNISPF relay + Xray) and MHRV have Windows runtimes; a payload that does not decode falls through to the Android-only notice below.
        if (SniSpoofProfile.IsScheme(uri) && SniSpoofProfile.TryCreate(uri, out profile, out _)) { error = ""; return true; }
        if (MhrvProfile.IsScheme(uri) && MhrvProfile.TryCreate(uri, out profile, out _)) { error = ""; return true; }
        profile = null;
        // Android-only schemes must not be imported as another type (see AndroidOnlyLinks + tests).
        if (AndroidOnlyLinks.TryIdentify(uri, out _, out var androidOnlyMsg))
        {
            error = androidOnlyMsg;
            return false;
        }
        if (TheFeedProfile.IsScheme(uri))
            return TheFeedProfile.TryCreate(uri, out profile, out error);
        if (TirexNetDnsProfile.IsScheme(uri))
            return TirexNetDnsProfile.TryCreate(uri, out profile, out error);
        if (DnsChangerProfile.IsScheme(uri))
            return DnsChangerProfile.TryCreate(uri, out profile, out error);
        if (SoarProfile.IsScheme(uri))
        {
            // soar:// runs on the SlipNet Soar transport: convert to the v30 record.
            if (!SoarProfile.TryConvertToSlipNet(uri, out var slip, out error)) return false;
            return TryParseSlipNet(slip, out profile, out error);
        }
        if (SlipNetProfile.LooksLikeSlipNet(uri))
            return TryParseSlipNet(uri, out profile, out error);
        if (DnsTunnelProfile.IsDnsScheme(uri))
            return DnsTunnelProfile.TryCreate(uri, out profile, out error);
        if (!TryParseEndpoint(uri, out var ep, out error) || ep == null) return false;
        profile = new Profile
        {
            Name = string.IsNullOrWhiteSpace(ep.Name) ? $"{ep.Protocol.ToUpperInvariant()} {ep.Host}" : ep.Name.Trim(),
            Engine = EngineKind.Xray,
            Protocol = ep.Protocol,
            Server = ep.Host,
            Port = ep.Port,
            Raw = uri.Trim(),
        };
        return true;
    }


    /// <summary>Rebuilds a share link from decoded endpoint fields (used by the field editor UI).</summary>
    public static string FormatEndpoint(XrayEndpoint ep)
    {
        if (ep == null) throw new ArgumentNullException(nameof(ep));
        var proto = (ep.Protocol ?? "").ToLowerInvariant();
        var name = Uri.EscapeDataString(ep.Name ?? "");
        var hostText = (ep.Host ?? "").Contains(':') && !(ep.Host ?? "").StartsWith('[') ? "[" + ep.Host + "]" : ep.Host ?? "";   // IPv6 literals need brackets
        if (proto == "vmess")
        {
            var obj = new System.Text.Json.Nodes.JsonObject
            {
                ["v"] = "2",
                ["ps"] = ep.Name ?? "",
                ["add"] = ep.Host ?? "",
                ["port"] = ep.Port.ToString(),
                ["id"] = ep.Id ?? "",
                ["aid"] = ep.AlterId.ToString(),
                ["scy"] = string.IsNullOrEmpty(ep.VmessSecurity) ? "auto" : ep.VmessSecurity,
                ["net"] = string.IsNullOrEmpty(ep.Network) ? "tcp" : ep.Network,
                ["type"] = string.IsNullOrEmpty(ep.HeaderType) ? "none" : ep.HeaderType,
                ["host"] = ep.HostHeader ?? "",
                ["path"] = ep.Path ?? "",
                ["tls"] = ep.Security is "tls" or "reality" ? ep.Security : "",
                ["sni"] = ep.Sni ?? "",
                ["alpn"] = ep.Alpn ?? "",
                ["fp"] = ep.Fingerprint ?? "",
            };
            if (ep.AllowInsecure) obj["allowInsecure"] = true;
            if (!string.IsNullOrEmpty(ep.PinnedPeerCertSha256)) obj["pcs"] = ep.PinnedPeerCertSha256;
            if (!string.IsNullOrEmpty(ep.VerifyPeerCertByName)) obj["vcn"] = ep.VerifyPeerCertByName;
            if (ep.Network == "grpc") obj["path"] = ep.ServiceName ?? ep.Path;
            if (ep.Network == "xhttp" && !string.IsNullOrEmpty(ep.Mode)) obj["type"] = ep.Mode;
            if (!string.IsNullOrEmpty(ep.Extra)) obj["extra"] = ep.Extra;
            var json = obj.ToJsonString(new System.Text.Json.JsonSerializerOptions { TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver() });
            var b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json)).TrimEnd('=');
            return "vmess://" + b64 + (string.IsNullOrEmpty(name) ? "" : "#" + name);
        }
        if (proto == "ss" || proto == "shadowsocks")
        {
            var userInfo = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{ep.Method}:{ep.Id}")).TrimEnd('=');
            var core = $"ss://{userInfo}@{hostText}:{ep.Port}";
            return string.IsNullOrEmpty(name) ? core : core + "#" + name;
        }
        if (proto is "socks" or "http")
        {
            // socks keeps its original scheme (socks/socks5/socks5h); an HTTP proxy
            // with TLS is written as https://, plain as http://.
            var scheme = proto == "socks"
                ? (ep.Scheme is "socks" or "socks5" or "socks5h" ? ep.Scheme : "socks5")
                : (ep.Security == "tls" ? "https" : "http");
            var pq = new List<string>();
            void PAdd(string k, string? v) { if (!string.IsNullOrEmpty(v)) pq.Add($"{k}={Uri.EscapeDataString(v)}"); }
            if (proto == "socks" && ep.Security == "tls") PAdd("security", "tls");
            if (ep.Security == "tls")
            {
                PAdd("sni", ep.Sni);
                PAdd("alpn", ep.Alpn);
                PAdd("fp", ep.Fingerprint);
                if (ep.AllowInsecure) PAdd("allowInsecure", "1");
                PAdd("pcs", ep.PinnedPeerCertSha256);
                PAdd("vcn", ep.VerifyPeerCertByName);
            }
            if (proto == "socks" && ep.Udp) PAdd("udp", "1");
            if (proto == "http")
            {
                PAdd("host", ep.HostHeader);
                foreach (var line in (ep.Headers ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var colon = line.IndexOf(':');
                    if (colon > 0) PAdd("header." + line[..colon].Trim(), line[(colon + 1)..].Trim());
                }
            }
            var userInfo = "";
            if (!string.IsNullOrEmpty(ep.Id) || !string.IsNullOrEmpty(ep.Password))
            {
                userInfo = Uri.EscapeDataString(ep.Id ?? "");
                if (!string.IsNullOrEmpty(ep.Password)) userInfo += ":" + Uri.EscapeDataString(ep.Password);
                userInfo += "@";
            }
            var pQuery = pq.Count > 0 ? "?" + string.Join("&", pq) : "";
            var pLink = $"{scheme}://{userInfo}{hostText}:{ep.Port}{pQuery}";
            return string.IsNullOrEmpty(name) ? pLink : pLink + "#" + name;
        }
        // vless / trojan
        var q = new List<string>();
        void Add(string k, string? v) { if (!string.IsNullOrEmpty(v)) q.Add($"{k}={Uri.EscapeDataString(v)}"); }
        if (proto == "vless")
        {
            Add("encryption", string.IsNullOrEmpty(ep.Encryption) ? "none" : ep.Encryption);
            Add("flow", ep.Flow);
        }
        Add("type", string.IsNullOrEmpty(ep.Network) ? "tcp" : ep.Network);
        Add("security", string.IsNullOrEmpty(ep.Security) ? "none" : ep.Security);
        Add("sni", ep.Sni);
        Add("alpn", ep.Alpn);
        Add("fp", ep.Fingerprint);
        Add("pbk", ep.PublicKey);
        Add("sid", ep.ShortId);
        Add("spx", ep.SpiderX);
        Add("path", ep.Path);
        Add("host", ep.HostHeader);
        Add("serviceName", ep.ServiceName);
        Add("mode", ep.Mode);
        Add("headerType", ep.HeaderType);
        Add("seed", ep.Seed);      // kcp
        Add("extra", ep.Extra);    // xhttp extra JSON: must survive an edit
        if (ep.AllowInsecure) Add("allowInsecure", "1");
        Add("pcs", ep.PinnedPeerCertSha256);
        Add("vcn", ep.VerifyPeerCertByName);
        var query = q.Count > 0 ? "?" + string.Join("&", q) : "";
        var id = Uri.EscapeDataString(ep.Id ?? "");
        var link = $"{proto}://{id}@{hostText}:{ep.Port}{query}";
        return string.IsNullOrEmpty(name) ? link : link + "#" + name;
    }

        public static bool TryParseEndpoint(string uri, out XrayEndpoint? endpoint, out string error)
    {
        endpoint = null;
        error = "";
        uri = uri.Trim();
        try
        {
            XrayEndpoint? ep;
            if (uri.StartsWith("vless://", StringComparison.OrdinalIgnoreCase)) ep = ParseStandard(uri[8..], "vless", out error);
            else if (uri.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase)) ep = ParseStandard(uri[9..], "trojan", out error);
            else if (uri.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase)) ep = ParseVmess(uri[8..], out error);
            else if (uri.StartsWith("ss://", StringComparison.OrdinalIgnoreCase)) ep = ParseShadowsocks(uri[5..], out error);
            else if (uri.StartsWith("socks5h://", StringComparison.OrdinalIgnoreCase)) ep = ParseProxy(uri[10..], "socks", "socks5h", out error);
            else if (uri.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase)) ep = ParseProxy(uri[9..], "socks", "socks5", out error);
            else if (uri.StartsWith("socks://", StringComparison.OrdinalIgnoreCase)) ep = ParseProxy(uri[8..], "socks", "socks", out error);
            else if (uri.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) ep = ParseProxy(uri[8..], "http", "https", out error);
            else if (uri.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) ep = ParseProxy(uri[7..], "http", "http", out error);
            else { error = "Unsupported link type."; return false; }
            if (ep == null) return false;
            endpoint = ep;
            return true;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or ArgumentException or InvalidOperationException)
        {
            error = $"Invalid link: {ex.Message}";
            return false;
        }
    }

    private static void SplitUri(string rest, out string authority, out Dictionary<string, string> query, out string fragment)
    {
        fragment = "";
        var hash = rest.IndexOf('#');
        if (hash >= 0)
        {
            fragment = Uri.UnescapeDataString(rest[(hash + 1)..]);
            rest = rest[..hash];
        }
        query = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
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
        authority = slash >= 0 ? rest[..slash] : rest;
    }

    public static bool TryHostPort(string hostPort, out string host, out int port)
    {
        host = ""; port = 0;
        hostPort = hostPort.Trim();
        if (hostPort.StartsWith('['))
        {
            var end = hostPort.IndexOf(']');
            if (end < 0 || end + 2 > hostPort.Length || hostPort[end + 1] != ':') return false;
            host = hostPort[1..end];
            return int.TryParse(hostPort[(end + 2)..], out port) && port is > 0 and <= 65535;
        }
        var colon = hostPort.LastIndexOf(':');
        if (colon <= 0) return false;
        host = hostPort[..colon];
        return int.TryParse(hostPort[(colon + 1)..], out port) && port is > 0 and <= 65535;
    }

    private static XrayEndpoint? ParseStandard(string rest, string protocol, out string error)
    {
        error = "";
        SplitUri(rest, out var authority, out var q, out var fragment);
        var at = authority.LastIndexOf('@');
        if (at <= 0) { error = $"Invalid {protocol} link: missing user information."; return null; }
        var user = Uri.UnescapeDataString(authority[..at]);
        if (!TryHostPort(authority[(at + 1)..], out var host, out var port))
        {
            error = $"Invalid {protocol} link: bad server address or port.";
            return null;
        }
        var ep = new XrayEndpoint { Protocol = protocol, Host = host, Port = port, Id = user, Name = fragment };
        if (protocol == "vmess")
        {
            // vmess://uuid:alterId@host and ?aid= / ?alterId= spellings.
            var colon = user.LastIndexOf(':');
            if (colon > 0 && int.TryParse(user[(colon + 1)..], out var aidFromUser))
            {
                ep.Id = user[..colon];
                ep.AlterId = aidFromUser;
            }
            if (int.TryParse(q.GetValueOrDefault("aid", q.GetValueOrDefault("alterId", "")), out var aidQ))
                ep.AlterId = aidQ;
        }
        ApplyTransportQuery(ep, q, protocol == "trojan" ? "tls" : "none");
        if (protocol == "vless")
        {
            ep.Flow = q.GetValueOrDefault("flow", "");
            ep.Encryption = q.GetValueOrDefault("encryption", "none");
            if (string.IsNullOrEmpty(ep.Encryption)) ep.Encryption = "none";
        }
        if (protocol == "vmess")
        {
            ep.VmessSecurity = q.GetValueOrDefault("encryption", "auto");
            if (string.IsNullOrEmpty(ep.VmessSecurity)) ep.VmessSecurity = "auto";
        }
        return FinishTransport(ep, ref error) ? ep : null;
    }

    private static void ApplyTransportQuery(XrayEndpoint ep, Dictionary<string, string> q, string defaultSecurity)
    {
        ep.Network = NormalizeNetwork(q.GetValueOrDefault("type", "tcp"));
        ep.Security = q.GetValueOrDefault("security", defaultSecurity).ToLowerInvariant();
        if (ep.Security == "") ep.Security = defaultSecurity;
        ep.Sni = q.GetValueOrDefault("sni", q.GetValueOrDefault("peer", ""));
        ep.Alpn = q.GetValueOrDefault("alpn", "");
        ep.Fingerprint = q.GetValueOrDefault("fp", "");
        ep.PublicKey = q.GetValueOrDefault("pbk", "");
        ep.ShortId = q.GetValueOrDefault("sid", "");
        ep.SpiderX = q.GetValueOrDefault("spx", "");
        ep.Path = q.GetValueOrDefault("path", "");
        ep.HostHeader = q.GetValueOrDefault("host", "");
        ep.ServiceName = q.GetValueOrDefault("serviceName", "");
        ep.HeaderType = q.GetValueOrDefault("headerType", "none");
        ep.Mode = q.GetValueOrDefault("mode", "");
        ep.Seed = q.GetValueOrDefault("seed", "");
        ep.Extra = q.GetValueOrDefault("extra", "");
        var insecure = q.GetValueOrDefault("allowInsecure", q.GetValueOrDefault("insecure", ""));
        ep.AllowInsecure = insecure == "1" || insecure.Equals("true", StringComparison.OrdinalIgnoreCase);
        ep.PinnedPeerCertSha256 = q.GetValueOrDefault("pcs", q.GetValueOrDefault("pinnedPeerCertSha256", ""));
        ep.VerifyPeerCertByName = q.GetValueOrDefault("vcn", q.GetValueOrDefault("verifyPeerCertByName", ""));
    }

    public static string NormalizeNetwork(string n)
    {
        n = (n ?? "tcp").Trim().ToLowerInvariant();
        return n switch
        {
            "" or "raw" => "tcp",
            "h2" or "http" => "http",
            "mkcp" => "kcp",
            "splithttp" => "xhttp",
            _ => n,
        };
    }

    private static bool FinishTransport(XrayEndpoint ep, ref string error)
    {
        string[] okNetworks = { "tcp", "ws", "grpc", "http", "httpupgrade", "xhttp", "kcp" };
        if (!okNetworks.Contains(ep.Network))
        {
            error = $"Transport \"{ep.Network}\" is not supported by this version.";
            return false;
        }
        string[] okSecurity = { "none", "tls", "reality" };
        if (!okSecurity.Contains(ep.Security))
        {
            error = $"Security mode \"{ep.Security}\" is not supported.";
            return false;
        }
        return true;
    }

    private static XrayEndpoint? ParseVmess(string rest, out string error)
    {
        error = "";
        if (rest.Contains('@'))
        {
            // vmess://uuid@host:port?... (standard URI form)
            return ParseStandard(rest, "vmess", out error);
        }
        var hash = rest.IndexOf('#');
        var fragment = hash >= 0 ? Uri.UnescapeDataString(rest[(hash + 1)..]) : "";
        if (hash >= 0) rest = rest[..hash];
        if (!TryDecodeBase64(rest.Trim(), out var json) || string.IsNullOrWhiteSpace(json))
        {
            error = "Invalid vmess link: payload is not valid base64.";
            return null;
        }
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) { error = "Invalid vmess link: payload is not a JSON object."; return null; }

        string S(string name) => root.TryGetProperty(name, out var v)
            ? (v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" :
               v.ValueKind is JsonValueKind.True ? "true" :
               v.ValueKind is JsonValueKind.False ? "false" : v.ToString())
            : "";
        string First(params string[] names)
        {
            foreach (var n in names) if (S(n).Trim().Length > 0) return S(n).Trim();
            return "";
        }

        if (!int.TryParse(First("port"), out var port) || port is <= 0 or > 65535) { error = "Invalid vmess link: bad port."; return null; }
        var ep = new XrayEndpoint
        {
            Protocol = "vmess",
            Host = First("add", "address", "host", "server"),
            Port = port,
            Id = First("id", "uuid", "user"),
            Name = !string.IsNullOrWhiteSpace(First("ps", "name", "remark")) ? First("ps", "name", "remark") : fragment,
            VmessSecurity = First("scy", "cipher", "encryption") is { Length: > 0 } scy ? scy : "auto",
            Network = NormalizeNetwork(First("net", "network", "transport") is { Length: > 0 } net ? net : "tcp"),
            HeaderType = First("type", "headerType") is { Length: > 0 } ht ? ht : "none",
            HostHeader = First("hostHeader", "host_header"),
            Path = S("path"),
            Sni = First("sni", "serverName", "peer"),
            Alpn = S("alpn"),
            Fingerprint = First("fp", "fingerprint"),
            PublicKey = First("pbk", "publicKey"),
            ShortId = First("sid", "shortId"),
            SpiderX = First("spx", "spiderX"),
            AllowInsecure = First("allowInsecure", "insecure") is "1" or "true" or "True",
            PinnedPeerCertSha256 = First("pcs", "pinnedPeerCertSha256"),
            VerifyPeerCertByName = First("vcn", "verifyPeerCertByName"),
        };
        // "host" is the Host header in classic vmess JSON (address is "add");
        // only when "add" is absent was it already used as the address above.
        if (S("add").Trim().Length > 0) ep.HostHeader = S("host");
        _ = int.TryParse(First("aid", "alterId", "alter_id"), out var aid);
        ep.AlterId = aid;
        var tls = First("tls", "security").ToLowerInvariant();
        ep.Security = tls is "tls" or "reality" ? tls : tls == "true" ? "tls" : "none";
        if (ep.Network == "grpc") ep.ServiceName = ep.Path;
        if (ep.Network == "kcp") ep.Seed = ep.Path;
        if (ep.Network == "xhttp")
        {
            // v2rayN style: "type" carries the xhttp mode, "extra" the extra JSON object.
            var mode = S("mode");
            if (string.IsNullOrWhiteSpace(mode) && !string.Equals(ep.HeaderType, "none", StringComparison.OrdinalIgnoreCase)) mode = ep.HeaderType;
            ep.Mode = mode;
            ep.HeaderType = "none";
            ep.Extra = S("extra");
        }
        return FinishTransport(ep, ref error) ? ep : null;
    }

    private static XrayEndpoint? ParseShadowsocks(string rest, out string error)
    {
        error = "";
        SplitUri(rest, out var authority, out var q, out var fragment);
        var core = rest.Split('#')[0].Split('?')[0];
        if (!authority.Contains('@') && core.Length > authority.Length) authority = core;
        if (q.ContainsKey("plugin"))
        {
            error = "Shadowsocks plugins (obfs, v2ray-plugin, …) are not supported.";
            return null;
        }
        string method, password, hostPort;
        var at = authority.LastIndexOf('@');
        if (at > 0)
        {
            var userinfo = authority[..at];
            hostPort = authority[(at + 1)..];
            string cred;
            if (userinfo.Contains(':')) cred = Uri.UnescapeDataString(userinfo);
            else if (!TryDecodeBase64(Uri.UnescapeDataString(userinfo), out cred) || !cred.Contains(':'))
            {
                error = "Invalid ss link: credentials are not valid.";
                return null;
            }
            var c = cred.IndexOf(':');
            method = cred[..c]; password = cred[(c + 1)..];
        }
        else
        {
            if (!TryDecodeBase64(authority, out var all) || !all.Contains('@') || !all.Contains(':'))
            {
                error = "Invalid ss link: payload is not valid.";
                return null;
            }
            var a = all.LastIndexOf('@');
            var cred = all[..a];
            hostPort = all[(a + 1)..];
            var c = cred.IndexOf(':');
            if (c < 0) { error = "Invalid ss link: missing cipher."; return null; }
            method = cred[..c]; password = cred[(c + 1)..];
        }
        if (!TryHostPort(hostPort, out var host, out var port))
        {
            error = "Invalid ss link: bad server address or port.";
            return null;
        }
        return new XrayEndpoint { Protocol = "shadowsocks", Host = host, Port = port, Method = method.Trim().ToLowerInvariant(), Id = password, Name = fragment };
    }

    /// <summary>
    /// SOCKS5 / HTTP(S) proxy links: scheme://[user[:pass]@]host[:port][?params][#name].
    /// Also accepts the v2rayN form with base64(user:pass) as the userinfo and
    /// username/password query parameters. Default ports: socks 1080, http 80, https 443.
    /// </summary>
    private static XrayEndpoint? ParseProxy(string rest, string protocol, string scheme, out string error)
    {
        error = "";
        SplitUri(rest, out var authority, out var q, out var fragment);
        var user = "";
        var password = "";
        var hostPort = authority;
        var at = authority.LastIndexOf('@');
        if (at >= 0)
        {
            var userinfo = authority[..at];
            hostPort = authority[(at + 1)..];
            var colon = userinfo.IndexOf(':');
            if (colon >= 0)
            {
                user = Uri.UnescapeDataString(userinfo[..colon]);
                password = Uri.UnescapeDataString(userinfo[(colon + 1)..]);
            }
            else if (TryDecodeBase64(Uri.UnescapeDataString(userinfo), out var cred)
                     && cred.Contains(':') && cred.All(c => !char.IsControl(c))
                     && Convert.ToBase64String(Encoding.UTF8.GetBytes(cred)).TrimEnd('=')
                         == Uri.UnescapeDataString(userinfo).Replace('-', '+').Replace('_', '/').TrimEnd('='))
            {
                // v2rayN style: socks://base64(user:pass)@host:port
                var c = cred.IndexOf(':');
                user = cred[..c];
                password = cred[(c + 1)..];
            }
            else user = Uri.UnescapeDataString(userinfo);
        }
        if (user.Length == 0) user = q.GetValueOrDefault("username", q.GetValueOrDefault("user", ""));
        if (password.Length == 0) password = q.GetValueOrDefault("password", q.GetValueOrDefault("pass", ""));

        string host;
        int port;
        if (TryHostPort(hostPort, out host, out port)) { }
        else if (hostPort.Length > 0 && !hostPort.Contains(':'))
        {
            host = hostPort;
            port = scheme switch { "https" => 443, "http" => 80, _ => 1080 };
        }
        else if (hostPort.StartsWith('[') && hostPort.EndsWith(']') && hostPort.Length > 2)
        {
            host = hostPort[1..^1];
            port = scheme switch { "https" => 443, "http" => 80, _ => 1080 };
        }
        else
        {
            error = $"Invalid {scheme} link: bad server address or port.";
            return null;
        }
        if (host.Length == 0)
        {
            error = $"Invalid {scheme} link: missing server address.";
            return null;
        }

        var security = q.GetValueOrDefault("security", scheme == "https" ? "tls" : "none").ToLowerInvariant();
        if (security is "" or "plain" or "plaintext") security = "none";
        if (security is not ("none" or "tls"))
        {
            error = $"Invalid {scheme} link: security \"{security}\" is not supported for a proxy (use none or tls).";
            return null;
        }
        var headers = new List<string>();
        foreach (var kv in q)
        {
            if (kv.Key.StartsWith("header.", StringComparison.OrdinalIgnoreCase) && kv.Key.Length > 7)
                headers.Add($"{kv.Key[7..]}: {kv.Value}");
        }
        if (q.TryGetValue("headers", out var headersJson) && headersJson.Trim().StartsWith('{'))
        {
            try
            {
                if (JsonNode.Parse(headersJson) is JsonObject hj)
                    foreach (var kv in hj) headers.Add($"{kv.Key}: {kv.Value}");
            }
            catch (JsonException)
            {
                error = $"Invalid {scheme} link: the headers parameter is not valid JSON.";
                return null;
            }
        }
        var insecure = q.GetValueOrDefault("allowInsecure", q.GetValueOrDefault("insecure", ""));
        var udp = q.GetValueOrDefault("udp", "");
        return new XrayEndpoint
        {
            Protocol = protocol,
            Scheme = scheme,
            Host = host,
            Port = port,
            Id = user,
            Password = password,
            Name = fragment,
            Network = "tcp",
            Security = security,
            Sni = q.GetValueOrDefault("sni", q.GetValueOrDefault("peer", "")),
            Alpn = q.GetValueOrDefault("alpn", ""),
            Fingerprint = q.GetValueOrDefault("fp", q.GetValueOrDefault("fingerprint", "")),
            HostHeader = protocol == "http" ? q.GetValueOrDefault("host", "") : "",
            Headers = string.Join("\n", headers),
            Udp = udp is "1" or "true" or "True",
            AllowInsecure = insecure == "1" || insecure.Equals("true", StringComparison.OrdinalIgnoreCase),
            PinnedPeerCertSha256 = q.GetValueOrDefault("pcs", q.GetValueOrDefault("pinnedPeerCertSha256", "")),
            VerifyPeerCertByName = q.GetValueOrDefault("vcn", q.GetValueOrDefault("verifyPeerCertByName", "")),
        };
    }

    // ---------------------------------------------------------------- Xray JSON

    private static void ParseJsonText(string text, string? stem, ParseResult result)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(text); }
        catch (JsonException ex)
        {
            result.Errors.Add($"Invalid JSON: {ex.Message}");
            return;
        }
        var items = new List<JsonObject>();
        if (node is JsonObject single) items.Add(single);
        else if (node is JsonArray arr) items.AddRange(arr.OfType<JsonObject>());
        if (items.Count == 0)
        {
            result.Errors.Add("The JSON document does not contain an Xray configuration object.");
            return;
        }
        var index = 0;
        foreach (var obj in items)
        {
            index++;
            if (TryCreateJsonProfile(obj, items.Count > 1 && stem != null ? $"{stem} {index}" : stem, out var p, out var err)) result.Profiles.Add(p!);
            else result.Errors.Add(err);
        }
    }

    public static bool TryCreateJsonProfile(JsonObject obj, string? name, out Profile? profile, out string error)
    {
        profile = null; error = "";
        if (obj["outbounds"] is not JsonArray outs || outs.Count == 0)
        {
            error = "Xray JSON must contain a non-empty \"outbounds\" array.";
            return false;
        }
        var hosts = ExtractJsonHosts(obj, out var firstPort);
        var remarks = obj["remarks"]?.ToString();
        profile = new Profile
        {
            Name = !string.IsNullOrWhiteSpace(remarks) ? remarks! : (!string.IsNullOrWhiteSpace(name) ? name! : (hosts.Count > 0 ? $"Xray {hosts[0]}" : "Xray config")),
            Engine = EngineKind.Xray,
            Protocol = "xray-json",
            Server = hosts.FirstOrDefault() ?? "",
            Port = firstPort,
            Raw = obj.ToJsonString(new JsonSerializerOptions { WriteIndented = false, TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver() }),
        };
        return true;
    }

    /// <summary>Server addresses of every proxy outbound in an Xray JSON document.</summary>
    public static List<string> ExtractJsonHosts(JsonObject root, out int firstPort)
    {
        firstPort = 0;
        var first = 0;
        var hosts = new List<string>();
        if (root["outbounds"] is not JsonArray outs) return hosts;
        foreach (var o in outs.OfType<JsonObject>())
        {
            var proto = o["protocol"]?.GetValue<string>() ?? "";
            if (proto is "freedom" or "blackhole" or "dns" or "loopback") continue;
            var settings = o["settings"] as JsonObject;
            if (settings == null) continue;
            void Add(JsonObject? target)
            {
                if (target == null) return;
                var addr = target["address"]?.ToString();
                if (string.IsNullOrWhiteSpace(addr)) return;
                if (hosts.Count == 0 && target["port"] != null && int.TryParse(target["port"]!.ToString(), out var p)) first = p;
                if (!hosts.Contains(addr!)) hosts.Add(addr!);
            }
            if (settings["vnext"] is JsonArray vnext) foreach (var v in vnext.OfType<JsonObject>()) Add(v);
            if (settings["servers"] is JsonArray servers) foreach (var v in servers.OfType<JsonObject>()) Add(v);
            Add(settings);
        }
        firstPort = first;
        return hosts;
    }

    // ---------------------------------------------------------------- WireGuard

    public static bool TryParseWireGuard(string text, string? stem, out Profile? profile, out string error)
    {
        profile = null;
        if (!WgConfig.TryParse(text, out var cfg, out error)) return false;
        cfg.TryGetEndpoint(out var host, out var port);
        var amnezia = AmneziaConfig.HasObfuscation(cfg);
        var label = amnezia ? "AmneziaWG" : "WireGuard";
        var raw = amnezia ? AmneziaConfig.Sanitize(text.Trim(), out _) : text.Trim();
        profile = new Profile
        {
            Name = !string.IsNullOrWhiteSpace(cfg.Name) ? cfg.Name! : (!string.IsNullOrWhiteSpace(stem) ? stem! : (host.Length > 0 ? $"{label} {host}" : label)),
            Engine = amnezia ? EngineKind.AmneziaWG : EngineKind.WireGuard,
            Protocol = amnezia ? "amneziawg" : "wireguard",
            Server = host,
            Port = port,
            Raw = raw,
        };
        return true;
    }

    // ---------------------------------------------------------------- OpenVPN

    public static bool TryParseOpenVpn(string text, string? stem, out Profile? profile, out string error)
    {
        profile = null;
        error = "";
        if (!OpenVpnConfig.TryGetFirstRemote(text, out var host, out var port))
        {
            error = "The OpenVPN profile has no \"remote\" line.";
            return false;
        }
        profile = new Profile
        {
            Name = !string.IsNullOrWhiteSpace(stem) ? stem! : $"OpenVPN {host}",
            Engine = EngineKind.OpenVpn,
            Protocol = "openvpn",
            Server = host,
            Port = port,
            Raw = text.Trim(),
        };
        return true;
    }

    // ---------------------------------------------------------------- SlipNet

    public static bool TryParseSlipNet(string link, out Profile? profile, out string error)
    {
        profile = null;
        var raw = (link ?? "").Trim();
        // Decrypt slipnet-enc:// up-front so stored Raw is always plain slipnet:// (editable + runnable).
        if (raw.StartsWith("slipnet-enc://", StringComparison.OrdinalIgnoreCase)
            || raw.StartsWith("slipnet-bundle-enc://", StringComparison.OrdinalIgnoreCase))
        {
            if (!SlipNetProfile.TryDecryptEncToPlainFields(raw, out var fields, out error))
                return false;
            raw = "slipnet://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(fields)).TrimEnd('=');
        }
        // No lock concept: a plain record carrying lock/hidden-resolver fields
        // is unlocked on import (resolvers restored, lock flag/hash cleared).
        raw = SlipNetProfile.UnlockPlain(raw);
        if (!SlipNetProfile.TryParse(raw, out var sn, out error) || sn == null) return false;
        if (sn.Encrypted)
        {
            error = SlipNetProfile.UnsupportedReason(sn) ?? "Encrypted SlipNet profile is not usable.";
            return false;
        }
        var hosts = SlipNetProfile.ServerHosts(raw);
        profile = new Profile
        {
            Name = sn.Name,
            Engine = EngineKind.SlipNet,
            Protocol = string.IsNullOrEmpty(sn.TunnelType) ? "slipnet" : sn.TunnelType,
            Server = hosts.FirstOrDefault() ?? "",
            Raw = raw,
        };
        return true;
    }

    // ---------------------------------------------------------------- helpers

    public static bool TryDecodeBase64(string input, out string decoded)
    {
        decoded = "";
        if (string.IsNullOrWhiteSpace(input)) return false;
        var s = input.Trim().Replace('-', '+').Replace('_', '/').Replace("\n", "").Replace("\r", "");
        s = s.TrimEnd('=');
        switch (s.Length % 4)
        {
            case 1: return false;
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        try
        {
            decoded = Encoding.UTF8.GetString(Convert.FromBase64String(s));
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>Secret strings of a profile that must never reach the logs.</summary>
    public static IEnumerable<string> CollectSecrets(Profile p)
    {
        if (p.Engine == EngineKind.Mhrv)
        {
            foreach (var x in MhrvProfile.Secrets(p.Raw)) yield return x;
            yield break;
        }
        if (p.Engine == EngineKind.Xray && p.Protocol == SniSpoofProfile.ProtocolName)
        {
            foreach (var x in SniSpoofProfile.Secrets(p.Raw)) yield return x;
            yield break;
        }
        if (p.Engine == EngineKind.OpenVpn)
        {
            foreach (var x in OpenVpnConfig.Secrets(p.Raw)) yield return x;
            yield break;
        }
        if (p.Engine == EngineKind.SlipNet)
        {
            foreach (var x in SlipNetProfile.Secrets(p.Raw)) yield return x;
            yield break;
        }
        if (p.Engine is EngineKind.WireGuard or EngineKind.AmneziaWG)
        {
            if (WgConfig.TryParse(p.Raw, out var cfg, out _))
            {
                var pk = cfg.GetInterface("PrivateKey");
                if (!string.IsNullOrEmpty(pk)) yield return pk;
                foreach (var peer in cfg.Peers)
                {
                    var psk = WgConfig.Get(peer, "PresharedKey");
                    if (!string.IsNullOrEmpty(psk)) yield return psk;
                }
            }
            yield break;
        }
        if (p.Protocol == "xray-json") yield break;
        if (TryParseEndpoint(p.Raw, out var ep, out _) && ep != null)
        {
            if (!string.IsNullOrEmpty(ep.Id)) yield return ep.Id;
            if (!string.IsNullOrEmpty(ep.Password)) yield return ep.Password;
        }
    }
}
