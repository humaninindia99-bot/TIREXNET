using System.Text;
using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

public enum FieldKind { Text, Number, Secret, Choice, Multiline, ToggleSet }

/// <summary>One input of the manual / decoded-profile form (Android "FieldSpec").</summary>
public sealed class FieldSpec
{
    public string Key { get; init; } = "";
    public string Label { get; init; } = "";
    public FieldKind Kind { get; init; } = FieldKind.Text;
    public bool Required { get; init; }
    public string Hint { get; init; } = "";
    public string[] Choices { get; init; } = Array.Empty<string>();
    public string Default { get; init; } = "";
    /// <summary>Shown only when this returns true for the current values (e.g. Reality-only fields). Null = always.</summary>
    public Func<IReadOnlyDictionary<string, string>, bool>? ShowWhen { get; init; }
    /// <summary>Goes into the collapsed "Advanced" section.</summary>
    public bool Advanced { get; init; }
    /// <summary>An unknown/extra field of the original config, preserved verbatim and editable
    /// in the "Advanced / Preserved fields" section of the structured decoder.</summary>
    public bool Preserved { get; init; }
}

public sealed record ManualProtocol(string Id, string Label, string Group);

public sealed class ManualResult
{
    public string? Raw { get; init; }
    /// <summary>Name to give the file-based formats (WireGuard / AmneziaWG) when the raw text is parsed.</summary>
    public string FileName { get; init; } = "";
    public string? Error { get; init; }
    public string? ErrorKey { get; init; }
    /// <summary>"" = import <see cref="Raw"/> like pasted text; "dns" = a DNS-tunnel link (created directly); "link" = valid, but this Windows build has no runtime for it, so the link is only shown / copied for the Android app.</summary>
    public string Kind { get; init; } = "";
    public string Note { get; init; } = "";
    public bool Ok => Error == null && Raw != null;
}

/// <summary>
/// Android-style "Add manual": protocol chips, one input per field, validation, and a share link / config built from the values.
/// Pure logic (no UI) so it is unit-tested. The same field lists render the decoded-profile editor.
/// </summary>
public static partial class ManualProfile
{
    public static readonly IReadOnlyList<ManualProtocol> Protocols = new[]
    {
        new ManualProtocol("vless", "VLESS", "Xray"),
        new ManualProtocol("vmess", "VMess", "Xray"),
        new ManualProtocol("trojan", "Trojan", "Xray"),
        new ManualProtocol("shadowsocks", "Shadowsocks", "Xray"),
        new ManualProtocol("socks", "SOCKS5 proxy", "Xray"),
        new ManualProtocol("http", "HTTP / HTTPS proxy", "Xray"),
        new ManualProtocol("wireguard", "WireGuard", "VPN"),
        new ManualProtocol("amneziawg", "AmneziaWG", "VPN"),
        new ManualProtocol("slipnet-ss", "Slipstream", "SlipNet"),
        new ManualProtocol("slipnet-ss-ssh", "Slipstream + SSH", "SlipNet"),
        new ManualProtocol("slipnet-dnstt", "DNSTT", "SlipNet"),
        new ManualProtocol("slipnet-dnstt-ssh", "DNSTT + SSH", "SlipNet"),
        new ManualProtocol("slipnet-vaydns", "VayDNS", "SlipNet"),
        new ManualProtocol("slipnet-vaydns-ssh", "VayDNS + SSH", "SlipNet"),
        new ManualProtocol("slipnet-soar", "Soar", "SlipNet"),
        new ManualProtocol("slipnet-soar-ssh", "Soar + SSH", "SlipNet"),
        new ManualProtocol("tirexnetdns", "TIREXNET DNS", "DNS Tunnel"),
        new ManualProtocol("masterdns", "MasterDNS", "DNS Tunnel"),
        new ManualProtocol("stormdns", "StormDNS", "DNS Tunnel"),
        new ManualProtocol("cottendns", "CottenDNS", "DNS Tunnel"),
        new ManualProtocol("patterniha", "Patterniha (rootless SNI)", "Other"),
        new ManualProtocol("mhrv", "MHRV", "Other"),
        new ManualProtocol("dnschanger", "DNS Changer", "Other"),
        new ManualProtocol("thefeed", "Telegram · TheFeed", "Telegram"),
        new ManualProtocol("openvpn", "OpenVPN", "VPN"),
        new ManualProtocol("xray-json", "Xray JSON", "Xray"),
    };

    public static readonly string[] SsMethods =
    {
        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    };

    private static bool Is(IReadOnlyDictionary<string, string> v, string key, params string[] any) =>
        v.TryGetValue(key, out var x) && any.Contains(x ?? "", StringComparer.OrdinalIgnoreCase);

    private static string Get(IReadOnlyDictionary<string, string> v, string key) => v.TryGetValue(key, out var x) ? (x ?? "").Trim() : "";

    public static bool IsXray(string protocol) => protocol is "vless" or "vmess" or "trojan" or "shadowsocks" or "socks" or "http";

    public static IReadOnlyList<FieldSpec> Fields(string protocol)
    {
        if (IsExtra(protocol)) return ExtraFields(protocol);
        if (protocol is "wireguard" or "amneziawg") return WireGuardFields(protocol == "amneziawg");
        var list = new List<FieldSpec>
        {
            new() { Key = "name", Label = "Name", Hint = "Optional" },
            new() { Key = "host", Label = "Address", Required = true, Hint = "server.example.com or IP" },
            new() { Key = "port", Label = "Port", Kind = FieldKind.Number, Required = true,
                Default = protocol == "socks" ? "1080" : protocol == "http" ? "8080" : "443" },
        };
        switch (protocol)
        {
            case "vless":
                list.Add(new() { Key = "id", Label = "UUID", Required = true, Kind = FieldKind.Secret, Hint = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" });
                list.Add(new() { Key = "flow", Label = "Flow", Kind = FieldKind.Choice, Choices = new[] { "", "xtls-rprx-vision", "xtls-rprx-vision-udp443" }, ShowWhen = v => Is(v, "network", "tcp") });
                list.Add(new() { Key = "encryption", Label = "Encryption", Default = "none", Advanced = true });
                break;
            case "vmess":
                list.Add(new() { Key = "id", Label = "UUID", Required = true, Kind = FieldKind.Secret });
                list.Add(new() { Key = "vmessSecurity", Label = "Cipher", Kind = FieldKind.Choice, Choices = new[] { "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero" }, Default = "auto" });
                list.Add(new() { Key = "alterId", Label = "Alter ID", Kind = FieldKind.Number, Default = "0", Advanced = true });
                break;
            case "trojan":
                list.Add(new() { Key = "id", Label = "Password", Required = true, Kind = FieldKind.Secret });
                break;
            case "shadowsocks":
                list.Add(new() { Key = "method", Label = "Method", Kind = FieldKind.Choice, Choices = SsMethods, Default = "aes-256-gcm", Required = true });
                list.Add(new() { Key = "id", Label = "Password", Required = true, Kind = FieldKind.Secret });
                return list;   // plain Shadowsocks links carry no transport options
            case "socks":
            case "http":
            {
                if (protocol == "socks")
                    list.Add(new() { Key = "scheme", Label = "Link scheme", Kind = FieldKind.Choice,
                        Choices = new[] { "socks5", "socks", "socks5h" }, Default = "socks5" });
                list.Add(new() { Key = "username", Label = "Username", Hint = "Optional (empty = no authentication)" });
                list.Add(new() { Key = "password", Label = "Password", Kind = FieldKind.Secret, Hint = "Optional" });
                if (protocol == "socks")
                    list.Add(new() { Key = "udp", Label = "UDP relay (udp=1)", Kind = FieldKind.Choice,
                        Choices = new[] { "false", "true" }, Default = "false", Advanced = true });
                else
                {
                    list.Add(new() { Key = "hostHeader", Label = "Host header", Advanced = true });
                    list.Add(new() { Key = "headers", Label = "Extra headers", Kind = FieldKind.Multiline, Advanced = true,
                        Hint = "One \"Name: value\" per line (optional)" });
                }
                var proxyTls = (Func<IReadOnlyDictionary<string, string>, bool>)(v => Is(v, "security", "tls"));
                list.Add(new() { Key = "security", Label = protocol == "http" ? "TLS (https proxy)" : "TLS to the proxy",
                    Kind = FieldKind.Choice, Choices = new[] { "none", "tls" }, Default = "none" });
                list.Add(new() { Key = "sni", Label = "SNI (TLS server name)", ShowWhen = proxyTls });
                list.Add(new() { Key = "fingerprint", Label = "Fingerprint", Kind = FieldKind.Choice, ShowWhen = proxyTls,
                    Choices = new[] { "", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized" } });
                list.Add(new() { Key = "alpn", Label = "ALPN", Hint = "h2,http/1.1", Advanced = true, ShowWhen = proxyTls });
                list.Add(new() { Key = "allowInsecure", Label = "Allow insecure certificates (legacy flag)", Kind = FieldKind.Choice,
                    Choices = new[] { "false", "true" }, Default = "false", Advanced = true, ShowWhen = proxyTls,
                    Hint = "Xray no longer skips verification; pin the cert with pcs instead" });
                list.Add(new() { Key = "pinnedPeerCertSha256", Label = "Pinned cert SHA-256 (pcs)", Advanced = true, Hint = "64 hex chars; trusts a self-signed server cert", ShowWhen = proxyTls });
                list.Add(new() { Key = "verifyPeerCertByName", Label = "Verify cert by name (vcn)", Advanced = true, Hint = "Name the certificate is verified against", ShowWhen = proxyTls });
                return list;   // proxies have no Xray transport options beyond optional TLS
            }
        }
        var tls = (Func<IReadOnlyDictionary<string, string>, bool>)(v => Is(v, "security", "tls", "reality"));
        list.Add(new() { Key = "network", Label = "Network", Kind = FieldKind.Choice, Choices = new[] { "tcp", "ws", "grpc", "xhttp", "httpupgrade", "http", "kcp" }, Default = "tcp" });
        list.Add(new() { Key = "security", Label = "Security", Kind = FieldKind.Choice, Choices = new[] { "none", "tls", "reality" }, Default = "tls" });   // Xray refuses plain VLESS/Trojan to a public address, so TLS is the useful default
        list.Add(new() { Key = "sni", Label = "SNI (TLS server name)", ShowWhen = tls });
        list.Add(new() { Key = "fingerprint", Label = "Fingerprint", Kind = FieldKind.Choice, ShowWhen = tls,
            Choices = new[] { "", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized" } });
        list.Add(new() { Key = "alpn", Label = "ALPN", Hint = "h2,http/1.1", ShowWhen = v => Is(v, "security", "tls") });
        list.Add(new() { Key = "publicKey", Label = "Public key (Reality)", Required = false, ShowWhen = v => Is(v, "security", "reality") });
        list.Add(new() { Key = "shortId", Label = "Short ID (Reality)", ShowWhen = v => Is(v, "security", "reality") });
        list.Add(new() { Key = "spiderX", Label = "SpiderX (Reality)", Advanced = true, ShowWhen = v => Is(v, "security", "reality") });
        list.Add(new() { Key = "path", Label = "Path", Hint = "/", ShowWhen = v => Is(v, "network", "ws", "httpupgrade", "xhttp", "http") });
        list.Add(new() { Key = "hostHeader", Label = "Host header", ShowWhen = v => Is(v, "network", "ws", "httpupgrade", "xhttp", "http", "tcp") });
        list.Add(new() { Key = "serviceName", Label = "Service name (gRPC)", ShowWhen = v => Is(v, "network", "grpc") });
        list.Add(new() { Key = "mode", Label = "Mode (xhttp)", Kind = FieldKind.Choice, Choices = new[] { "", "auto", "packet-up", "stream-up", "stream-one" }, ShowWhen = v => Is(v, "network", "xhttp") });
        list.Add(new() { Key = "extra", Label = "Extra (xhttp JSON)", Kind = FieldKind.Multiline, Advanced = true, ShowWhen = v => Is(v, "network", "xhttp") });
        list.Add(new() { Key = "seed", Label = "Seed (kcp)", Advanced = true, ShowWhen = v => Is(v, "network", "kcp") });
        list.Add(new() { Key = "headerType", Label = "Header type", Kind = FieldKind.Choice, Advanced = true, Default = "none",
            Choices = new[] { "none", "srtp", "utp", "wechat-video", "dtls", "wireguard" }, ShowWhen = v => Is(v, "network", "kcp", "tcp") });
        list.Add(new() { Key = "allowInsecure", Label = "Allow insecure certificates (legacy flag)", Kind = FieldKind.Choice, Choices = new[] { "false", "true" }, Default = "false", Advanced = true, ShowWhen = v => Is(v, "security", "tls"),
            Hint = "Xray no longer skips verification; pin the cert with pcs instead" });
        list.Add(new() { Key = "pinnedPeerCertSha256", Label = "Pinned cert SHA-256 (pcs)", Advanced = true, Hint = "64 hex chars; trusts a self-signed server cert", ShowWhen = v => Is(v, "security", "tls") });
        list.Add(new() { Key = "verifyPeerCertByName", Label = "Verify cert by name (vcn)", Advanced = true, Hint = "Name the certificate is verified against", ShowWhen = v => Is(v, "security", "tls") });
        return list;
    }

    private static IReadOnlyList<FieldSpec> WireGuardFields(bool amnezia)
    {
        var list = new List<FieldSpec>
        {
            new() { Key = "name", Label = "Name", Required = true },
            new() { Key = "privateKey", Label = "Private key", Kind = FieldKind.Secret, Required = true, Hint = "Interface PrivateKey (base64)" },
            new() { Key = "address", Label = "Address", Required = true, Hint = "10.0.0.2/32" },
            new() { Key = "dns", Label = "DNS", Hint = "1.1.1.1, 8.8.8.8" },
            new() { Key = "publicKey", Label = "Peer public key", Required = true },
            new() { Key = "endpoint", Label = "Endpoint", Required = true, Hint = "host:port" },
            new() { Key = "allowedIps", Label = "Allowed IPs", Default = "0.0.0.0/0", Hint = "0.0.0.0/0" },
            new() { Key = "presharedKey", Label = "Preshared key", Kind = FieldKind.Secret, Advanced = true },
            new() { Key = "mtu", Label = "MTU", Kind = FieldKind.Number, Advanced = true, Hint = "1280" },
            new() { Key = "keepalive", Label = "Persistent keepalive", Kind = FieldKind.Number, Advanced = true, Default = "25" },
        };
        if (amnezia)
        {
            foreach (var k in new[] { "Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4" })
                list.Add(new() { Key = k, Label = "AmneziaWG " + k, Required = true, Kind = FieldKind.Number });
            foreach (var k in new[] { "S3", "S4", "I1", "I2", "I3", "I4", "I5" })
                list.Add(new() { Key = k, Label = "AmneziaWG " + k + " (optional)", Advanced = true });
        }
        return list;
    }

    public static Dictionary<string, string> Defaults(string protocol)
    {
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var f in Fields(protocol)) d[f.Key] = f.Default;
        return d;
    }

    /// <summary>Values of an existing endpoint, for the editor.</summary>
    public static Dictionary<string, string> FromEndpoint(XrayEndpoint ep)
    {
        var d = Defaults(ep.Protocol ?? "vless");
        d["name"] = ep.Name ?? "";
        d["host"] = ep.Host ?? "";
        d["port"] = ep.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        d["id"] = ep.Id ?? "";
        d["method"] = ep.Method ?? "";
        d["flow"] = ep.Flow ?? "";
        d["encryption"] = string.IsNullOrEmpty(ep.Encryption) ? "none" : ep.Encryption;
        d["vmessSecurity"] = string.IsNullOrEmpty(ep.VmessSecurity) ? "auto" : ep.VmessSecurity;
        d["alterId"] = ep.AlterId.ToString(System.Globalization.CultureInfo.InvariantCulture);
        d["network"] = string.IsNullOrEmpty(ep.Network) ? "tcp" : ep.Network;
        d["security"] = string.IsNullOrEmpty(ep.Security) ? "none" : ep.Security;
        d["sni"] = ep.Sni ?? "";
        d["fingerprint"] = ep.Fingerprint ?? "";
        d["alpn"] = ep.Alpn ?? "";
        d["publicKey"] = ep.PublicKey ?? "";
        d["shortId"] = ep.ShortId ?? "";
        d["spiderX"] = ep.SpiderX ?? "";
        d["path"] = ep.Path ?? "";
        d["hostHeader"] = ep.HostHeader ?? "";
        d["serviceName"] = ep.ServiceName ?? "";
        d["mode"] = ep.Mode ?? "";
        d["extra"] = ep.Extra ?? "";
        d["seed"] = ep.Seed ?? "";
        d["headerType"] = string.IsNullOrEmpty(ep.HeaderType) ? "none" : ep.HeaderType;
        d["allowInsecure"] = ep.AllowInsecure ? "true" : "false";
        d["pinnedPeerCertSha256"] = ep.PinnedPeerCertSha256 ?? "";
        d["verifyPeerCertByName"] = ep.VerifyPeerCertByName ?? "";
        d["username"] = ep.Id ?? "";
        d["password"] = ep.Password ?? "";
        d["scheme"] = string.IsNullOrEmpty(ep.Scheme) ? "socks5" : ep.Scheme;
        d["udp"] = ep.Udp ? "true" : "false";
        d["headers"] = ep.Headers ?? "";
        return d;
    }

    public static ManualResult Build(string protocol, IReadOnlyDictionary<string, string> values)
    {
        if (IsExtra(protocol)) return BuildExtra(protocol, values);
        foreach (var f in Fields(protocol))
        {
            if (f.Required && Get(values, f.Key).Length == 0 && (f.ShowWhen == null || f.ShowWhen(values)))
                return Fail($"{f.Label} is required.", f.Key);
        }
        return IsXray(protocol) ? BuildXray(protocol, values) : BuildWireGuard(protocol == "amneziawg", values);
    }

    private static ManualResult Fail(string message, string? key = null) => new() { Error = message, ErrorKey = key };

    private static ManualResult BuildXray(string protocol, IReadOnlyDictionary<string, string> v)
    {
        var host = Get(v, "host");
        if (host.Any(char.IsWhiteSpace) || host.Contains('/') || host.Contains('@')) return Fail("Address must be a host name or IP without spaces, slashes or '@'.", "host");
        if (host.StartsWith('[') && host.EndsWith(']')) host = host[1..^1];
        if (!int.TryParse(Get(v, "port"), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
            return Fail("Port must be a number between 1 and 65535.", "port");
        var id = protocol is "socks" or "http" ? Get(v, "username") : Get(v, "id");
        if (protocol is "vless" or "vmess" && !Guid.TryParse(id, out _)) return Fail("UUID is not valid (expected xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).", "id");
        var ep = new XrayEndpoint { Protocol = protocol, Host = host, Port = port, Id = id, Name = Get(v, "name") };
        if (protocol is "socks" or "http")
        {
            // Username/password are taken verbatim (not trimmed): spaces can be significant.
            ep.Id = v.TryGetValue("username", out var un) ? un ?? "" : "";
            ep.Password = v.TryGetValue("password", out var pw) ? pw ?? "" : "";
            if (ep.Id.Length == 0 && ep.Password.Length > 0)
                return Fail("The proxy has a password but no username.", "username");
            ep.Scheme = protocol == "socks"
                ? (Get(v, "scheme") is "socks" or "socks5" or "socks5h" ? Get(v, "scheme") : "socks5")
                : "";
            ep.Network = "tcp";
            ep.Security = Get(v, "security").ToLowerInvariant() == "tls" ? "tls" : "none";
            ep.Sni = Get(v, "sni");
            ep.Fingerprint = Get(v, "fingerprint");
            ep.Alpn = Get(v, "alpn");
            ep.AllowInsecure = Get(v, "allowInsecure").Equals("true", StringComparison.OrdinalIgnoreCase);
            ep.PinnedPeerCertSha256 = Get(v, "pinnedPeerCertSha256");
            ep.VerifyPeerCertByName = Get(v, "verifyPeerCertByName");
            ep.Udp = protocol == "socks" && Get(v, "udp").Equals("true", StringComparison.OrdinalIgnoreCase);
            ep.HostHeader = protocol == "http" ? Get(v, "hostHeader") : "";
            ep.Headers = protocol == "http" ? (v.TryGetValue("headers", out var hd) ? (hd ?? "").Trim() : "") : "";
            foreach (var line in ep.Headers.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (line.IndexOf(':') <= 0) return Fail($"Invalid header \"{line}\" (expected \"Name: value\").", "headers");
        }
        else if (protocol == "shadowsocks")
        {
            ep.Method = Get(v, "method").ToLowerInvariant();
            if (!SsMethods.Contains(ep.Method)) return Fail("Shadowsocks method is not supported.", "method");
        }
        else
        {
            ep.Network = ProfileParser.NormalizeNetwork(Get(v, "network"));
            ep.Security = Get(v, "security").ToLowerInvariant();
            if (ep.Security == "") ep.Security = "tls";
            if (ep.Security == "reality" && Get(v, "publicKey").Length == 0) return Fail("Reality needs the server's public key.", "publicKey");
            ep.Sni = Get(v, "sni");
            ep.Fingerprint = Get(v, "fingerprint");
            ep.Alpn = Get(v, "alpn");
            ep.PublicKey = Get(v, "publicKey");
            ep.ShortId = Get(v, "shortId");
            ep.SpiderX = Get(v, "spiderX");
            ep.Path = Get(v, "path");
            ep.HostHeader = Get(v, "hostHeader");
            ep.ServiceName = Get(v, "serviceName");
            ep.Mode = Get(v, "mode");
            ep.Extra = Get(v, "extra");
            ep.Seed = Get(v, "seed");
            ep.HeaderType = Get(v, "headerType") is { Length: > 0 } ht ? ht : "none";
            ep.AllowInsecure = Get(v, "allowInsecure").Equals("true", StringComparison.OrdinalIgnoreCase);
            ep.PinnedPeerCertSha256 = Get(v, "pinnedPeerCertSha256");
            ep.VerifyPeerCertByName = Get(v, "verifyPeerCertByName");
            if (ep.Network == "grpc" && ep.ServiceName.Length == 0 && ep.Path.Length > 0) ep.ServiceName = ep.Path;
            if (protocol == "vless")
            {
                ep.Flow = Get(v, "flow");
                ep.Encryption = Get(v, "encryption") is { Length: > 0 } enc ? enc : "none";
            }
            if (protocol == "vmess")
            {
                ep.VmessSecurity = Get(v, "vmessSecurity") is { Length: > 0 } sec ? sec : "auto";
                if (!int.TryParse(Get(v, "alterId") is { Length: > 0 } a ? a : "0", out var aid) || aid < 0) return Fail("Alter ID must be a non-negative number.", "alterId");
                ep.AlterId = aid;
            }
            if (ep.Extra.Length > 0)
            {
                try { using var _ = System.Text.Json.JsonDocument.Parse(ep.Extra); }
                catch (System.Text.Json.JsonException) { return Fail("Extra must be valid JSON.", "extra"); }
            }
        }
        string link;
        try { link = ProfileParser.FormatEndpoint(ep); }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException) { return Fail("Could not build the link: " + ex.Message); }
        // Same checks as an import, so a saved manual profile always connects the way an imported one does.
        if (!ProfileParser.TryParseUri(link, out var profile, out var err) || profile == null) return Fail(err);
        var problems = ConfigValidator.Validate(profile);
        if (problems.Count > 0) return Fail(problems[0]);
        return new ManualResult { Raw = link };
    }

    private static ManualResult BuildWireGuard(bool amnezia, IReadOnlyDictionary<string, string> v)
    {
        if (!IsKey(Get(v, "privateKey"))) return Fail("Private key must be a 32-byte base64 key (44 characters).", "privateKey");
        if (!IsKey(Get(v, "publicKey"))) return Fail("Peer public key must be a 32-byte base64 key (44 characters).", "publicKey");
        if (Get(v, "presharedKey").Length > 0 && !IsKey(Get(v, "presharedKey"))) return Fail("Preshared key must be a 32-byte base64 key.", "presharedKey");
        var endpoint = Get(v, "endpoint");
        var colon = endpoint.LastIndexOf(':');
        if (colon <= 0 || !int.TryParse(endpoint[(colon + 1)..], out var ep) || ep is < 1 or > 65535) return Fail("Endpoint must look like host:port.", "endpoint");
        var sb = new StringBuilder();
        sb.AppendLine("[Interface]");
        sb.AppendLine("PrivateKey = " + Get(v, "privateKey"));
        sb.AppendLine("Address = " + Get(v, "address"));
        if (Get(v, "dns").Length > 0) sb.AppendLine("DNS = " + Get(v, "dns"));
        if (Get(v, "mtu").Length > 0)
        {
            if (!int.TryParse(Get(v, "mtu"), out var mtu) || mtu is < 576 or > 1500) return Fail("MTU must be between 576 and 1500.", "mtu");
            sb.AppendLine("MTU = " + mtu);
        }
        if (amnezia)
        {
            foreach (var k in new[] { "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5" })
                if (Get(v, k).Length > 0) sb.AppendLine($"{k} = {Get(v, k)}");
        }
        sb.AppendLine();
        sb.AppendLine("[Peer]");
        sb.AppendLine("PublicKey = " + Get(v, "publicKey"));
        if (Get(v, "presharedKey").Length > 0) sb.AppendLine("PresharedKey = " + Get(v, "presharedKey"));
        sb.AppendLine("AllowedIPs = " + (Get(v, "allowedIps").Length > 0 ? Get(v, "allowedIps") : "0.0.0.0/0"));
        sb.AppendLine("Endpoint = " + endpoint);
        if (Get(v, "keepalive").Length > 0) sb.AppendLine("PersistentKeepalive = " + Get(v, "keepalive"));
        var raw = sb.ToString();
        var name = Get(v, "name");
        var parsed = ProfileParser.ParseText(raw, name + ".conf");
        if (parsed.Profiles.Count != 1) return Fail(parsed.Errors.FirstOrDefault() ?? "The configuration is not valid.");
        var problems = ConfigValidator.Validate(parsed.Profiles[0]);
        if (problems.Count > 0) return Fail(problems[0]);
        return new ManualResult { Raw = raw, FileName = name + ".conf" };
    }

    private static bool IsKey(string s)
    {
        if (s.Length != 44) return false;
        try { return Convert.FromBase64String(s).Length == 32; }
        catch (FormatException) { return false; }
    }
}
