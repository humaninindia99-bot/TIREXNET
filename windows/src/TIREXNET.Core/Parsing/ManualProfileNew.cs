using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// Manual entry for the families that had no form before: TIREXNET DNS (tirexnet://…#tirexnet),
/// DNS Changer, OpenVPN and Xray JSON. The same field lists render the structured decoder,
/// which appends preserved unknown fields on top of these.
/// </summary>
public static partial class ManualProfile
{
    // ------------------------------------------------------------------ TIREXNET DNS

    internal static IReadOnlyList<FieldSpec> TirexNetDnsFields() => new[]
    {
        new FieldSpec { Key = "name", Label = "Profile name", Hint = "Shown in your server list", Default = "TIREXNET DNS" },
        new FieldSpec { Key = "domain", Label = "Tunnel domain", Required = true, Hint = "t.hrm.qzz.io", Default = "t.hrm.qzz.io" },
        new FieldSpec { Key = "pubkey", Label = "Server public key (pubkey)", Required = true, Kind = FieldKind.Secret, Hint = "Base64url X25519 key from the panel (32 bytes)" },
        new FieldSpec { Key = "token", Label = "User token", Required = true, Kind = FieldKind.Secret, Hint = "Token from the TIREXNET DNS panel" },
        new FieldSpec { Key = "resolvers", Label = "DNS resolvers", Kind = FieldKind.Multiline, Required = true,
            Hint = "One resolver per line (IP or IP:port); tried in order",
            Default = string.Join("\n", global::TirexNet.Dns.TirexNetDnsEngine.DefaultResolvers) },
        new FieldSpec { Key = "queryTypes", Label = "Query types (tap to toggle; engine uses exactly these)",
            Kind = FieldKind.ToggleSet, Required = true,
            Choices = new[] { "TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A" },
            Hint = "Any subset, at least one. Rotation follows the order shown.",
            Default = string.Join(", ", global::TirexNet.Dns.TirexNetDnsEngine.DefaultQueryTypes) },
        new FieldSpec { Key = "mtu", Label = "MTU (payload pack limit)", Kind = FieldKind.Number, Default = "110", Hint = "50-512, panel default 110" },
        new FieldSpec { Key = "dnsTcp", Label = "DNS over TCP/53 (dns_tcp)", Kind = FieldKind.Choice,
            Choices = new[] { "auto", "on", "only", "off" }, Default = "auto",
            Hint = "auto/on = UDP then TCP, only = TCP only, off = UDP only" },
        new FieldSpec { Key = "mode", Label = "Mode", Kind = FieldKind.Choice, Choices = new[] { "nin", "global" }, Default = "nin",
            Hint = "nin = national-internet resolvers first" },
        new FieldSpec { Key = "v", Label = "Config version (v)", Kind = FieldKind.Number, Default = "1", Advanced = true },
        new FieldSpec { Key = "tag", Label = "Config tag", Default = "tirexnet", Advanced = true },
        new FieldSpec { Key = "quota", Label = "Quota (bytes, 0 = panel decides)", Kind = FieldKind.Number, Default = "0", Advanced = true },
        new FieldSpec { Key = "expiry", Label = "Expiry (unix seconds, 0 = panel decides)", Kind = FieldKind.Number, Default = "0", Advanced = true },
    };

    internal static readonly string[] TirexNetDnsQueryTypes = { "A", "CNAME", "NULL", "MX", "TXT", "AAAA", "SRV", "HTTPS" };

    private static ManualResult BuildTirexNetDns(IReadOnlyDictionary<string, string> v)
    {
        var domain = Get(v, "domain").Trim().Trim('.').ToLowerInvariant();
        if (!ValidHost(domain) || domain.Contains(':') || IsIpv4(domain))
            return Fail("Enter the tunnel domain from the panel, for example t.hrm.qzz.io.", "domain");
        var pubkeyText = Get(v, "pubkey");
        byte[] pubkey;
        try
        {
            var s = pubkeyText.Replace('-', '+').Replace('_', '/').TrimEnd('=');
            s = s.PadRight(s.Length + (4 - s.Length % 4) % 4, '=');
            pubkey = Convert.FromBase64String(s);
        }
        catch (FormatException) { return Fail("The public key is not valid base64url.", "pubkey"); }
        if (pubkey.Length != 32) return Fail("The public key must decode to 32 bytes (X25519).", "pubkey");
        var token = v.TryGetValue("token", out var tok) ? (tok ?? "").Trim() : "";
        if (token.Length == 0) return Fail("Enter the user token from the TIREXNET DNS panel.", "token");
        if (Get(v, "tag") is { Length: > 0 } tag && tag != "tirexnet")
            return Fail("The config tag must be \"tirexnet\".", "tag");
        var resolvers = Lines(Get(v, "resolvers"));
        if (resolvers.Count == 0 || resolvers.Any(r => !ResolverOk(r)))
            return Fail("Resolvers must be IP addresses (optionally :port), one per line.", "resolvers");
        var queryTypes = Get(v, "queryTypes")
            .Split(new[] { ',', ';', ' ', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(q => q.ToUpperInvariant()).Distinct().ToList();
        if (queryTypes.Count == 0)
            return Fail("Select at least one query type (TXT, AAAA, HTTPS, CNAME, MX, SRV, A).", "queryTypes");
        if (queryTypes.Any(q => !TirexNetDnsQueryTypes.Contains(q)))
            return Fail("Query types must come from: " + string.Join(", ", TirexNetDnsQueryTypes) + ".", "queryTypes");
        if (Int(v, "mtu", 110, 50, 512, out var mtu) != true)
            return Fail("MTU must be between 50 and 512.", "mtu");
        var dnsTcp = Get(v, "dnsTcp") is { Length: > 0 } dt ? dt.ToLowerInvariant() : "auto";
        if (dnsTcp is not ("auto" or "on" or "only" or "off"))
            return Fail("dns_tcp must be auto, on, only or off.", "dnsTcp");
        var mode = Get(v, "mode") is { Length: > 0 } md ? md.ToLowerInvariant() : "nin";
        if (Int(v, "v", 1, 1, 99, out var version) != true)
            return Fail("Config version must be a positive number.", "v");
        if (!long.TryParse(Get(v, "quota") is { Length: > 0 } q ? q : "0", out var quota) || quota < 0)
            return Fail("Quota must be a non-negative number of bytes.", "quota");
        if (!long.TryParse(Get(v, "expiry") is { Length: > 0 } e ? e : "0", out var expiry) || expiry < 0)
            return Fail("Expiry must be a non-negative unix timestamp.", "expiry");
        var config = new global::TirexNet.Dns.TirexNetDnsConfig
        {
            Name = Get(v, "name") is { Length: > 0 } n ? n : "TIREXNET DNS",
            Domain = domain,
            Pubkey = pubkey,
            Token = token,
            Resolvers = resolvers,
            QueryTypes = queryTypes,
            Mtu = mtu,
            DnsTcp = dnsTcp,
            Mode = mode,
            Version = version,
            Quota = quota,
            Expiry = expiry,
        };
        var link = global::TirexNet.Dns.TirexNetDnsEngine.ToUri(config);
        // Merge preserved unknown JSON fields back in (structured decoder round-trip).
        var preserved = PreservedJson(v, "tirexnetdns:");
        if (preserved.Count > 0)
        {
            var json = DecodeWrapperJson(link, "tirexnet://")!;
            foreach (var kv in preserved) json[kv.Key] = kv.Value;
            link = "tirexnet://" + B64Url(json.ToJsonString()) + "#tirexnet";
        }
        if (!TirexNetDnsProfile.TryCreate(link, out var profile, out var err) || profile == null)
            return Fail(err);
        var problems = ConfigValidator.Validate(profile);
        if (problems.Count > 0) return Fail(problems[0]);
        return new ManualResult { Raw = link };
    }

    /// <summary>Preserved-field values the structured decoder stashed as preserved:&lt;prefix&gt;&lt;json-path&gt; = JSON text.</summary>
    internal static Dictionary<string, JsonNode?> PreservedJson(IReadOnlyDictionary<string, string> v, string prefix)
    {
        var map = new Dictionary<string, JsonNode?>(StringComparer.Ordinal);
        foreach (var kv in v)
        {
            if (!kv.Key.StartsWith("preserved:" + prefix, StringComparison.Ordinal)) continue;
            var path = kv.Key[("preserved:" + prefix).Length..];
            if (path.Length == 0 || path.Contains('.')) continue; // top-level only here
            try { map[path] = JsonNode.Parse(kv.Value); }
            catch (JsonException) { map[path] = kv.Value; }
        }
        return map;
    }

    internal static JsonObject? DecodeWrapperJson(string raw, string scheme)
    {
        var token = raw.Trim()[scheme.Length..].Split('#')[0].Trim();
        if (!ProfileParser.TryDecodeBase64(token, out var text)) return null;
        try { return JsonNode.Parse(text) as JsonObject; }
        catch (JsonException) { return null; }
    }

    // ------------------------------------------------------------------ DNS Changer

    internal static IReadOnlyList<FieldSpec> DnsChangerFields() => new[]
    {
        new FieldSpec { Key = "name", Label = "Profile name", Default = "DNS Profile" },
        new FieldSpec { Key = "ipv4Primary", Label = "IPv4 primary DNS", Hint = "1.1.1.1", Default = "1.1.1.1" },
        new FieldSpec { Key = "ipv4Secondary", Label = "IPv4 secondary DNS", Hint = "1.0.0.1", Default = "1.0.0.1" },
        new FieldSpec { Key = "ipv6Primary", Label = "IPv6 primary DNS", Hint = "2606:4700:4700::1111", Advanced = true },
        new FieldSpec { Key = "ipv6Secondary", Label = "IPv6 secondary DNS", Hint = "2606:4700:4700::1001", Advanced = true },
        new FieldSpec { Key = "version", Label = "Profile version", Kind = FieldKind.Number, Default = "1", Advanced = true },
    };

    private static ManualResult BuildDnsChanger(IReadOnlyDictionary<string, string> v)
    {
        var data = new DnsChangerData(
            Get(v, "name"), Get(v, "ipv4Primary"), Get(v, "ipv4Secondary"),
            Get(v, "ipv6Primary"), Get(v, "ipv6Secondary"));
        if (data.Addresses.Count == 0) return Fail("Enter at least one DNS server address.", "ipv4Primary");
        if (data.Ipv4Primary.Length > 0 && !DnsChangerProfile.IsValidIpv4(data.Ipv4Primary))
            return Fail("Enter a valid IPv4 address.", "ipv4Primary");
        if (data.Ipv4Secondary.Length > 0 && !DnsChangerProfile.IsValidIpv4(data.Ipv4Secondary))
            return Fail("Enter a valid IPv4 address.", "ipv4Secondary");
        if (data.Ipv6Primary.Length > 0 && !DnsChangerProfile.IsValidIpv6(data.Ipv6Primary))
            return Fail("Enter a valid IPv6 address.", "ipv6Primary");
        if (data.Ipv6Secondary.Length > 0 && !DnsChangerProfile.IsValidIpv6(data.Ipv6Secondary))
            return Fail("Enter a valid IPv6 address.", "ipv6Secondary");
        var json = DnsChangerProfile.ToJson(data);
        if (int.TryParse(Get(v, "version"), out var version)) json["version"] = version;
        foreach (var kv in PreservedJson(v, "dnschanger:")) json[kv.Key] = kv.Value;
        var link = DnsChangerProfile.Encode(json);
        if (!DnsChangerProfile.TryCreate(link, out var profile, out var err) || profile == null)
            return Fail(err);
        var problems = ConfigValidator.Validate(profile);
        if (problems.Count > 0) return Fail(problems[0]);
        return new ManualResult { Raw = link };
    }

    // ------------------------------------------------------------------ OpenVPN

    internal static IReadOnlyList<FieldSpec> OpenVpnFields() => new[]
    {
        new FieldSpec { Key = "name", Label = "Profile name", Required = true, Default = "OpenVPN" },
        new FieldSpec { Key = "remoteHost", Label = "Remote host", Required = true, Hint = "vpn.example.com" },
        new FieldSpec { Key = "remotePort", Label = "Remote port", Kind = FieldKind.Number, Required = true, Default = "1194" },
        new FieldSpec { Key = "proto", Label = "Protocol", Kind = FieldKind.Choice, Choices = new[] { "udp", "tcp" }, Default = "udp" },
        new FieldSpec { Key = "dev", Label = "Device", Default = "tun", Advanced = true },
        new FieldSpec { Key = "cipher", Label = "Cipher", Hint = "AES-256-GCM", Advanced = true },
        new FieldSpec { Key = "auth", Label = "Auth digest", Hint = "SHA256", Advanced = true },
        new FieldSpec { Key = "username", Label = "Username (optional)", Advanced = true },
        new FieldSpec { Key = "password", Label = "Password (optional)", Kind = FieldKind.Secret, Advanced = true },
        new FieldSpec { Key = "ca", Label = "CA certificate <ca>", Kind = FieldKind.Multiline, Required = true, Hint = "-----BEGIN CERTIFICATE----- …" },
        new FieldSpec { Key = "cert", Label = "Client certificate <cert>", Kind = FieldKind.Multiline, Advanced = true },
        new FieldSpec { Key = "key", Label = "Client key <key>", Kind = FieldKind.Multiline, Advanced = true },
        new FieldSpec { Key = "tlsCrypt", Label = "TLS crypt key <tls-crypt>", Kind = FieldKind.Multiline, Advanced = true },
        new FieldSpec { Key = "tlsAuth", Label = "TLS auth key <tls-auth>", Kind = FieldKind.Multiline, Advanced = true },
        new FieldSpec { Key = "keyDirection", Label = "Key direction", Kind = FieldKind.Choice, Choices = new[] { "", "0", "1" }, Advanced = true },
        new FieldSpec { Key = "extraDirectives", Label = "Extra directives (one per line)", Kind = FieldKind.Multiline, Advanced = true,
            Hint = "Any other .ovpn directive lines, preserved verbatim" },
    };

    private static ManualResult BuildOpenVpn(IReadOnlyDictionary<string, string> v)
    {
        var host = Get(v, "remoteHost");
        if (!ValidHost(host)) return Fail("Enter a valid remote host name or IP address.", "remoteHost");
        if (Int(v, "remotePort", 1194, 1, 65535, out var port) != true)
            return Fail("Remote port must be between 1 and 65535.", "remotePort");
        var proto = Get(v, "proto") is { Length: > 0 } pr ? pr.ToLowerInvariant() : "udp";
        if (proto is not ("udp" or "tcp")) return Fail("Protocol must be udp or tcp.", "proto");
        if (Get(v, "ca").Length == 0 && Get(v, "extraDirectives").Length == 0)
            return Fail("Paste the CA certificate (the <ca> block).", "ca");
        var sb = new StringBuilder();
        sb.AppendLine("client");
        sb.AppendLine("dev " + (Get(v, "dev") is { Length: > 0 } dev ? dev : "tun"));
        sb.AppendLine("proto " + proto);
        sb.AppendLine($"remote {host} {port}");
        sb.AppendLine("resolv-retry infinite");
        sb.AppendLine("nobind");
        sb.AppendLine("persist-key");
        sb.AppendLine("persist-tun");
        if (Get(v, "cipher").Length > 0) sb.AppendLine("cipher " + Get(v, "cipher"));
        if (Get(v, "auth").Length > 0) sb.AppendLine("auth " + Get(v, "auth"));
        if (Get(v, "keyDirection").Length > 0) sb.AppendLine("key-direction " + Get(v, "keyDirection"));
        var extra = v.TryGetValue("extraDirectives", out var ex) ? (ex ?? "").Trim() : "";
        if (extra.Length > 0) sb.AppendLine(extra);
        void Block(string tag, string key)
        {
            var body = v.TryGetValue(key, out var b) ? (b ?? "").Trim() : "";
            if (body.Length == 0) return;
            sb.AppendLine($"<{tag}>").AppendLine(body).AppendLine($"</{tag}>");
        }
        Block("ca", "ca");
        Block("cert", "cert");
        Block("key", "key");
        Block("tls-crypt", "tlsCrypt");
        Block("tls-auth", "tlsAuth");
        var user = Get(v, "username");
        var pass = v.TryGetValue("password", out var pw) ? pw ?? "" : "";
        if (user.Length > 0 || pass.Length > 0)
        {
            sb.AppendLine("auth-user-pass");
            sb.AppendLine("<auth-user-pass>").AppendLine(user).AppendLine(pass).AppendLine("</auth-user-pass>");
        }
        var raw = sb.ToString();
        var name = Get(v, "name") is { Length: > 0 } n ? n : "OpenVPN";
        var parsed = ProfileParser.ParseText(raw, name + ".ovpn");
        if (parsed.Profiles.Count != 1)
            return Fail(parsed.Errors.FirstOrDefault() ?? "The OpenVPN configuration is not valid.");
        var problems = ConfigValidator.Validate(parsed.Profiles[0]);
        if (problems.Count > 0) return Fail(problems[0]);
        return new ManualResult { Raw = raw, FileName = name + ".ovpn" };
    }

    // ------------------------------------------------------------------ Xray JSON

    internal static IReadOnlyList<FieldSpec> XrayJsonFields() => new[]
    {
        new FieldSpec { Key = "name", Label = "Remarks / profile name", Default = "Xray config" },
        new FieldSpec { Key = "protocol", Label = "Outbound protocol", Kind = FieldKind.Choice,
            Choices = new[] { "vless", "vmess", "trojan", "shadowsocks", "socks", "http" }, Default = "vless", Required = true },
        new FieldSpec { Key = "host", Label = "Address", Required = true, Hint = "server.example.com or IP" },
        new FieldSpec { Key = "port", Label = "Port", Kind = FieldKind.Number, Required = true, Default = "443" },
        // Not Required here: SOCKS/HTTP proxies may have no username; the link
        // builder enforces UUID/password for the protocols that need one.
        new FieldSpec { Key = "id", Label = "UUID / password / proxy username", Kind = FieldKind.Secret },
        new FieldSpec { Key = "password", Label = "Proxy password", Kind = FieldKind.Secret,
            ShowWhen = v => Is(v, "protocol", "socks", "http") },
        new FieldSpec { Key = "headers", Label = "Proxy headers (HTTP)", Kind = FieldKind.Multiline, Advanced = true,
            Hint = "One \"Name: value\" per line (optional)", ShowWhen = v => Is(v, "protocol", "http") },
        new FieldSpec { Key = "proxyTls", Label = "TLS to the proxy (https)", Kind = FieldKind.Choice,
            Choices = new[] { "false", "true" }, Default = "false", ShowWhen = v => Is(v, "protocol", "socks", "http") },
        new FieldSpec { Key = "method", Label = "Method (Shadowsocks)", Kind = FieldKind.Choice, Choices = SsMethods, Default = "aes-256-gcm",
            ShowWhen = v => Is(v, "protocol", "shadowsocks") },
        new FieldSpec { Key = "flow", Label = "Flow (VLESS)", Kind = FieldKind.Choice,
            Choices = new[] { "", "xtls-rprx-vision", "xtls-rprx-vision-udp443" },
            ShowWhen = v => Is(v, "protocol", "vless") },
        new FieldSpec { Key = "encryption", Label = "Encryption (VLESS)", Default = "none", Advanced = true,
            ShowWhen = v => Is(v, "protocol", "vless") },
        new FieldSpec { Key = "network", Label = "Network", Kind = FieldKind.Choice,
            Choices = new[] { "tcp", "ws", "grpc", "xhttp", "httpupgrade", "http", "kcp" }, Default = "tcp" },
        new FieldSpec { Key = "security", Label = "Security", Kind = FieldKind.Choice,
            Choices = new[] { "none", "tls", "reality" }, Default = "tls" },
        new FieldSpec { Key = "sni", Label = "SNI (TLS server name)" },
        new FieldSpec { Key = "fingerprint", Label = "Fingerprint", Kind = FieldKind.Choice,
            Choices = new[] { "", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized" } },
        new FieldSpec { Key = "alpn", Label = "ALPN", Hint = "h2,http/1.1", Advanced = true },
        new FieldSpec { Key = "publicKey", Label = "Public key (Reality)", ShowWhen = v => Is(v, "security", "reality") },
        new FieldSpec { Key = "shortId", Label = "Short ID (Reality)", ShowWhen = v => Is(v, "security", "reality") },
        new FieldSpec { Key = "path", Label = "Path", Hint = "/" },
        new FieldSpec { Key = "hostHeader", Label = "Host header" },
        new FieldSpec { Key = "serviceName", Label = "Service name (gRPC)", ShowWhen = v => Is(v, "network", "grpc") },
        new FieldSpec { Key = "allowInsecure", Label = "Allow insecure certificates (legacy flag)", Kind = FieldKind.Choice,
            Choices = new[] { "false", "true" }, Default = "false", Advanced = true },
        new FieldSpec { Key = "pinnedPeerCertSha256", Label = "Pinned cert SHA-256 (pcs)", Advanced = true, Hint = "64 hex chars; trusts a self-signed server cert" },
        new FieldSpec { Key = "verifyPeerCertByName", Label = "Verify cert by name (vcn)", Advanced = true, Hint = "Name the certificate is verified against" },
    };

    private static ManualResult BuildXrayJson(IReadOnlyDictionary<string, string> v)
    {
        var protocol = Get(v, "protocol") is { Length: > 0 } p ? p.ToLowerInvariant() : "vless";
        // Reuse the Xray link builder for validation, then wrap the endpoint as JSON.
        var linkValues = new Dictionary<string, string>(v, StringComparer.Ordinal);
        if (protocol is "socks" or "http")
        {
            // The proxy link builder reads username/security; the JSON form
            // carries the username in "id" and TLS in "proxyTls".
            linkValues["username"] = Get(v, "id");
            linkValues["scheme"] = "socks5";
            linkValues["security"] = Get(v, "proxyTls").Equals("true", StringComparison.OrdinalIgnoreCase) ? "tls" : "none";
            linkValues["network"] = "tcp";
        }
        var linkProtocol = protocol == "shadowsocks" ? "shadowsocks" : protocol;
        var built = Build(linkProtocol, linkValues);
        if (!built.Ok) return built;
        if (!ProfileParser.TryParseEndpoint(built.Raw!, out var ep, out var err) || ep == null)
            return Fail(err);
        var root = XrayJsonFromEndpoint(ep, Get(v, "name"));
        foreach (var kv in PreservedJson(v, "xrayjson:")) root[kv.Key] = kv.Value;
        var raw = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        var parsed = ProfileParser.ParseText(raw, null);
        if (parsed.Profiles.Count != 1)
            return Fail(parsed.Errors.FirstOrDefault() ?? "The Xray JSON is not valid.");
        var problems = ConfigValidator.Validate(parsed.Profiles[0]);
        if (problems.Count > 0) return Fail(problems[0]);
        return new ManualResult { Raw = raw, FileName = (Get(v, "name") is { Length: > 0 } n ? n : "xray") + ".json" };
    }

    /// <summary>One-outbound Xray JSON document for an endpoint (the shape XrayConfigBuilder consumes).</summary>
    internal static JsonObject XrayJsonFromEndpoint(XrayEndpoint ep, string remarks)
    {
        JsonObject settings;
        if (ep.Protocol is "vless" or "vmess")
        {
            var user = new JsonObject { ["id"] = ep.Id };
            if (ep.Protocol == "vless")
            {
                user["encryption"] = string.IsNullOrEmpty(ep.Encryption) ? "none" : ep.Encryption;
                if (!string.IsNullOrEmpty(ep.Flow)) user["flow"] = ep.Flow;
            }
            else
            {
                user["alterId"] = ep.AlterId;
                user["security"] = string.IsNullOrEmpty(ep.VmessSecurity) ? "auto" : ep.VmessSecurity;
            }
            settings = new JsonObject
            {
                ["vnext"] = new JsonArray(new JsonObject
                {
                    ["address"] = ep.Host,
                    ["port"] = ep.Port,
                    ["users"] = new JsonArray(user),
                }),
            };
        }
        else if (ep.Protocol is "socks" or "http")
        {
            var server = new JsonObject { ["address"] = ep.Host, ["port"] = ep.Port };
            if (!string.IsNullOrEmpty(ep.Id) || !string.IsNullOrEmpty(ep.Password))
                server["users"] = new JsonArray(new JsonObject { ["user"] = ep.Id ?? "", ["pass"] = ep.Password ?? "" });
            if (ep.Protocol == "http")
            {
                var headers = new JsonObject();
                if (!string.IsNullOrEmpty(ep.HostHeader)) headers["Host"] = ep.HostHeader;
                foreach (var line in (ep.Headers ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var colon = line.IndexOf(':');
                    if (colon > 0) headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
                }
                if (headers.Count > 0) server["headers"] = headers;
            }
            settings = new JsonObject { ["servers"] = new JsonArray(server) };
        }
        else
        {
            var server = new JsonObject { ["address"] = ep.Host, ["port"] = ep.Port, ["password"] = ep.Id };
            if (ep.Protocol == "shadowsocks") server["method"] = ep.Method;
            settings = new JsonObject { ["servers"] = new JsonArray(server) };
        }
        var outbound = new JsonObject
        {
            ["tag"] = "proxy",
            ["protocol"] = ep.Protocol,
            ["settings"] = settings,
        };
        if (ep.Protocol != "shadowsocks" && (ep.Protocol is not ("socks" or "http") || ep.Security == "tls"))
        {
            var stream = new JsonObject
            {
                ["network"] = string.IsNullOrEmpty(ep.Network) ? "tcp" : ep.Network,
                ["security"] = string.IsNullOrEmpty(ep.Security) ? "none" : ep.Security,
            };
            if (ep.Security is "tls" or "reality")
            {
                var tls = new JsonObject();
                if (!string.IsNullOrEmpty(ep.Sni)) tls["serverName"] = ep.Sni;
                if (!string.IsNullOrEmpty(ep.Fingerprint)) tls["fingerprint"] = ep.Fingerprint;
                if (!string.IsNullOrEmpty(ep.Alpn))
                    tls["alpn"] = new JsonArray(ep.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Select(a => (JsonNode)a).ToArray());
                if (!string.IsNullOrEmpty(ep.PinnedPeerCertSha256)) tls["pinnedPeerCertSha256"] = ep.PinnedPeerCertSha256;
                if (!string.IsNullOrEmpty(ep.VerifyPeerCertByName)) tls["verifyPeerCertByName"] = ep.VerifyPeerCertByName;
                if (ep.Security == "reality")
                {
                    if (!string.IsNullOrEmpty(ep.PublicKey)) tls["publicKey"] = ep.PublicKey;
                    if (!string.IsNullOrEmpty(ep.ShortId)) tls["shortId"] = ep.ShortId;
                    if (!string.IsNullOrEmpty(ep.SpiderX)) tls["spiderX"] = ep.SpiderX;
                    stream["realitySettings"] = tls;
                }
                else stream["tlsSettings"] = tls;
            }
            switch (ep.Network)
            {
                case "ws":
                case "httpupgrade":
                    var ws = new JsonObject();
                    if (!string.IsNullOrEmpty(ep.Path)) ws["path"] = ep.Path;
                    if (!string.IsNullOrEmpty(ep.HostHeader))
                        ws["headers"] = new JsonObject { ["Host"] = ep.HostHeader };
                    stream[ep.Network == "ws" ? "wsSettings" : "httpupgradeSettings"] = ws;
                    break;
                case "grpc":
                    stream["grpcSettings"] = new JsonObject { ["serviceName"] = ep.ServiceName ?? "" };
                    break;
                case "xhttp":
                    var xh = new JsonObject();
                    if (!string.IsNullOrEmpty(ep.Path)) xh["path"] = ep.Path;
                    if (!string.IsNullOrEmpty(ep.HostHeader)) xh["host"] = ep.HostHeader;
                    if (!string.IsNullOrEmpty(ep.Mode)) xh["mode"] = ep.Mode;
                    if (!string.IsNullOrEmpty(ep.Extra))
                    {
                        try { xh["extra"] = JsonNode.Parse(ep.Extra); }
                        catch (JsonException) { xh["extra"] = ep.Extra; }
                    }
                    stream["xhttpSettings"] = xh;
                    break;
                case "http":
                    stream["httpSettings"] = new JsonObject
                    {
                        ["path"] = string.IsNullOrEmpty(ep.Path) ? "/" : ep.Path,
                        ["host"] = new JsonArray(string.IsNullOrEmpty(ep.HostHeader) ? ep.Host : ep.HostHeader),
                    };
                    break;
                case "kcp":
                    stream["kcpSettings"] = new JsonObject
                    {
                        ["seed"] = ep.Seed ?? "",
                        ["header"] = new JsonObject { ["type"] = string.IsNullOrEmpty(ep.HeaderType) ? "none" : ep.HeaderType },
                    };
                    break;
            }
            outbound["streamSettings"] = stream;
        }
        var root = new JsonObject { ["outbounds"] = new JsonArray(outbound) };
        if (!string.IsNullOrWhiteSpace(remarks)) root["remarks"] = remarks.Trim();
        return root;
    }

    // ------------------------------------------------------------------ Telegram · TheFeed

    internal static IReadOnlyList<FieldSpec> TheFeedFields() => new[]
    {
        new FieldSpec { Key = "name", Label = "Profile name", Hint = "Shown in your profile list", Default = "Telegram" },
        new FieldSpec { Key = "domain", Label = "Server domain", Required = true, Hint = "Feed domain delegated to the TheFeed server, e.g. t.example.com" },
        new FieldSpec { Key = "key", Label = "Passphrase", Required = true, Kind = FieldKind.Secret, Hint = "Encryption passphrase shared with the server" },
        new FieldSpec { Key = "serverKey", Label = "Pinned server key (sk=)", Hint = "Base64url ed25519 public key from the server config; empty = unverified" },
        new FieldSpec { Key = "extraDomains", Label = "Extra domains (d=)", Kind = FieldKind.Multiline, Advanced = true, Hint = "One extra feed sub-domain per line" },
        new FieldSpec { Key = "chatDomains", Label = "Chat domains (c=)", Kind = FieldKind.Multiline, Advanced = true, Hint = "One chat sub-domain per line, when the server enables the messenger" },
        new FieldSpec { Key = "mtprotoDomains", Label = "Telegram domains (m=)", Kind = FieldKind.Multiline, Advanced = true, Hint = "One MTProto-over-DNS sub-domain per line, when the server enables Telegram" },
        new FieldSpec { Key = "resolvers", Label = "DNS resolvers (r=)", Kind = FieldKind.Multiline, Advanced = true,
            Hint = "One resolver IP or IP:port per line; merged into the resolver bank", Default = "1.1.1.1\n8.8.8.8" },
        new FieldSpec { Key = "apiBase", Label = "TirexNet Feed API base (api=)", Advanced = true,
            Hint = "Server HTTP API, when it has one", Default = TheFeedProfile.DefaultApiBase },
        new FieldSpec { Key = "extraParams", Label = "Extra parameters", Kind = FieldKind.Multiline, Advanced = true,
            Hint = "Unknown config parameters, one key=value per line; preserved verbatim" },
    };

    private static ManualResult BuildTheFeed(IReadOnlyDictionary<string, string> v)
    {
        var cfg = new TheFeedConfig
        {
            Name = Get(v, "name"),
            Domain = Get(v, "domain").TrimEnd('.'),
            Key = v.TryGetValue("key", out var k) ? k ?? "" : "",
            ServerKey = Get(v, "serverKey"),
            ExtraDomains = Lines(Get(v, "extraDomains")),
            ChatDomains = Lines(Get(v, "chatDomains")),
            MtprotoDomains = Lines(Get(v, "mtprotoDomains")),
            Resolvers = Lines(Get(v, "resolvers")),
            ApiBase = Get(v, "apiBase"),
        };
        foreach (var line in Get(v, "extraParams").Split(new[] { '\r', '\n' },
                     StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = line.IndexOf('=');
            if (eq > 0) cfg.ExtraParams.Add(new(line[..eq].Trim(), line[(eq + 1)..]));
        }
        var uri = cfg.BuildUri();
        if (!TheFeedProfile.TryDecode(uri, out _, out var err)) return Fail(err);
        return new ManualResult { Raw = uri };
    }
}
