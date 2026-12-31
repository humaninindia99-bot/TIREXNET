using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using TIREXNET.Core.Models;

namespace TIREXNET.Core.Parsing;

/// <summary>Manual entry for the families Android has besides Xray / WireGuard: SlipNet, DNS tunnels, Patterniha, MHRV (all have Windows runtimes except Slipstream and Soar).</summary>
public static partial class ManualProfile
{
    private static readonly string[] SlipNetModes = { "ss", "ss_ssh", "dnstt", "dnstt_ssh", "vaydns", "vaydns_ssh", "soar", "soar_ssh" };

    public static bool IsExtra(string protocol) =>
        protocol.StartsWith("slipnet-", StringComparison.Ordinal) || protocol is "masterdns" or "stormdns" or "cottendns" or "patterniha" or "mhrv" or "tirexnetdns" or "dnschanger" or "thefeed" or "openvpn" or "xray-json";

    private static string SlipMode(string protocol) => protocol["slipnet-".Length..].Replace('-', '_');

    private static IReadOnlyList<FieldSpec> ExtraFields(string protocol)
    {
        var name = new FieldSpec { Key = "name", Label = "Profile name", Hint = "Shown in your server list" };
        if (protocol.StartsWith("slipnet-", StringComparison.Ordinal)) return SlipNetFields(SlipMode(protocol), name);
        if (protocol == "tirexnetdns") return TirexNetDnsFields();
        if (protocol == "dnschanger") return DnsChangerFields();
        if (protocol == "thefeed") return TheFeedFields();
        if (protocol == "openvpn") return OpenVpnFields();
        if (protocol == "xray-json") return XrayJsonFields();
        var resolvers = new FieldSpec { Key = "resolvers", Label = "DNS resolvers", Kind = FieldKind.Multiline, Required = true, Hint = "One IP, IP:port or CIDR per line", Default = "1.1.1.1:53\n8.8.8.8:53" };
        var domains = new FieldSpec { Key = "domains", Label = "Tunnel domains", Kind = FieldKind.Multiline, Required = true, Hint = "One domain per line; must match the server" };
        var enc = new FieldSpec { Key = "encryption", Label = "Data encryption", Kind = FieldKind.Choice, Choices = new[] { "0", "1", "2", "3", "4", "5" }, Default = protocol == "cottendns" ? "3" : "1" };
        var key = new FieldSpec { Key = "encryptionKey", Label = "Shared encryption key", Kind = FieldKind.Secret, Required = true, ShowWhen = v => Get(v, "encryption") != "0" };
        var port = new FieldSpec { Key = "listenPort", Label = "Local SOCKS5 port", Kind = FieldKind.Number, Required = true, Hint = "18000", Default = "18000" };
        switch (protocol)
        {
            case "masterdns":
                return new[] { name, domains, enc, key, resolvers, port,
                    new FieldSpec { Key = "workers", Label = "Workers", Kind = FieldKind.Number, Hint = "1-32", Default = "4", Advanced = true },
                    new FieldSpec { Key = "mtu", Label = "MTU", Kind = FieldKind.Number, Hint = "576-9000", Default = "1280", Advanced = true },
                    new FieldSpec { Key = "logLevel", Label = "Log level", Kind = FieldKind.Choice, Choices = new[] { "ERROR", "WARN", "INFO", "DEBUG" }, Default = "WARN", Advanced = true } };
            case "stormdns":
                return new[] { name, domains, enc, key, resolvers, port };
            case "cottendns":
                return new[] { name, domains, enc, key, resolvers,
                    new FieldSpec { Key = "tunnelMode", Label = "Tunnel mode", Kind = FieldKind.Choice, Choices = new[] { "legacy", "cottenmax" }, Default = "legacy" },
                    new FieldSpec { Key = "resolverTransport", Label = "Resolver transport", Kind = FieldKind.Choice, Choices = new[] { "auto", "udp", "tcp", "dot", "doh", "doh3", "doq" }, Default = "auto" },
                    new FieldSpec { Key = "preset", Label = "Config preset", Kind = FieldKind.Choice, Choices = new[] { "speed", "survival", "tcp-survival", "low-bandwidth" }, Default = "speed" },
                    port };
            case "patterniha":
                return new[] { name,
                    new FieldSpec { Key = "baseLink", Label = "Xray base profile (link)", Kind = FieldKind.Multiline, Required = true, Hint = "vless:// vmess:// trojan:// ss:// with TLS or Reality - supplies the UUID / password / keys" },
                    new FieldSpec { Key = "connectIp", Label = "Upstream IPv4 address", Required = true, Hint = "104.16.0.1" },
                    new FieldSpec { Key = "connectPort", Label = "Port", Kind = FieldKind.Number, Required = true, Default = "443" },
                    new FieldSpec { Key = "fakeSni", Label = "Website / real TLS SNI", Required = true, Hint = "cdn.example.com" },
                    new FieldSpec { Key = "listenPort", Label = "Local port", Kind = FieldKind.Number, Default = "40443", Advanced = true } };
            default: // mhrv
                return new[] { name,
                    new FieldSpec { Key = "mode", Label = "MHRV mode", Kind = FieldKind.Choice, Choices = new[] { "apps_script", "direct" }, Default = "apps_script" },
                    new FieldSpec { Key = "scriptUrl", Label = "Google Apps Script deployment URL or ID", Required = true, Hint = "https://script.google.com/macros/s/.../exec", ShowWhen = v => Get(v, "mode") != "direct" },
                    new FieldSpec { Key = "authKey", Label = "MHRV authentication key", Kind = FieldKind.Secret, Required = true, ShowWhen = v => Get(v, "mode") != "direct" },
                    new FieldSpec { Key = "googleIp", Label = "Google edge IPv4", Required = true, Hint = "216.239.38.120", Default = "216.239.38.120" },
                    new FieldSpec { Key = "frontDomain", Label = "Front SNI domain", Required = true, Hint = "www.google.com", Default = "www.google.com" },
                    new FieldSpec { Key = "sniHosts", Label = "SNI rotation pool (optional)", Hint = "www.google.com,mail.google.com", Advanced = true } };
        }
    }

    private static IReadOnlyList<FieldSpec> SlipNetFields(string mode, FieldSpec name)
    {
        var ssh = mode.EndsWith("_ssh", StringComparison.Ordinal);
        var kind = mode.Replace("_ssh", "");
        var list = new List<FieldSpec>
        {
            name,
            new() { Key = "domain", Label = "Tunnel domain", Required = true, Hint = "Domain configured on the tunnel server" },
            new() { Key = "resolvers", Label = "DNS resolver list", Kind = FieldKind.Multiline, Hint = "One resolver IP:port per line", Default = "1.1.1.1:53\n8.8.8.8:53" },
            new() { Key = "dnsTransport", Label = "DNS transport", Kind = FieldKind.Choice, Choices = new[] { "udp", "tcp", "dot", "doh" }, Default = "udp" },
            new() { Key = "resolverMode", Label = "Resolver strategy", Kind = FieldKind.Choice, Choices = new[] { "roundrobin", "fanout" }, Default = "roundrobin" },
            new() { Key = "keepAlive", Label = "Keep-alive (ms)", Kind = FieldKind.Number, Default = "5000", Advanced = true },
            new() { Key = "tcpListenPort", Label = "Local TCP port", Kind = FieldKind.Number, Default = "1080", Advanced = true },
            new() { Key = "dnsPayloadSize", Label = "DNS payload size", Kind = FieldKind.Number, Hint = "0 = automatic", Default = "0", Advanced = true },
        };
        if (kind == "ss")
        {
            list.Add(new() { Key = "socksUsername", Label = "SOCKS username", Hint = "Optional" });
            list.Add(new() { Key = "socksPassword", Label = "SOCKS password", Kind = FieldKind.Secret, Hint = "Optional" });
        }
        if (kind == "dnstt")
        {
            list.Add(new() { Key = "publicKey", Label = "DNSTT server public key", Kind = FieldKind.Secret, Required = true, Hint = "64 hexadecimal characters" });
            list.Add(new() { Key = "dnsttAuthoritative", Label = "Authoritative DNS mode", Kind = FieldKind.Choice, Choices = new[] { "off", "on" }, Default = "off", Advanced = true });
        }
        if (kind == "vaydns")
        {
            list.Add(new() { Key = "publicKey", Label = "Server public key (when required)", Kind = FieldKind.Secret, Hint = "Base64 or hexadecimal key" });
            list.Add(new() { Key = "vaydnsCompat", Label = "DNSTT compatibility", Kind = FieldKind.Choice, Choices = new[] { "off", "on" }, Default = "off", Advanced = true });
            list.Add(new() { Key = "vaydnsRecordType", Label = "DNS record type", Kind = FieldKind.Choice, Choices = new[] { "txt", "cname", "a", "aaaa", "mx", "ns", "srv" }, Default = "txt", Advanced = true });
            foreach (var (k, l, d) in new[] { ("vaydnsMaxQname", "Maximum QNAME length", "101"), ("vaydnsRps", "Queries per second (0 = auto)", "0"), ("vaydnsIdleTimeout", "Idle timeout (seconds)", "0"),
                ("vaydnsKeepalive", "VayDNS keep-alive (seconds)", "0"), ("vaydnsUdpTimeout", "UDP timeout (ms)", "0"), ("vaydnsMaxLabels", "Maximum data labels", "0"), ("vaydnsClientId", "Client ID size", "0") })
                list.Add(new() { Key = k, Label = l, Kind = FieldKind.Number, Default = d, Advanced = true });
        }
        if (kind == "soar")
        {
            list.Add(new() { Key = "publicKey", Label = "Soar Ed25519 public key", Kind = FieldKind.Secret, Required = true, Hint = "32-byte base64 or 64 hexadecimal characters" });
            list.Add(new() { Key = "soarDiscovery", Label = "Resolver discovery", Kind = FieldKind.Choice, Choices = new[] { "off", "on" }, Default = "off" });
            list.Add(new() { Key = "soarCountry", Label = "Discovery country", Kind = FieldKind.Choice, Choices = new[] { "", "IR", "RU", "CN" }, Default = "", Advanced = true });
            list.Add(new() { Key = "soarDiscoveryList", Label = "Discovery source", Kind = FieldKind.Choice, Choices = new[] { "soar", "app", "custom" }, Default = "soar", Advanced = true });
            list.Add(new() { Key = "soarDiscoveryCustom", Label = "Custom resolver candidates", Kind = FieldKind.Multiline, Hint = "IPv4 or IPv4:port; one per line", Advanced = true, ShowWhen = v => Get(v, "soarDiscoveryList") == "custom" });
            list.Add(new() { Key = "soarTcpMode", Label = "TCP port 53 mode", Kind = FieldKind.Choice, Choices = new[] { "auto", "on", "only", "off" }, Default = "auto", Advanced = true });
        }
        if (ssh)
        {
            list.Add(new() { Key = "sshHost", Label = "SSH server", Required = true, Hint = "SSH host or IP" });
            list.Add(new() { Key = "sshPort", Label = "SSH port", Kind = FieldKind.Number, Required = true, Default = "22" });
            list.Add(new() { Key = "sshUsername", Label = "SSH username", Required = true });
            list.Add(new() { Key = "sshAuthType", Label = "SSH authentication", Kind = FieldKind.Choice, Choices = new[] { "password", "key" }, Default = "password" });
            list.Add(new() { Key = "sshPassword", Label = "SSH password", Kind = FieldKind.Secret, ShowWhen = v => Get(v, "sshAuthType") != "key" });
            list.Add(new() { Key = "sshPrivateKey", Label = "SSH private key", Kind = FieldKind.Multiline, Hint = "OpenSSH private key", ShowWhen = v => Get(v, "sshAuthType") == "key" });
            list.Add(new() { Key = "sshKeyPassphrase", Label = "SSH key passphrase", Kind = FieldKind.Secret, ShowWhen = v => Get(v, "sshAuthType") == "key" });
            list.Add(new() { Key = "sshTls", Label = "SSH over TLS", Kind = FieldKind.Choice, Choices = new[] { "off", "on" }, Default = "off", Advanced = true });
            list.Add(new() { Key = "sshTlsSni", Label = "SSH TLS SNI", Hint = "Optional hostname", Advanced = true, ShowWhen = v => Get(v, "sshTls") == "on" });
            list.Add(new() { Key = "sshHttpProxyHost", Label = "HTTP CONNECT proxy host", Hint = "Optional", Advanced = true });
            list.Add(new() { Key = "sshHttpProxyPort", Label = "HTTP CONNECT proxy port", Kind = FieldKind.Number, Default = "8080", Advanced = true });
            list.Add(new() { Key = "sshHttpProxyCustomHost", Label = "HTTP CONNECT Host header", Hint = "Optional", Advanced = true });
            list.Add(new() { Key = "sshWebSocket", Label = "SSH over WebSocket", Kind = FieldKind.Choice, Choices = new[] { "off", "on" }, Default = "off", Advanced = true });
            list.Add(new() { Key = "sshWsPath", Label = "WebSocket path", Hint = "/", Default = "/", Advanced = true, ShowWhen = v => Get(v, "sshWebSocket") == "on" });
            list.Add(new() { Key = "sshWsTls", Label = "WebSocket TLS", Kind = FieldKind.Choice, Choices = new[] { "off", "on" }, Default = "off", Advanced = true, ShowWhen = v => Get(v, "sshWebSocket") == "on" });
            list.Add(new() { Key = "sshWsHost", Label = "WebSocket Host header", Hint = "Optional", Advanced = true, ShowWhen = v => Get(v, "sshWebSocket") == "on" });
            list.Add(new() { Key = "sshPayload", Label = "SSH payload prefix", Kind = FieldKind.Multiline, Hint = "Optional raw payload sent before SSH", Advanced = true });
        }
        return list;
    }

    // ------------------------------------------------------------------ build

    private static ManualResult BuildExtra(string protocol, IReadOnlyDictionary<string, string> v)
    {
        foreach (var f in ExtraFields(protocol))
            if (f.Required && Get(v, f.Key).Length == 0 && (f.ShowWhen == null || f.ShowWhen(v)))
                return Fail($"{f.Label} is required.", f.Key);
        if (protocol.StartsWith("slipnet-", StringComparison.Ordinal)) return BuildSlipNet(SlipMode(protocol), v);
        return protocol switch
        {
            "tirexnetdns" => BuildTirexNetDns(v),
            "dnschanger" => BuildDnsChanger(v),
            "thefeed" => BuildTheFeed(v),
            "openvpn" => BuildOpenVpn(v),
            "xray-json" => BuildXrayJson(v),
            "masterdns" => BuildMasterDns(v),
            "stormdns" => BuildTomlTunnel("stormdns", v),
            "cottendns" => BuildTomlTunnel("cottendns", v),
            "patterniha" => BuildPatterniha(v),
            _ => BuildMhrv(v),
        };
    }

    private static string B64Url(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    private static string B64(string text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text ?? ""));

    private static bool ValidHost(string h)
    {
        if (h.Length is 0 or > 253) return false;
        if (Regex.IsMatch(h, @"^\d{1,3}(\.\d{1,3}){3}$")) return h.Split('.').All(p => int.Parse(p, CultureInfo.InvariantCulture) <= 255);
        if (h.Contains(':')) return Regex.IsMatch(h, "^[0-9a-fA-F:]+$");
        return Regex.IsMatch(h, @"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$");
    }

    private static bool IsIpv4(string s) => Regex.IsMatch(s, @"^\d{1,3}(\.\d{1,3}){3}$") && s.Split('.').All(p => int.Parse(p, CultureInfo.InvariantCulture) <= 255);

    private static List<string> Lines(string text) =>
        text.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(x => !x.StartsWith('#')).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private static bool ResolverOk(string entry)
    {
        var e = entry;
        var slash = e.IndexOf('/');
        if (slash >= 0)
        {
            if (!int.TryParse(e[(slash + 1)..], out var bits) || bits is < 0 or > 128) return false;
            e = e[..slash];
        }
        if (e.StartsWith('['))
        {
            var close = e.IndexOf(']');
            return close > 1 && System.Net.IPAddress.TryParse(e[1..close], out _);
        }
        if (System.Net.IPAddress.TryParse(e, out _)) return true;
        var colon = e.LastIndexOf(':');
        return colon > 0 && e.Count(c => c == ':') == 1 && IsIpv4(e[..colon]) && int.TryParse(e[(colon + 1)..], out var p) && p is >= 1 and <= 65535;
    }

    private static bool? Int(IReadOnlyDictionary<string, string> v, string key, int def, int min, int max, out int value)
    {
        var t = Get(v, key);
        if (t.Length == 0) { value = def; return true; }
        value = 0;
        return int.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= min && value <= max;
    }

    private static ManualResult BuildMasterDns(IReadOnlyDictionary<string, string> v)
    {
        var domains = Lines(Get(v, "domains"));
        if (domains.Count == 0 || domains.Any(d => !ValidHost(d) || d.Contains(':') || IsIpv4(d))) return Fail("Enter tunnel domain names supplied by your MasterDNS server, not IP addresses.", "domains");
        if (!int.TryParse(Get(v, "encryption"), out var method) || method is < 0 or > 5) return Fail("Choose an encryption method from 0 to 5.", "encryption");
        var key = Get(v, "encryptionKey");
        if (method != 0 && (key.Length == 0 || key.Length > 512 || key.Contains('\n'))) return Fail("Enter the shared encryption key from the MasterDNS server.", "encryptionKey");
        var resolvers = Lines(Get(v, "resolvers"));
        if (resolvers.Count == 0 || resolvers.Any(r => !ResolverOk(r))) return Fail("Resolvers must be IPv4/IPv6 addresses (optionally :port or /CIDR), not host names.", "resolvers");
        if (Int(v, "listenPort", 18000, 1024, 65535, out var port) != true) return Fail("Local SOCKS5 port must be between 1024 and 65535.", "listenPort");
        if (Int(v, "workers", 4, 1, 32, out var workers) != true) return Fail("Workers must be between 1 and 32.", "workers");
        if (Int(v, "mtu", 1280, 576, 9000, out var mtu) != true) return Fail("MTU must be between 576 and 9000.", "mtu");
        var log = Get(v, "logLevel") is { Length: > 0 } l ? l.ToUpperInvariant() : "WARN";
        var name = Get(v, "name") is { Length: > 0 } n ? n : "MasterDNS";
        var json = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["name"] = name, ["domains"] = string.Join("\n", domains), ["encryption_method"] = method, ["encryption_key"] = key,
            ["resolvers"] = string.Join("\n", resolvers), ["listen_port"] = port, ["workers"] = workers, ["mtu"] = mtu, ["log_level"] = log,
        });
        return DnsResult("masterdns://" + B64Url(json));
    }

    private static string Toml(string s) => "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

    private static ManualResult BuildTomlTunnel(string kind, IReadOnlyDictionary<string, string> v)
    {
        var label = kind == "stormdns" ? "StormDNS" : "CottenDNS";
        var domains = Lines(Get(v, "domains"));
        if (domains.Count == 0 || domains.Any(d => !ValidHost(d) || d.Contains(':') || IsIpv4(d))) return Fail($"Enter tunnel domain names supplied by your {label} server, not IP addresses.", "domains");
        var key = Get(v, "encryptionKey");
        if (!int.TryParse(Get(v, "encryption"), out var method) || method is < 0 or > 5) return Fail("Choose an encryption method from 0 to 5.", "encryption");
        if (method != 0 && (key.Length == 0 || key.Length > 512 || key.Contains('\n'))) return Fail($"Enter the shared encryption key from the {label} server.", "encryptionKey");
        var resolvers = Lines(Get(v, "resolvers"));
        if (resolvers.Count == 0 || resolvers.Any(r => !ResolverOk(r))) return Fail("Enter valid IPv4 or IPv6 DNS resolver addresses, optionally followed by :port.", "resolvers");
        if (Int(v, "listenPort", 18000, 1024, 65535, out var port) != true) return Fail("Local SOCKS5 port must be between 1024 and 65535.", "listenPort");
        var sb = new StringBuilder();
        sb.Append("DOMAINS = [").Append(string.Join(", ", domains.Select(Toml))).Append("]\n");
        sb.Append("DATA_ENCRYPTION_METHOD = ").Append(method).Append('\n');
        sb.Append("ENCRYPTION_KEY = ").Append(Toml(key)).Append('\n');
        sb.Append("PROTOCOL_TYPE = \"SOCKS5\"\nLISTEN_IP = \"127.0.0.1\"\nLISTEN_PORT = ").Append(port).Append('\n');
        sb.Append("STARTUP_MODE = \"resolvers\"\n");
        if (kind == "cottendns")
        {
            var mode = Get(v, "tunnelMode") is { Length: > 0 } m ? m : "legacy";
            var transport = Get(v, "resolverTransport") is { Length: > 0 } t ? t : "auto";
            var preset = Get(v, "preset") is { Length: > 0 } pr ? pr : "speed";
            if ((transport is "doh3" or "doq") && mode != "cottenmax") return Fail("HTTP/3 and DoQ resolver transports need CottenMax mode.", "resolverTransport");
            sb.Append("CONFIG_PRESET = ").Append(Toml(preset)).Append("\nRESOLVER_TRANSPORT = ").Append(Toml(transport)).Append("\nTUNNEL_MODE = ").Append(Toml(mode)).Append('\n');
        }
        else
        {
            sb.Append("SOCKS5_AUTH = false\nRX_TX_WORKERS = 2\nTUNNEL_PROCESS_WORKERS = 2\nLOG_TO_FILE = true\n");
        }
        var name = Get(v, "name") is { Length: > 0 } n ? n : (kind == "stormdns" ? "DNS Tunnel" : "CottenDNS");
        var json = JsonSerializer.Serialize(new Dictionary<string, object> { ["name"] = name, ["client_config"] = sb.ToString().TrimEnd(), ["resolvers"] = string.Join("\n", resolvers) });
        return DnsResult(kind + "://" + B64Url(json));
    }

    private static ManualResult DnsResult(string link)
    {
        if (!DnsTunnelProfile.TryCreate(link, out _, out var err)) return Fail(err);
        return new ManualResult { Raw = link, Kind = "dns" };
    }

    private static ManualResult BuildMhrv(IReadOnlyDictionary<string, string> v)
    {
        var mode = Get(v, "mode") is { Length: > 0 } m ? m : "apps_script";
        if (mode is not ("apps_script" or "direct")) return Fail("Choose a supported MHRV mode.", "mode");
        var googleIp = Get(v, "googleIp");
        if (!ValidHost(googleIp) || googleIp.Contains(':')) return Fail("Enter a valid Google edge IPv4 address or host.", "googleIp");
        var front = Get(v, "frontDomain");
        if (!ValidHost(front) || Regex.IsMatch(front, "^[0-9.]+$")) return Fail("Enter a valid front SNI domain.", "frontDomain");
        var cfg = new Dictionary<string, object>
        {
            ["mode"] = mode, ["listen_host"] = "127.0.0.1", ["listen_port"] = 8080, ["socks5_port"] = 1081, ["google_ip"] = googleIp,
            ["front_domain"] = front, ["verify_ssl"] = true, ["fetch_ips_from_api"] = false, ["max_ips_to_scan"] = 20,
        };
        if (mode == "apps_script")
        {
            var input = Get(v, "scriptUrl");
            const string marker = "/macros/s/";
            var id = input.Contains(marker) ? input[(input.IndexOf(marker, StringComparison.Ordinal) + marker.Length)..] : input;
            id = id.Split('/')[0].Split('?')[0];
            if (!Regex.IsMatch(id, "^[A-Za-z0-9_-]{10,}$")) return Fail("Enter a valid Apps Script deployment URL or deployment ID.", "scriptUrl");
            var key = Get(v, "authKey");
            if (key.Length < 16) return Fail("The MHRV authentication key must be at least 16 characters.", "authKey");
            cfg["script_ids"] = new[] { id };
            cfg["auth_key"] = key;
        }
        var snis = Lines(Get(v, "sniHosts"));
        if (snis.Any(s => !ValidHost(s) || Regex.IsMatch(s, "^[0-9.]+$"))) return Fail("SNI pool entries must be valid hostnames.", "sniHosts");
        if (snis.Count > 0) cfg["sni_hosts"] = snis.ToArray();
        var name = Get(v, "name") is { Length: > 0 } n ? n : "MHRV";
        var link = "mhrv-rs://" + B64Url(JsonSerializer.Serialize(new Dictionary<string, object> { ["name"] = name, ["config"] = cfg }));
        return new ManualResult { Raw = link };
    }

    private static ManualResult BuildPatterniha(IReadOnlyDictionary<string, string> v)
    {
        var baseLink = Get(v, "baseLink").Split('\n')[0].Trim();
        if (!ProfileParser.TryParseEndpoint(baseLink, out var ep, out var err) || ep == null) return Fail("The base profile is not a valid Xray link: " + err, "baseLink");
        if (!string.Equals(ep.Security, "tls", StringComparison.OrdinalIgnoreCase) && !string.Equals(ep.Security, "reality", StringComparison.OrdinalIgnoreCase))
            return Fail("Choose a VLESS, VMess, Trojan or Shadowsocks profile with TLS or Reality as the base.", "baseLink");
        var ip = Get(v, "connectIp");
        if (!IsIpv4(ip)) return Fail("Enter a valid upstream IPv4 address.", "connectIp");
        if (Int(v, "connectPort", 443, 1, 65535, out var port) != true) return Fail("Port must be between 1 and 65535.", "connectPort");
        var site = Get(v, "fakeSni");
        try { if (site.Contains("://")) site = new Uri(site).Host; } catch (UriFormatException) { return Fail("Enter a valid website / SNI.", "fakeSni"); }
        site = site.Split('/')[0].Trim().TrimEnd('.').ToLowerInvariant();
        if (site.Length > 253 || site.Split('.').Length < 2 || !site.Split('.').All(p => Regex.IsMatch(p, "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"))) return Fail("Enter a valid website / SNI.", "fakeSni");
        if (Int(v, "listenPort", 40443, 1024, 65535, out var lport) != true) return Fail("Local port must be between 1024 and 65535.", "listenPort");
        ep.Sni = site;
        string withSni;
        try { withSni = ProfileParser.FormatEndpoint(ep); } catch (Exception e) when (e is ArgumentException or InvalidOperationException) { return Fail("Could not set the SNI on this profile."); }
        var name = Get(v, "name") is { Length: > 0 } n ? n : (string.IsNullOrEmpty(ep.Name) ? "Patterniha" : ep.Name + " • Patterniha");
        var json = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["name"] = name, ["base_profile"] = withSni, ["connect_ip"] = ip, ["connect_port"] = port, ["fake_sni"] = site, ["listen_port"] = lport,
        });
        return new ManualResult { Raw = "snispoof://" + B64Url(json) };
    }

    // SlipNet v30 share record (same layout as the Android builder).
    private static ManualResult BuildSlipNet(string mode, IReadOnlyDictionary<string, string> v)
    {
        var ssh = mode.EndsWith("_ssh", StringComparison.Ordinal);
        var kind = mode.Replace("_ssh", "");
        var name = Get(v, "name") is { Length: > 0 } nm ? nm : "SlipNet";
        var domain = Get(v, "domain").TrimEnd('.');
        if (!ValidHost(domain) || domain.Contains(':') || IsIpv4(domain)) return Fail("Enter the tunnel domain configured on the server.", "domain");
        var publicKey = Get(v, "publicKey");
        if (kind == "dnstt" && !Regex.IsMatch(publicKey, "^[0-9a-fA-F]{64}$")) return Fail("DNSTT public key must contain exactly 64 hexadecimal characters.", "publicKey");
        if (kind == "soar")
        {
            var okKey = Regex.IsMatch(publicKey, "^[0-9a-fA-F]{64}$");
            if (!okKey) { try { okKey = Convert.FromBase64String(publicKey).Length == 32; } catch (FormatException) { okKey = false; } }
            if (!okKey) return Fail("Soar key must be a 32-byte Ed25519 key in base64 or hexadecimal form.", "publicKey");
        }
        var resolvers = new List<(string Ip, int Port)>();
        foreach (var line in Get(v, "resolvers").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith('#') || line.StartsWith('[')) continue;
            var parts = line.Split(':');
            if (parts.Length is < 1 or > 2 || !IsIpv4(parts[0].Trim())) continue;
            var port = 53;
            if (parts.Length == 2 && !int.TryParse(parts[1], out port)) continue;
            if (port is < 1 or > 65535) continue;
            if (!resolvers.Any(r => r.Ip == parts[0].Trim() && r.Port == port)) resolvers.Add((parts[0].Trim(), port));
        }
        var discovery = Get(v, "soarDiscovery") == "on";
        if (kind == "soar" && !discovery && resolvers.Count == 0) return Fail("Add at least one resolver or enable Soar resolver discovery.", "resolvers");
        if (kind != "soar" && resolvers.Count == 0) return Fail("Add at least one resolver IP:port entry.", "resolvers");
        var transport = Get(v, "dnsTransport") is { Length: > 0 } tr ? tr.ToLowerInvariant() : "udp";
        if (transport is not ("udp" or "tcp" or "dot" or "doh")) return Fail("Choose UDP, TCP, DoT or DoH.", "dnsTransport");
        if (kind == "dnstt" && transport == "doh") return Fail("DNSTT does not support DoH in the current SlipNet runtime. Choose UDP, TCP or DoT.", "dnsTransport");
        var resolverMode = Get(v, "resolverMode") is { Length: > 0 } rm ? rm : "roundrobin";
        if (resolverMode is not ("roundrobin" or "fanout")) return Fail("Choose a valid resolver strategy.", "resolverMode");
        if (Int(v, "tcpListenPort", 1080, 1, 65535, out var localPort) != true) return Fail("Local TCP port must be between 1 and 65535.", "tcpListenPort");
        if (Int(v, "keepAlive", 5000, 250, 120000, out var keepAlive) != true) return Fail("Keep-alive must be between 250 and 120000 ms.", "keepAlive");
        if (Int(v, "dnsPayloadSize", 0, 0, 65535, out var payload) != true) return Fail("DNS payload size must be between 0 and 65535.", "dnsPayloadSize");
        string sshHost = "", sshUser = "", sshPass = "", sshKey = "", sshPhrase = "", sshAuth = "password";
        var sshPort = 22;
        if (ssh)
        {
            sshHost = Get(v, "sshHost");
            if (!ValidHost(sshHost)) return Fail("Enter a valid SSH host or IP address.", "sshHost");
            if (Int(v, "sshPort", 22, 1, 65535, out sshPort) != true) return Fail("SSH port must be between 1 and 65535.", "sshPort");
            sshUser = Get(v, "sshUsername");
            if (sshUser.Length == 0 || sshUser.Any(c => c is '|' or '\n' or '\r')) return Fail("Enter the SSH username.", "sshUsername");
            sshAuth = Get(v, "sshAuthType") is { Length: > 0 } a ? a : "password";
            sshPass = v.TryGetValue("sshPassword", out var sp) ? sp ?? "" : "";
            sshKey = Get(v, "sshPrivateKey");
            sshPhrase = v.TryGetValue("sshKeyPassphrase", out var kp) ? kp ?? "" : "";
            if (sshAuth == "password" && sshPass.Length == 0) return Fail("Enter the SSH password.", "sshPassword");
            if (sshAuth == "key" && !sshKey.Contains("BEGIN") && sshKey.Length < 64) return Fail("Paste a valid OpenSSH private key.", "sshPrivateKey");
        }
        var vayType = Get(v, "vaydnsRecordType") is { Length: > 0 } vt ? vt.ToLowerInvariant() : "txt";
        if (vayType is not ("txt" or "cname" or "a" or "aaaa" or "mx" or "ns" or "srv")) return Fail("Choose a supported VayDNS record type.", "vaydnsRecordType");
        if (Int(v, "vaydnsMaxQname", 101, 64, 255, out var maxQ) != true) return Fail("Maximum QNAME length must be between 64 and 255.", "vaydnsMaxQname");
        if (Int(v, "vaydnsRps", 0, 0, 1000, out var rps) != true) return Fail("Queries per second must be between 0 and 1000.", "vaydnsRps");
        if (Int(v, "vaydnsIdleTimeout", 0, 0, 86400, out var idle) != true) return Fail("Idle timeout must be between 0 and 86400 seconds.", "vaydnsIdleTimeout");
        if (Int(v, "vaydnsKeepalive", 0, 0, 3600, out var vka) != true) return Fail("VayDNS keep-alive must be between 0 and 3600 seconds.", "vaydnsKeepalive");
        if (Int(v, "vaydnsUdpTimeout", 0, 0, 60000, out var udpT) != true) return Fail("UDP timeout must be between 0 and 60000 ms.", "vaydnsUdpTimeout");
        if (Int(v, "vaydnsMaxLabels", 0, 0, 128, out var labels) != true) return Fail("Maximum data labels must be between 0 and 128.", "vaydnsMaxLabels");
        if (Int(v, "vaydnsClientId", 0, 0, 32, out var cid) != true) return Fail("Client ID size must be between 0 and 32.", "vaydnsClientId");
        var sshTls = ssh && Get(v, "sshTls") == "on";
        var sshWs = ssh && Get(v, "sshWebSocket") == "on";
        var wsPath = Get(v, "sshWsPath") is { Length: > 0 } wp ? wp : "/";
        if (wsPath.Length > 512 || wsPath.Contains('|')) return Fail("WebSocket path is too long or contains an invalid character.", "sshWsPath");
        var custom = string.Join(",", Lines(Get(v, "soarDiscoveryCustom")));
        var source = Get(v, "soarDiscoveryList") is { Length: > 0 } ds ? ds : "soar";
        if (kind == "soar" && source is not ("soar" or "app" or "custom")) return Fail("Choose a valid Soar discovery source.", "soarDiscoveryList");
        if (kind == "soar" && discovery && source == "custom" && (custom.Length == 0 || custom.Split(',').Any(e => !IsIpv4(e.Split(':')[0])))) return Fail("Add valid resolver IP addresses to the custom discovery list.", "soarDiscoveryCustom");

        var f = new string[84];
        for (var i = 0; i < f.Length; i++) f[i] = "";
        void Set(int i, string value) => f[i] = (value ?? "").Replace("|", "").Replace('\r', ' ').Replace('\n', ' ');
        string C(int n) => n.ToString(CultureInfo.InvariantCulture);
        Set(0, "30"); Set(1, mode); Set(2, name); Set(3, domain);
        Set(4, string.Join(",", resolvers.Select(r => $"{r.Ip}:{r.Port}:0")));
        Set(5, "0"); Set(6, C(keepAlive)); Set(7, "bbr"); Set(8, C(localPort)); Set(9, "127.0.0.1"); Set(10, "0"); Set(11, publicKey);
        Set(12, kind == "ss" ? Get(v, "socksUsername") : ""); Set(13, kind == "ss" && v.TryGetValue("socksPassword", out var sk) ? sk ?? "" : "");
        Set(14, ssh ? "1" : "0"); Set(15, sshUser); Set(16, sshPass); Set(17, C(sshPort)); Set(18, "0"); Set(19, sshHost); Set(20, "0");
        Set(21, "https://dns.google/dns-query"); Set(22, transport); Set(23, sshAuth); Set(24, B64(sshKey)); Set(25, B64(sshPhrase)); Set(26, "");
        Set(27, kind == "dnstt" && Get(v, "dnsttAuthoritative") == "on" ? "1" : "0");
        Set(28, "443"); Set(31, "0"); Set(33, "0"); Set(34, "0"); Set(36, "0"); Set(38, "0"); Set(39, C(payload)); Set(40, C(localPort));
        Set(41, kind == "vaydns" && Get(v, "vaydnsCompat") == "on" ? "1" : "0");
        Set(42, kind == "vaydns" ? vayType : "txt"); Set(43, kind == "vaydns" ? C(maxQ) : "101"); Set(44, kind == "vaydns" ? C(rps) : "0");
        Set(45, kind == "vaydns" ? C(idle) : "0"); Set(46, kind == "vaydns" ? C(vka) : "0"); Set(47, kind == "vaydns" ? C(udpT) : "0");
        Set(48, kind == "vaydns" ? C(labels) : "0"); Set(49, kind == "vaydns" ? C(cid) : "0");
        Set(50, sshTls ? "1" : "0"); Set(51, Get(v, "sshTlsSni")); Set(52, Get(v, "sshHttpProxyHost"));
        Set(53, Int(v, "sshHttpProxyPort", 8080, 1, 65535, out var hp) == true ? C(hp) : "8080"); Set(54, Get(v, "sshHttpProxyCustomHost"));
        Set(55, sshWs ? "1" : "0"); Set(56, wsPath); Set(57, sshWs && Get(v, "sshWsTls") == "on" ? "1" : "0"); Set(58, Get(v, "sshWsHost"));
        Set(59, B64(v.TryGetValue("sshPayload", out var pl) ? pl ?? "" : "")); Set(60, resolverMode); Set(61, "2"); Set(62, "");
        Set(63, "tls"); Set(64, "ws"); Set(65, "/"); Set(66, ""); Set(67, "443"); Set(68, "1"); Set(69, "micro"); Set(70, "300"); Set(71, "");
        Set(72, "0"); Set(73, "1"); Set(74, "0"); Set(75, "8"); Set(76, ""); Set(77, "0"); Set(78, "");
        Set(79, kind == "soar" && discovery ? "1" : "0"); Set(80, kind == "soar" ? Get(v, "soarCountry").ToUpperInvariant() : "");
        Set(81, kind == "soar" ? (Get(v, "soarTcpMode") is { Length: > 0 } tm ? tm : "auto") : "auto"); Set(82, kind == "soar" ? source : "soar");
        Set(83, kind == "soar" ? custom : "");
        var link = "slipnet://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Join("|", f)));
        if (SlipNetProfile.TryParse(link, out var p, out _) && p != null && SlipNetProfile.UnsupportedReason(p) == null)
            return new ManualResult { Raw = link };
        return new ManualResult { Raw = link, Kind = "link", Note = "This SlipNet type (Slipstream / Soar + SSH) only runs in the Android app; the Windows SlipNet runtime cannot open it. The link is valid: copy it into Android." };
    }
}
