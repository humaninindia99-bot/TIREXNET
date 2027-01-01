using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace TIREXNET.Core.Parsing;

/// <summary>SlipNet, MasterDNS/StormDNS/CottenDNS, MHRV, Patterniha, OpenVPN and Xray JSON decoders.</summary>
public static partial class StructuredDecoder
{
    // ------------------------------------------------------------------ SlipNet

    private static readonly Dictionary<string, string> SlipModeToProtocol = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ss"] = "slipnet-ss", ["slipstream"] = "slipnet-ss",
        ["ss_ssh"] = "slipnet-ss-ssh", ["slipstream_ssh"] = "slipnet-ss-ssh",
        ["dnstt"] = "slipnet-dnstt", ["dnstt_ssh"] = "slipnet-dnstt-ssh",
        ["vaydns"] = "slipnet-vaydns", ["vaydns_ssh"] = "slipnet-vaydns-ssh",
        ["soar"] = "slipnet-soar", ["soar_ssh"] = "slipnet-soar-ssh",
    };

    /// <summary>Record indices the named fields write; every other index is a preserved field.</summary>
    private static readonly HashSet<int> SlipMappedIndices = new()
    {
        0, 1, 2, 3, 4, 6, 8, 11, 12, 13, 15, 16, 17, 19, 22, 23, 24, 25, 27, 39,
        41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60,
        79, 80, 81, 82, 83,
    };

    private static DecodedProfile DecodeSlipNet(string raw)
    {
        var text = raw.Trim();
        var note = "";
        if (text.StartsWith("slipnet-enc://", StringComparison.OrdinalIgnoreCase))
        {
            if (!SlipNetProfile.TryDecryptEncToPlainFields(text, out var plain, out var encErr))
                throw new ArgumentException(encErr);
            text = "slipnet://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(plain)).TrimEnd('=');
            note = "Decrypted from slipnet-enc://; saving writes a plain slipnet:// link.";
        }
        if (!SlipNetProfile.TryParse(text, out var sn, out var err) || sn == null)
            throw new ArgumentException(err);
        var f = sn.Fields.ToList();
        while (f.Count < 84) f.Add("");
        string At(int i) => i < f.Count ? f[i] ?? "" : "";
        string On(int i) => At(i) == "1" ? "on" : "off";
        string Unb64(int i) => ProfileParser.TryDecodeBase64(At(i), out var s) ? s : At(i);

        var tunnel = At(1).Trim();
        var knownMode = SlipModeToProtocol.TryGetValue(tunnel, out var protocolId);
        var fields = knownMode
            ? ManualProfile.Fields(protocolId!).ToList()
            : new List<FieldSpec>
            {
                new() { Key = "name", Label = "Profile name" },
                new() { Key = "domain", Label = "Tunnel domain" },
                new() { Key = "resolvers", Label = "DNS resolver list", Kind = FieldKind.Multiline },
            };
        fields.Insert(0, new FieldSpec
        {
            Key = "tunnelType", Label = "Tunnel type", Required = true,
            Hint = "ss, dnstt, vaydns, soar, … (record field 1)",
        });
        var values = knownMode ? ManualProfile.Defaults(protocolId!) : new Dictionary<string, string>(StringComparer.Ordinal);
        values["tunnelType"] = tunnel;
        values["name"] = At(2);
        values["domain"] = At(3);
        values["resolvers"] = string.Join("\n", At(4)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(entry =>
            {
                var parts = entry.Split(':');
                return parts.Length >= 2 && parts[0].Length > 0 ? parts[0] + ":" + parts[1] :
                    parts.Length == 1 && parts[0].Length > 0 ? parts[0] + ":53" : entry;
            }));
        values["dnsTransport"] = At(22) is { Length: > 0 } dt ? dt : "udp";
        values["resolverMode"] = At(60) is { Length: > 0 } rm ? rm : "roundrobin";
        values["keepAlive"] = At(6) is { Length: > 0 } ka ? ka : "5000";
        values["tcpListenPort"] = At(8) is { Length: > 0 } lp ? lp : "1080";
        values["dnsPayloadSize"] = At(39) is { Length: > 0 } ps ? ps : "0";
        values["socksUsername"] = At(12);
        values["socksPassword"] = At(13);
        values["publicKey"] = At(11);
        values["dnsttAuthoritative"] = On(27);
        values["sshUsername"] = At(15);
        values["sshPassword"] = At(16);
        values["sshPort"] = At(17) is { Length: > 0 } sp ? sp : "22";
        values["sshHost"] = At(19);
        values["sshAuthType"] = At(23) is { Length: > 0 } at ? at : "password";
        values["sshPrivateKey"] = Unb64(24);
        values["sshKeyPassphrase"] = Unb64(25);
        values["sshTls"] = On(50);
        values["sshTlsSni"] = At(51);
        values["sshHttpProxyHost"] = At(52);
        values["sshHttpProxyPort"] = At(53) is { Length: > 0 } hp ? hp : "8080";
        values["sshHttpProxyCustomHost"] = At(54);
        values["sshWebSocket"] = On(55);
        values["sshWsPath"] = At(56) is { Length: > 0 } wp ? wp : "/";
        values["sshWsTls"] = On(57);
        values["sshWsHost"] = At(58);
        values["sshPayload"] = Unb64(59);
        values["vaydnsCompat"] = On(41);
        values["vaydnsRecordType"] = At(42) is { Length: > 0 } vt ? vt : "txt";
        values["vaydnsMaxQname"] = At(43) is { Length: > 0 } mq ? mq : "101";
        values["vaydnsRps"] = At(44) is { Length: > 0 } rps ? rps : "0";
        values["vaydnsIdleTimeout"] = At(45) is { Length: > 0 } idle ? idle : "0";
        values["vaydnsKeepalive"] = At(46) is { Length: > 0 } vka ? vka : "0";
        values["vaydnsUdpTimeout"] = At(47) is { Length: > 0 } udp ? udp : "0";
        values["vaydnsMaxLabels"] = At(48) is { Length: > 0 } ml ? ml : "0";
        values["vaydnsClientId"] = At(49) is { Length: > 0 } cid ? cid : "0";
        values["soarDiscovery"] = On(79);
        values["soarCountry"] = At(80);
        values["soarTcpMode"] = At(81) is { Length: > 0 } tm ? tm : "auto";
        values["soarDiscoveryList"] = At(82) is { Length: > 0 } dl ? dl : "soar";
        values["soarDiscoveryCustom"] = At(83);
        // Version + every unmapped record field, preserved and editable.
        fields.Add(Preserved("preserved:slip:0", "Record version (field 0)"));
        values["preserved:slip:0"] = At(0);
        for (var i = 0; i < f.Count; i++)
        {
            if (SlipMappedIndices.Contains(i)) continue;
            var key = $"preserved:slip:{i}";
            fields.Add(Preserved(key, $"Record field {i}", secret: i is 62));
            values[key] = At(i);
        }
        var unsupported = SlipNetProfile.UnsupportedReason(sn);
        return new DecodedProfile
        {
            ProtocolId = knownMode ? protocolId! : "slipnet-" + tunnel.ToLowerInvariant(),
            Label = "SlipNet · " + (tunnel.Length > 0 ? tunnel : "profile"),
            Fields = fields,
            Values = values,
            OriginalRaw = raw,
            SlipFields = f.ToArray(),
            Note = note.Length > 0 ? note : unsupported ?? "",
        };
    }

    private static ManualResult RebuildSlipNet(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var f = (d.SlipFields ?? Array.Empty<string>()).ToList();
        while (f.Count < 84) f.Add("");
        void Set(int i, string value) => f[i] = (value ?? "").Replace("|", "").Replace('\r', ' ').Replace('\n', ' ');
        string B64(string key) => Convert.ToBase64String(Encoding.UTF8.GetBytes(RawGet(values, key)));
        Set(0, Get(values, "preserved:slip:0") is { Length: > 0 } ver ? ver : "30");
        Set(1, Get(values, "tunnelType"));
        Set(2, Get(values, "name") is { Length: > 0 } n ? n : "SlipNet");
        Set(3, Get(values, "domain"));
        // Keep the original resolver entries (incl. their third component) when untouched.
        if (!d.OriginalValues.TryGetValue("resolvers", out var originalResolvers) ||
            originalResolvers != RawGet(values, "resolvers"))
        {
            var resolvers = RawGet(values, "resolvers")
                .Split(new[] { '\n', '\r', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(entry =>
                {
                    var parts = entry.Split(':');
                    return parts.Length >= 3 ? entry :
                        parts.Length == 2 ? entry + ":0" : entry + ":53:0";
                });
            Set(4, string.Join(",", resolvers));
        }
        if (values.ContainsKey("keepAlive")) Set(6, Get(values, "keepAlive"));
        if (values.ContainsKey("tcpListenPort")) Set(8, Get(values, "tcpListenPort"));
        if (values.ContainsKey("publicKey")) Set(11, Get(values, "publicKey"));
        if (values.ContainsKey("socksUsername")) Set(12, Get(values, "socksUsername"));
        if (values.ContainsKey("socksPassword")) Set(13, RawGet(values, "socksPassword"));
        if (values.ContainsKey("sshUsername")) Set(15, Get(values, "sshUsername"));
        if (values.ContainsKey("sshPassword")) Set(16, RawGet(values, "sshPassword"));
        if (values.ContainsKey("sshPort")) Set(17, Get(values, "sshPort"));
        if (values.ContainsKey("sshHost")) Set(19, Get(values, "sshHost"));
        if (values.ContainsKey("dnsTransport")) Set(22, Get(values, "dnsTransport"));
        if (values.ContainsKey("sshAuthType")) Set(23, Get(values, "sshAuthType"));
        if (values.ContainsKey("sshPrivateKey")) Set(24, B64("sshPrivateKey"));
        if (values.ContainsKey("sshKeyPassphrase")) Set(25, B64("sshKeyPassphrase"));
        if (values.ContainsKey("dnsttAuthoritative")) Set(27, Get(values, "dnsttAuthoritative") == "on" ? "1" : "0");
        if (values.ContainsKey("dnsPayloadSize")) Set(39, Get(values, "dnsPayloadSize"));
        if (values.ContainsKey("vaydnsCompat")) Set(41, Get(values, "vaydnsCompat") == "on" ? "1" : "0");
        if (values.ContainsKey("vaydnsRecordType")) Set(42, Get(values, "vaydnsRecordType"));
        if (values.ContainsKey("vaydnsMaxQname")) Set(43, Get(values, "vaydnsMaxQname"));
        if (values.ContainsKey("vaydnsRps")) Set(44, Get(values, "vaydnsRps"));
        if (values.ContainsKey("vaydnsIdleTimeout")) Set(45, Get(values, "vaydnsIdleTimeout"));
        if (values.ContainsKey("vaydnsKeepalive")) Set(46, Get(values, "vaydnsKeepalive"));
        if (values.ContainsKey("vaydnsUdpTimeout")) Set(47, Get(values, "vaydnsUdpTimeout"));
        if (values.ContainsKey("vaydnsMaxLabels")) Set(48, Get(values, "vaydnsMaxLabels"));
        if (values.ContainsKey("vaydnsClientId")) Set(49, Get(values, "vaydnsClientId"));
        if (values.ContainsKey("sshTls")) Set(50, Get(values, "sshTls") == "on" ? "1" : "0");
        if (values.ContainsKey("sshTlsSni")) Set(51, Get(values, "sshTlsSni"));
        if (values.ContainsKey("sshHttpProxyHost")) Set(52, Get(values, "sshHttpProxyHost"));
        if (values.ContainsKey("sshHttpProxyPort")) Set(53, Get(values, "sshHttpProxyPort"));
        if (values.ContainsKey("sshHttpProxyCustomHost")) Set(54, Get(values, "sshHttpProxyCustomHost"));
        if (values.ContainsKey("sshWebSocket")) Set(55, Get(values, "sshWebSocket") == "on" ? "1" : "0");
        if (values.ContainsKey("sshWsPath")) Set(56, Get(values, "sshWsPath"));
        if (values.ContainsKey("sshWsTls")) Set(57, Get(values, "sshWsTls") == "on" ? "1" : "0");
        if (values.ContainsKey("sshWsHost")) Set(58, Get(values, "sshWsHost"));
        if (values.ContainsKey("sshPayload")) Set(59, B64("sshPayload"));
        if (values.ContainsKey("resolverMode")) Set(60, Get(values, "resolverMode"));
        if (values.ContainsKey("soarDiscovery")) Set(79, Get(values, "soarDiscovery") == "on" ? "1" : "0");
        if (values.ContainsKey("soarCountry")) Set(80, Get(values, "soarCountry").ToUpperInvariant());
        if (values.ContainsKey("soarTcpMode")) Set(81, Get(values, "soarTcpMode"));
        if (values.ContainsKey("soarDiscoveryList")) Set(82, Get(values, "soarDiscoveryList"));
        if (values.ContainsKey("soarDiscoveryCustom")) Set(83, Get(values, "soarDiscoveryCustom"));
        foreach (var kv in values)
        {
            if (!kv.Key.StartsWith("preserved:slip:", StringComparison.Ordinal)) continue;
            if (!int.TryParse(kv.Key["preserved:slip:".Length..], out var index) || index <= 0) continue;
            while (f.Count <= index) f.Add("");
            f[index] = kv.Value ?? "";
        }
        // Trim only trailing empty fields beyond the original length.
        var originalLength = d.SlipFields?.Length ?? 84;
        while (f.Count > originalLength && f[^1].Length == 0) f.RemoveAt(f.Count - 1);
        var link = "slipnet://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Join("|", f)));
        if (!SlipNetProfile.TryParse(link, out var parsed, out var err) || parsed == null)
            return Fail(err);
        var unsupported = SlipNetProfile.UnsupportedReason(parsed);
        return unsupported == null
            ? new ManualResult { Raw = link }
            : new ManualResult { Raw = link, Kind = "link", Note = unsupported };
    }

    // ------------------------------------------------------------------ MasterDNS / StormDNS / CottenDNS

    private static DecodedProfile DecodeMasterDns(string raw)
    {
        var json = WrapperJson(raw, "masterdns://");
        var fields = ManualProfile.Fields("masterdns").ToList();
        var values = ManualProfile.Defaults("masterdns");
        values["name"] = JsonText(json["name"]) is { Length: > 0 } n ? n : "MasterDNS";
        values["domains"] = JsonText(json["domains"]);
        values["encryption"] = JsonText(json["encryption_method"]) is { Length: > 0 } e ? e : "1";
        values["encryptionKey"] = JsonText(json["encryption_key"]);
        values["resolvers"] = JsonText(json["resolvers"]);
        values["listenPort"] = JsonText(json["listen_port"]) is { Length: > 0 } p ? p : "18000";
        values["workers"] = JsonText(json["workers"]) is { Length: > 0 } w ? w : "4";
        values["mtu"] = JsonText(json["mtu"]) is { Length: > 0 } m ? m : "1280";
        values["logLevel"] = JsonText(json["log_level"]) is { Length: > 0 } l ? l : "WARN";
        var known = new HashSet<string>(StringComparer.Ordinal)
            { "name", "domains", "encryption_method", "encryption_key", "resolvers", "listen_port", "workers", "mtu", "log_level" };
        AddPreservedJsonFields(fields, values, json, "masterdns:", known);
        return new DecodedProfile
        {
            ProtocolId = "masterdns", Label = "MasterDNS", Fields = fields, Values = values,
            OriginalRaw = raw, BaseJson = json,
        };
    }

    private static ManualResult RebuildMasterDns(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var built = ManualProfile.Build("masterdns", values);
        if (!built.Ok) return built;
        var json = WrapperJson(built.Raw!, "masterdns://");
        ApplyPreservedJson(json, values, "masterdns:");
        return new ManualResult { Raw = "masterdns://" + B64Url(json.ToJsonString()), Kind = "dns" };
    }

    private static string TomlRaw(string config, string key)
    {
        var match = Regex.Match(config, @"(?im)^\s*" + Regex.Escape(key) + @"\s*=\s*(.+?)\s*$");
        return match.Success ? match.Groups[1].Value.Trim() : "";
    }

    private static string TomlString(string config, string key)
    {
        var raw = TomlRaw(config, key);
        if (raw.Length >= 2 && raw[0] == '"' && raw[^1] == '"')
            return raw[1..^1].Replace("\\\"", "\"").Replace("\\\\", "\\");
        return raw;
    }

    private static string TomlDomains(string config)
    {
        var raw = TomlRaw(config, "DOMAINS");
        return string.Join("\n", Regex.Matches(raw, "\"([^\"]+)\"").Select(m => m.Groups[1].Value));
    }

    private static string SetTomlLine(string config, string key, string rawValue)
    {
        var rx = new Regex(@"(?im)^\s*" + Regex.Escape(key) + @"\s*=.*$");
        var line = key + " = " + rawValue;
        return rx.IsMatch(config) ? rx.Replace(config, line.Replace("$", "$$"), 1)
            : config.TrimEnd() + "\n" + line + "\n";
    }

    private static string TomlQuote(string s) =>
        "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

    private static DecodedProfile DecodeTomlTunnel(string raw, string protocol)
    {
        var json = WrapperJson(raw, protocol + "://");
        var config = JsonText(json["client_config"]);
        if (config.Length == 0)
            throw new ArgumentException($"{protocol} profile has no client_config.");
        var fields = ManualProfile.Fields(protocol).ToList();
        var values = ManualProfile.Defaults(protocol);
        values["name"] = JsonText(json["name"]) is { Length: > 0 } n ? n : protocol;
        values["domains"] = TomlDomains(config);
        values["encryption"] = TomlRaw(config, "DATA_ENCRYPTION_METHOD") is { Length: > 0 } e ? e : "1";
        values["encryptionKey"] = TomlString(config, "ENCRYPTION_KEY");
        values["resolvers"] = JsonText(json["resolvers"]);
        values["listenPort"] = TomlRaw(config, "LISTEN_PORT") is { Length: > 0 } p ? p : "18000";
        if (protocol == "cottendns")
        {
            values["tunnelMode"] = TomlString(config, "TUNNEL_MODE") is { Length: > 0 } tm ? tm : "legacy";
            values["resolverTransport"] = TomlString(config, "RESOLVER_TRANSPORT") is { Length: > 0 } rt ? rt : "auto";
            values["preset"] = TomlString(config, "CONFIG_PRESET") is { Length: > 0 } pr ? pr : "speed";
        }
        var knownToml = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "DOMAINS", "DATA_ENCRYPTION_METHOD", "ENCRYPTION_KEY", "LISTEN_PORT",
            "TUNNEL_MODE", "RESOLVER_TRANSPORT", "CONFIG_PRESET",
        };
        foreach (Match match in Regex.Matches(config, @"(?im)^\s*([A-Z0-9_]+)\s*=\s*(.+?)\s*$"))
        {
            var key = match.Groups[1].Value;
            if (knownToml.Contains(key)) continue;
            var fieldKey = "preserved:toml:" + key;
            if (values.ContainsKey(fieldKey)) continue;
            fields.Add(Preserved(fieldKey, $"client_config {key}"));
            values[fieldKey] = match.Groups[2].Value.Trim();
        }
        var knownWrapper = new HashSet<string>(StringComparer.Ordinal) { "name", "client_config", "resolvers" };
        AddPreservedJsonFields(fields, values, json, protocol + ":", knownWrapper);
        return new DecodedProfile
        {
            ProtocolId = protocol,
            Label = protocol == "stormdns" ? "StormDNS" : "CottenDNS",
            Fields = fields, Values = values, OriginalRaw = raw, BaseJson = json,
        };
    }

    private static ManualResult RebuildTomlTunnel(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        // Start from the original client_config so every TOML line survives.
        var json = (JsonObject)(d.BaseJson?.DeepClone() ?? new JsonObject());
        var config = JsonText(json["client_config"]);
        var domains = RawGet(values, "domains")
            .Split(new[] { '\n', '\r', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        if (domains.Count == 0) return Fail("Enter at least one tunnel domain.", "domains");
        config = SetTomlLine(config, "DOMAINS", "[" + string.Join(", ", domains.Select(TomlQuote)) + "]");
        config = SetTomlLine(config, "DATA_ENCRYPTION_METHOD", Get(values, "encryption") is { Length: > 0 } e ? e : "1");
        config = SetTomlLine(config, "ENCRYPTION_KEY", TomlQuote(RawGet(values, "encryptionKey")));
        config = SetTomlLine(config, "LISTEN_PORT", Get(values, "listenPort") is { Length: > 0 } p ? p : "18000");
        if (d.ProtocolId == "cottendns")
        {
            config = SetTomlLine(config, "TUNNEL_MODE", TomlQuote(Get(values, "tunnelMode") is { Length: > 0 } tm ? tm : "legacy"));
            config = SetTomlLine(config, "RESOLVER_TRANSPORT", TomlQuote(Get(values, "resolverTransport") is { Length: > 0 } rt ? rt : "auto"));
            config = SetTomlLine(config, "CONFIG_PRESET", TomlQuote(Get(values, "preset") is { Length: > 0 } pr ? pr : "speed"));
        }
        foreach (var kv in values)
        {
            if (!kv.Key.StartsWith("preserved:toml:", StringComparison.Ordinal)) continue;
            var key = kv.Key["preserved:toml:".Length..];
            if (string.IsNullOrWhiteSpace(kv.Value))
            {
                config = Regex.Replace(config, @"(?im)^\s*" + Regex.Escape(key) + @"\s*=.*\r?\n?", "");
            }
            else config = SetTomlLine(config, key, kv.Value.Trim());
        }
        json["name"] = Get(values, "name") is { Length: > 0 } n ? n : d.ProtocolId;
        json["client_config"] = config.TrimEnd();
        json["resolvers"] = RawGet(values, "resolvers").Trim();
        ApplyPreservedJson(json, values, d.ProtocolId + ":");
        var link = d.ProtocolId + "://" + B64Url(json.ToJsonString());
        return DnsTunnelProfile.TryCreate(link, out _, out var err)
            ? new ManualResult { Raw = link, Kind = "dns" }
            : Fail(err);
    }


    // ------------------------------------------------------------------ whitedns.profile (soar/cotten/master nested)

    private static DecodedProfile DecodeWhiteDns(string raw, string protocol)
    {
        if (!WhiteDnsProfile.TryDecode(raw, out var wd, out var err) || wd == null)
            throw new ArgumentException(err);
        var label = protocol switch
        {
            "masterdns" => "MasterDNS", "cottendns" => "CottenDNS", _ => "StormDNS",
        };
        var fields = new List<FieldSpec>
        {
            new() { Key = "name", Label = "Profile name" },
            new() { Key = "domains", Label = "Tunnel domains (one per line)", Kind = FieldKind.Multiline, Required = true },
            new() { Key = "publicKey", Label = "Server public key", Kind = FieldKind.Secret },
            new() { Key = "encryption", Label = "Data encryption method", Kind = FieldKind.Choice,
                Choices = new[] { "0", "1", "2", "3", "4", "5" } },
            new() { Key = "encryptionKey", Label = "Shared encryption key", Kind = FieldKind.Secret },
            new() { Key = "resolvers", Label = "DNS resolvers (one per line)", Kind = FieldKind.Multiline, Required = true },
            new() { Key = "listenPort", Label = "Local SOCKS5 port", Kind = FieldKind.Number, Advanced = true },
            new() { Key = "workers", Label = "Workers", Kind = FieldKind.Number, Advanced = true },
            new() { Key = "mtu", Label = "MTU", Kind = FieldKind.Number, Advanced = true },
            new() { Key = "logLevel", Label = "Log level", Advanced = true },
        };
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["name"] = wd.Name,
            ["domains"] = string.Join("\n", wd.Domains),
            ["publicKey"] = wd.PublicKey,
            ["encryption"] = (wd.EncryptionMethod ?? 1).ToString(),
            ["encryptionKey"] = wd.EncryptionKey,
            ["resolvers"] = string.Join("\n", wd.Resolvers),
            ["listenPort"] = WhiteDnsProfile.Setting(wd, "listen_port", "listenPort", "port", "socks_port") is { Length: > 0 } lp ? lp : "18000",
            ["workers"] = WhiteDnsProfile.Setting(wd, "workers") is { Length: > 0 } w ? w : "4",
            ["mtu"] = WhiteDnsProfile.Setting(wd, "mtu") is { Length: > 0 } m ? m : "1280",
            ["logLevel"] = WhiteDnsProfile.Setting(wd, "log_level", "logLevel") is { Length: > 0 } l ? l : "WARN",
        };
        // Every other leaf of the nested document (server/settings/encryption/…)
        // stays visible and editable; unchanged leaves are not rewritten.
        foreach (var (path, node) in FlattenJson(wd.Root))
        {
            var key = "preserved:whitedns:" + path;
            if (values.ContainsKey(key)) continue;
            var secret = path.Contains("key", StringComparison.OrdinalIgnoreCase) ||
                         path.Contains("password", StringComparison.OrdinalIgnoreCase) ||
                         path.Contains("secret", StringComparison.OrdinalIgnoreCase) ||
                         path.Contains("token", StringComparison.OrdinalIgnoreCase);
            fields.Add(Preserved(key, path, secret: secret));
            values[key] = JsonText(node);
        }
        return new DecodedProfile
        {
            ProtocolId = protocol, Label = label + " (whitedns.profile)",
            Fields = fields, Values = values, OriginalRaw = raw,
            BaseJson = wd.Root, Form = "whitedns",
            Note = "Nested whitedns.profile link: server, settings, resolvers and encryption are all editable below.",
        };
    }

    private static ManualResult RebuildWhiteDns(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var root = (JsonObject)(d.BaseJson?.DeepClone() ?? new JsonObject());
        var profile = root["profile"] as JsonObject ?? new JsonObject();
        root["profile"] = profile;
        var server = profile["server"] as JsonObject ?? new JsonObject();
        profile["server"] = server;
        var settings = profile["settings"] as JsonObject ??
                       profile["soarSettings"] as JsonObject ?? new JsonObject();
        profile["settings"] = settings;
        var encryption = profile["encryption"] as JsonObject ?? new JsonObject();
        profile["encryption"] = encryption;

        var domains = RawGet(values, "domains")
            .Split(new[] { '\n', '\r', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        if (domains.Count == 0) return Fail("Enter at least one tunnel domain.", "domains");
        var resolvers = RawGet(values, "resolvers")
            .Split(new[] { '\n', '\r', ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        if (resolvers.Count == 0) return Fail("Enter at least one DNS resolver.", "resolvers");

        profile["name"] = Get(values, "name") is { Length: > 0 } n ? n : d.ProtocolId;
        server["domain"] = domains[0];
        if (domains.Count > 1 || server["domains"] != null)
            server["domains"] = new JsonArray(domains.Select(x => (JsonNode)x).ToArray());
        if (Get(values, "publicKey").Length > 0)
            server["public_key"] = Get(values, "publicKey");
        if (int.TryParse(Get(values, "encryption"), out var method))
            encryption["method"] = method;
        if (RawGet(values, "encryptionKey").Length > 0)
            encryption["key"] = RawGet(values, "encryptionKey");
        profile["resolvers"] = new JsonArray(resolvers.Select(x => (JsonNode)x).ToArray());
        if (int.TryParse(Get(values, "listenPort"), out var listenPort))
            settings["listen_port"] = listenPort;
        if (int.TryParse(Get(values, "workers"), out var workers))
            settings["workers"] = workers;
        if (int.TryParse(Get(values, "mtu"), out var mtu))
            settings["mtu"] = mtu;
        if (Get(values, "logLevel").Length > 0)
            settings["log_level"] = Get(values, "logLevel");
        if (root["schema"] == null) root["schema"] = "whitedns.profile";
        if (root["version"] == null) root["version"] = 1;

        // Preserved leaves: only edited ones are written back (alias locations
        // of the mapped fields above keep their original spelling otherwise).
        foreach (var kv in values)
        {
            if (!kv.Key.StartsWith("preserved:whitedns:", StringComparison.Ordinal)) continue;
            if (d.OriginalValues.TryGetValue(kv.Key, out var original) && original == kv.Value) continue;
            SetJsonPath(root, kv.Key["preserved:whitedns:".Length..], kv.Value);
        }
        var link = WhiteDnsProfile.Encode(d.ProtocolId, root);
        return DnsTunnelProfile.TryCreate(link, out _, out var err)
            ? new ManualResult { Raw = link, Kind = "dns" }
            : Fail(err);
    }

    // ------------------------------------------------------------------ MHRV / Patterniha

    private static DecodedProfile DecodeMhrv(string raw)
    {
        var json = WrapperJson(raw, MhrvProfile.Scheme);
        var config = json["config"] as JsonObject ?? json;
        var fields = ManualProfile.Fields("mhrv").ToList();
        var values = ManualProfile.Defaults("mhrv");
        values["name"] = JsonText(json["name"]) is { Length: > 0 } n ? n : "MHRV";
        values["mode"] = JsonText(config["mode"]) is { Length: > 0 } m ? m : "apps_script";
        var ids = new List<string>();
        if (config["script_ids"] is JsonArray arr)
            foreach (var e in arr)
                if (e?.GetValueKind() == JsonValueKind.String) ids.Add(e.GetValue<string>() ?? "");
        if (JsonText(config["script_id"]) is { Length: > 0 } single) ids.Add(single);
        values["scriptUrl"] = ids.FirstOrDefault() ?? "";
        if (ids.Count > 1)
        {
            fields.Add(Preserved("preserved:mhrv:scriptIdsExtra", "Additional Apps Script deployment IDs", multiline: true));
            values["preserved:mhrv:scriptIdsExtra"] = string.Join("\n", ids.Skip(1));
        }
        values["authKey"] = JsonText(config["auth_key"]);
        values["googleIp"] = JsonText(config["google_ip"]) is { Length: > 0 } g ? g : "216.239.38.120";
        values["frontDomain"] = JsonText(config["front_domain"]) is { Length: > 0 } fd ? fd : "www.google.com";
        values["sniHosts"] = config["sni_hosts"] is JsonArray sni
            ? string.Join(",", sni.Select(e => JsonText(e))) : "";
        var knownConfig = new HashSet<string>(StringComparer.Ordinal)
            { "mode", "script_ids", "script_id", "auth_key", "google_ip", "front_domain", "sni_hosts" };
        AddPreservedJsonFields(fields, values, config, "mhrv-config:", knownConfig, "config.");
        var knownWrapper = new HashSet<string>(StringComparer.Ordinal) { "name", "config" };
        AddPreservedJsonFields(fields, values, json, "mhrv:", knownWrapper);
        return new DecodedProfile
        {
            ProtocolId = "mhrv", Label = "MHRV", Fields = fields, Values = values,
            OriginalRaw = raw, BaseJson = json,
        };
    }

    private static ManualResult RebuildMhrv(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var json = (JsonObject)(d.BaseJson?.DeepClone() ?? new JsonObject());
        var config = json["config"] as JsonObject ?? new JsonObject();
        json["config"] = config;
        json["name"] = Get(values, "name") is { Length: > 0 } n ? n : "MHRV";
        var mode = Get(values, "mode") is { Length: > 0 } m ? m : "apps_script";
        config["mode"] = mode;
        config["google_ip"] = Get(values, "googleIp");
        config["front_domain"] = Get(values, "frontDomain");
        if (mode != "direct")
        {
            var input = Get(values, "scriptUrl");
            const string marker = "/macros/s/";
            var id = input.Contains(marker) ? input[(input.IndexOf(marker, StringComparison.Ordinal) + marker.Length)..] : input;
            id = id.Split('/')[0].Split('?')[0];
            var ids = new List<string>();
            if (id.Length > 0) ids.Add(id);
            ids.AddRange(RawGet(values, "preserved:mhrv:scriptIdsExtra")
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            config["script_ids"] = new JsonArray(ids.Select(x => (JsonNode)x).ToArray());
            config.Remove("script_id");
            config["auth_key"] = RawGet(values, "authKey");
        }
        var snis = RawGet(values, "sniHosts")
            .Split(new[] { ',', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        if (snis.Count > 0) config["sni_hosts"] = new JsonArray(snis.Select(x => (JsonNode)x).ToArray());
        else config.Remove("sni_hosts");
        ApplyPreservedJson(config, values, "mhrv-config:");
        ApplyPreservedJson(json, values, "mhrv:");
        var link = MhrvProfile.Scheme + B64Url(json.ToJsonString());
        return MhrvProfile.TryDecode(link, out _, out var err)
            ? new ManualResult { Raw = link } : Fail(err);
    }

    private static DecodedProfile DecodePatterniha(string raw)
    {
        var json = WrapperJson(raw, SniSpoofProfile.Scheme);
        var fields = ManualProfile.Fields("patterniha").ToList();
        var values = ManualProfile.Defaults("patterniha");
        values["name"] = JsonText(json["name"]) is { Length: > 0 } n ? n : "Patterniha";
        values["baseLink"] = JsonText(json["base_profile"]);
        values["connectIp"] = JsonText(json["connect_ip"]);
        values["connectPort"] = JsonText(json["connect_port"]) is { Length: > 0 } p ? p : "443";
        values["fakeSni"] = JsonText(json["fake_sni"]);
        values["listenPort"] = JsonText(json["listen_port"]) is { Length: > 0 } lp ? lp : "40443";
        var known = new HashSet<string>(StringComparer.Ordinal)
            { "name", "base_profile", "connect_ip", "connect_port", "fake_sni", "listen_port" };
        AddPreservedJsonFields(fields, values, json, "patterniha:", known);
        return new DecodedProfile
        {
            ProtocolId = "patterniha", Label = "Patterniha (rootless SNI)", Fields = fields, Values = values,
            OriginalRaw = raw, BaseJson = json,
        };
    }

    private static ManualResult RebuildPatterniha(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        // Validate through the manual builder, then write into the original wrapper.
        var built = ManualProfile.Build("patterniha", values);
        if (!built.Ok) return built;
        var builtJson = WrapperJson(built.Raw!, SniSpoofProfile.Scheme);
        var json = (JsonObject)(d.BaseJson?.DeepClone() ?? new JsonObject());
        foreach (var kv in builtJson) json[kv.Key] = kv.Value?.DeepClone();
        ApplyPreservedJson(json, values, "patterniha:");
        var link = SniSpoofProfile.Scheme + B64Url(json.ToJsonString());
        return SniSpoofProfile.TryDecode(link, out _, out var err)
            ? new ManualResult { Raw = link } : Fail(err);
    }

    // ------------------------------------------------------------------ OpenVPN

    private static readonly HashSet<string> OvpnMappedDirectives = new(StringComparer.OrdinalIgnoreCase)
        { "remote", "proto", "dev", "cipher", "auth", "key-direction" };
    private static readonly HashSet<string> OvpnMappedBlocks = new(StringComparer.OrdinalIgnoreCase)
        { "ca", "cert", "key", "tls-crypt", "tls-auth", "auth-user-pass" };

    private static DecodedProfile DecodeOpenVpn(string raw, string? fileName)
    {
        var fields = ManualProfile.Fields("openvpn").ToList();
        var values = ManualProfile.Defaults("openvpn");
        var stem = string.IsNullOrEmpty(fileName) ? null : Path.GetFileNameWithoutExtension(fileName);
        values["name"] = stem ?? "OpenVPN";
        var remotes = OpenVpnConfig.Remotes(raw);
        if (remotes.Count > 0)
        {
            values["remoteHost"] = remotes[0].Host;
            values["remotePort"] = remotes[0].Port.ToString();
            values["proto"] = remotes[0].Proto.ToLowerInvariant().StartsWith("tcp") ? "tcp" : "udp";
        }
        var cred = OpenVpnConfig.ExtractCredentials(raw);
        values["username"] = cred?.User ?? "";
        values["password"] = cred?.Pass ?? "";

        string? block = null;
        var blockBody = new StringBuilder();
        var directiveCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in raw.Replace("\r", "").Split('\n'))
        {
            var line = rawLine.Trim();
            if (block != null)
            {
                if (line.Equals("</" + block + ">", StringComparison.OrdinalIgnoreCase))
                {
                    var body = blockBody.ToString().TrimEnd();
                    switch (block.ToLowerInvariant())
                    {
                        case "ca": values["ca"] = body; break;
                        case "cert": values["cert"] = body; break;
                        case "key": values["key"] = body; break;
                        case "tls-crypt": values["tlsCrypt"] = body; break;
                        case "tls-auth": values["tlsAuth"] = body; break;
                        case "auth-user-pass": break; // username/password fields above
                        case "connection":
                            // remote/proto inside <connection> are the mapped fields;
                            // the whole block stays preserved/editable as well.
                            foreach (var inner in body.Split('\n'))
                            {
                                var parts = inner.Trim().Split(new[] { ' ', '\t' },
                                    StringSplitOptions.RemoveEmptyEntries);
                                if (parts.Length >= 2 && parts[0].Equals("remote", StringComparison.OrdinalIgnoreCase)
                                    && values["remoteHost"].Length == 0)
                                {
                                    values["remoteHost"] = parts[1];
                                    if (parts.Length >= 3 && int.TryParse(parts[2], out var cp))
                                        values["remotePort"] = cp.ToString();
                                }
                                if (parts.Length >= 2 && parts[0].Equals("proto", StringComparison.OrdinalIgnoreCase))
                                    values["proto"] = parts[1].ToLowerInvariant().StartsWith("tcp") ? "tcp" : "udp";
                            }
                            var ckey = "preserved:ovpn-block:connection";
                            if (!values.ContainsKey(ckey))
                            {
                                fields.Add(Preserved(ckey, "<connection> block", multiline: true));
                                values[ckey] = body;
                            }
                            break;
                        default:
                            var key = "preserved:ovpn-block:" + block.ToLowerInvariant();
                            if (!values.ContainsKey(key))
                            {
                                fields.Add(Preserved(key, $"<{block}> block", multiline: true));
                                values[key] = body;
                            }
                            break;
                    }
                    block = null;
                    blockBody.Clear();
                }
                else blockBody.AppendLine(rawLine.TrimEnd());
                continue;
            }
            if (line.Length == 0) continue;
            if (line.StartsWith('<') && line.EndsWith('>') && !line.StartsWith("</"))
            {
                block = line.Trim('<', '>').Trim();
                blockBody.Clear();
                continue;
            }
            if (line.StartsWith('#') || line.StartsWith(';'))
            {
                var key = "preserved:ovpn:comments";
                if (!values.ContainsKey(key))
                {
                    fields.Add(Preserved(key, "Comments", multiline: true));
                    values[key] = line;
                }
                else values[key] += "\n" + line;
                continue;
            }
            var name = line.Split(new[] { ' ', '\t' }, 2)[0].TrimStart('-');
            var args = line.Length > name.Length ? line[(name.Length)..].Trim() : "";
            switch (name.ToLowerInvariant())
            {
                case "dev": values["dev"] = args; break;
                case "cipher": values["cipher"] = args; break;
                case "auth": values["auth"] = args; break;
                case "key-direction": values["keyDirection"] = args; break;
                case "remote" when directiveCounts.GetValueOrDefault("remote") == 0:
                    directiveCounts["remote"] = 1;
                    break;
                case "proto" when directiveCounts.GetValueOrDefault("proto") == 0:
                    directiveCounts["proto"] = 1;
                    break;
                default:
                    var n = directiveCounts.TryGetValue(name, out var c) ? c + 1 : 1;
                    directiveCounts[name] = n;
                    var key = $"preserved:ovpn:{name.ToLowerInvariant()}#{n}";
                    fields.Add(Preserved(key, $"Directive \"{name}\"" + (n > 1 ? $" ({n})" : "")));
                    values[key] = args;
                    break;
            }
        }
        return new DecodedProfile
        {
            ProtocolId = "openvpn", Label = "OpenVPN", Fields = fields, Values = values,
            FileName = values["name"] + ".ovpn", OriginalRaw = raw,
        };
    }

    private static ManualResult RebuildOpenVpn(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var host = Get(values, "remoteHost");
        if (host.Length == 0) return Fail("Remote host is required.", "remoteHost");
        if (!int.TryParse(Get(values, "remotePort"), out var port) || port is < 1 or > 65535)
            return Fail("Remote port must be between 1 and 65535.", "remotePort");
        var output = new List<string>();
        var emitted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var directiveCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        string? block = null;
        var blockLines = new List<string>();

        void EmitDirective(string name, string args)
        {
            output.Add(args.Length > 0 ? name + " " + args : name);
        }
        void EmitBlock(string tag, string body)
        {
            if (body.Trim().Length == 0) return;
            output.Add($"<{tag}>");
            output.Add(body.Trim());
            output.Add($"</{tag}>");
        }

        foreach (var rawLine in d.OriginalRaw.Replace("\r", "").Split('\n'))
        {
            var line = rawLine.Trim();
            if (block != null)
            {
                if (line.Equals("</" + block + ">", StringComparison.OrdinalIgnoreCase))
                {
                    var tag = block.ToLowerInvariant();
                    if (!emitted.Contains("block:" + tag))
                    {
                        emitted.Add("block:" + tag);
                        switch (tag)
                        {
                            case "ca": EmitBlock("ca", RawGet(values, "ca")); break;
                            case "cert": EmitBlock("cert", RawGet(values, "cert")); break;
                            case "key": EmitBlock("key", RawGet(values, "key")); break;
                            case "tls-crypt": EmitBlock("tls-crypt", RawGet(values, "tlsCrypt")); break;
                            case "tls-auth": EmitBlock("tls-auth", RawGet(values, "tlsAuth")); break;
                            case "auth-user-pass":
                                var user = Get(values, "username");
                                var pass = RawGet(values, "password");
                                if (user.Length > 0 || pass.Length > 0)
                                    EmitBlock("auth-user-pass", user + "\n" + pass);
                                break;
                            case "connection":
                            {
                                // Edited remote/proto are written back inside the block
                                // (a top-level remote would be overridden by it).
                                var body = RawGet(values, "preserved:ovpn-block:connection");
                                var lines = body.Split('\n').Select(l => l.TrimEnd()).ToList();
                                var wroteRemote = false;
                                for (var i = 0; i < lines.Count; i++)
                                {
                                    var trimmed = lines[i].TrimStart();
                                    if (trimmed.StartsWith("remote ", StringComparison.OrdinalIgnoreCase) ||
                                        trimmed.Equals("remote", StringComparison.OrdinalIgnoreCase))
                                    {
                                        lines[i] = $"remote {host} {port}";
                                        wroteRemote = true;
                                    }
                                    else if (trimmed.StartsWith("proto ", StringComparison.OrdinalIgnoreCase))
                                        lines[i] = "proto " + (Get(values, "proto") is { Length: > 0 } cpr ? cpr : "udp");
                                }
                                if (!wroteRemote) lines.Insert(0, $"remote {host} {port}");
                                EmitBlock("connection", string.Join("\n", lines));
                                emitted.Add("directive:remote");
                                emitted.Add("directive:proto");
                                break;
                            }
                            default:
                                EmitBlock(tag, RawGet(values, "preserved:ovpn-block:" + tag));
                                break;
                        }
                    }
                    block = null;
                    blockLines.Clear();
                }
                else blockLines.Add(rawLine);
                continue;
            }
            if (line.Length == 0) continue;
            if (line.StartsWith('<') && line.EndsWith('>') && !line.StartsWith("</"))
            {
                block = line.Trim('<', '>').Trim();
                continue;
            }
            if (line.StartsWith('#') || line.StartsWith(';'))
            {
                if (emitted.Add("comments"))
                {
                    var comments = RawGet(values, "preserved:ovpn:comments").Trim();
                    if (comments.Length > 0) output.Add(comments);
                }
                continue;
            }
            var name = line.Split(new[] { ' ', '\t' }, 2)[0].TrimStart('-');
            var lower = name.ToLowerInvariant();
            if (OvpnMappedDirectives.Contains(lower) && emitted.Add("directive:" + lower))
            {
                switch (lower)
                {
                    case "remote": EmitDirective("remote", $"{host} {port}"); break;
                    case "proto": EmitDirective("proto", Get(values, "proto") is { Length: > 0 } pr ? pr : "udp"); break;
                    case "dev": EmitDirective("dev", Get(values, "dev") is { Length: > 0 } dev ? dev : "tun"); break;
                    case "cipher": if (Get(values, "cipher").Length > 0) EmitDirective("cipher", Get(values, "cipher")); break;
                    case "auth": if (Get(values, "auth").Length > 0) EmitDirective("auth", Get(values, "auth")); break;
                    case "key-direction":
                        if (Get(values, "keyDirection").Length > 0) EmitDirective("key-direction", Get(values, "keyDirection"));
                        break;
                }
                if (lower is "remote" or "proto") directiveCounts[lower] = 1;
                continue;
            }
            if (OvpnMappedDirectives.Contains(lower) && lower is not ("remote" or "proto"))
                continue; // duplicate mapped directive: the edited one above wins
            var n = directiveCounts.TryGetValue(lower, out var c) ? c + 1 : 1;
            directiveCounts[lower] = n;
            var key = $"preserved:ovpn:{lower}#{n}";
            if (values.TryGetValue(key, out var args))
            {
                // Cleared preserved directive = removed line.
                if (d.OriginalValues.TryGetValue(key, out var original) &&
                    original.Length > 0 && args.Trim().Length == 0 && original.Trim().Length > 0 &&
                    !original.Equals(args, StringComparison.Ordinal))
                    continue;
                EmitDirective(name, args.Trim());
            }
            else output.Add(line);
        }
        // Mapped parts that were absent originally but filled in now.
        if (!emitted.Contains("directive:remote")) EmitDirective("remote", $"{host} {port}");
        if (!emitted.Contains("directive:proto")) EmitDirective("proto", Get(values, "proto") is { Length: > 0 } pr2 ? pr2 : "udp");
        if (!emitted.Contains("directive:dev")) EmitDirective("dev", Get(values, "dev") is { Length: > 0 } dev2 ? dev2 : "tun");
        if (!emitted.Contains("directive:cipher") && Get(values, "cipher").Length > 0) EmitDirective("cipher", Get(values, "cipher"));
        if (!emitted.Contains("directive:auth") && Get(values, "auth").Length > 0) EmitDirective("auth", Get(values, "auth"));
        if (!emitted.Contains("directive:key-direction") && Get(values, "keyDirection").Length > 0)
            EmitDirective("key-direction", Get(values, "keyDirection"));
        var extra = RawGet(values, "extraDirectives").Trim();
        if (extra.Length > 0) output.Add(extra);
        if (!emitted.Contains("block:ca")) EmitBlock("ca", RawGet(values, "ca"));
        if (!emitted.Contains("block:cert")) EmitBlock("cert", RawGet(values, "cert"));
        if (!emitted.Contains("block:key")) EmitBlock("key", RawGet(values, "key"));
        if (!emitted.Contains("block:tls-crypt")) EmitBlock("tls-crypt", RawGet(values, "tlsCrypt"));
        if (!emitted.Contains("block:tls-auth")) EmitBlock("tls-auth", RawGet(values, "tlsAuth"));
        if (!emitted.Contains("block:auth-user-pass") &&
            (Get(values, "username").Length > 0 || RawGet(values, "password").Length > 0))
        {
            EmitDirective("auth-user-pass", "");
            EmitBlock("auth-user-pass", Get(values, "username") + "\n" + RawGet(values, "password"));
        }
        var raw = string.Join("\n", output) + "\n";
        return new ManualResult
        {
            Raw = raw,
            FileName = (Get(values, "name") is { Length: > 0 } nm ? nm : "OpenVPN") + ".ovpn",
        };
    }

    // ------------------------------------------------------------------ Xray JSON

    private static DecodedProfile DecodeXrayJson(string raw, string? fileName)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(raw); }
        catch (JsonException ex) { throw new ArgumentException("Invalid JSON: " + ex.Message); }
        var isArray = node is JsonArray;
        var root = node as JsonObject ??
                   (node as JsonArray)?.OfType<JsonObject>().FirstOrDefault() ??
                   throw new ArgumentException("The JSON document does not contain an Xray configuration object.");
        if (root["outbounds"] is not JsonArray outbounds || outbounds.Count == 0)
            throw new ArgumentException("Xray JSON must contain a non-empty \"outbounds\" array.");
        var outbound = outbounds.OfType<JsonObject>().FirstOrDefault(o =>
            JsonText(o["protocol"]) is not ("freedom" or "blackhole" or "dns" or "loopback")) ??
            outbounds.OfType<JsonObject>().First();
        var outboundIndex = outbounds.IndexOf(outbound);
        var protocol = JsonText(outbound["protocol"]).ToLowerInvariant();
        var settings = outbound["settings"] as JsonObject ?? new JsonObject();
        var stream = outbound["streamSettings"] as JsonObject ?? new JsonObject();
        var tls = stream["tlsSettings"] as JsonObject ?? stream["realitySettings"] as JsonObject ?? new JsonObject();

        var fields = ManualProfile.Fields("xray-json").ToList();
        var values = ManualProfile.Defaults("xray-json");
        var stem = string.IsNullOrEmpty(fileName) ? null : Path.GetFileNameWithoutExtension(fileName);
        values["name"] = JsonText(root["remarks"]) is { Length: > 0 } remarks ? remarks : stem ?? "Xray config";
        values["protocol"] = protocol is "vless" or "vmess" or "trojan" or "shadowsocks" or "socks" or "http" ? protocol : "vless";
        JsonObject? target = null;
        if (settings["vnext"] is JsonArray vnext && vnext.OfType<JsonObject>().FirstOrDefault() is { } v0)
        {
            target = v0;
            var user = (v0["users"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault();
            values["id"] = JsonText(user?["id"]);
            values["flow"] = JsonText(user?["flow"]);
            values["encryption"] = JsonText(user?["encryption"]) is { Length: > 0 } enc ? enc : "none";
        }
        else if (settings["servers"] is JsonArray servers && servers.OfType<JsonObject>().FirstOrDefault() is { } s0)
        {
            target = s0;
            if (protocol is "socks" or "http")
            {
                var proxyUser = (s0["users"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault();
                values["id"] = JsonText(proxyUser?["user"]);
                values["password"] = JsonText(proxyUser?["pass"]);
                if (s0["headers"] is JsonObject proxyHeaders)
                    values["headers"] = string.Join("\n", proxyHeaders
                        .Where(kv => !kv.Key.Equals("Host", StringComparison.OrdinalIgnoreCase))
                        .Select(kv => $"{kv.Key}: {JsonText(kv.Value)}"));
                values["hostHeader"] = JsonText((s0["headers"] as JsonObject)?["Host"]);
            }
            else
            {
                values["id"] = JsonText(s0["password"]);
                values["method"] = JsonText(s0["method"]) is { Length: > 0 } meth ? meth : "aes-256-gcm";
            }
        }
        else target = settings;
        values["host"] = JsonText(target["address"]);
        values["port"] = JsonText(target["port"]) is { Length: > 0 } port ? port : "443";
        values["network"] = ProfileParser.NormalizeNetwork(JsonText(stream["network"]) is { Length: > 0 } net ? net : "tcp");
        values["security"] = JsonText(stream["security"]) is { Length: > 0 } sec ? sec : "none";
        values["proxyTls"] = values["security"] == "tls" ? "true" : "false";
        values["sni"] = JsonText(tls["serverName"]);
        values["fingerprint"] = JsonText(tls["fingerprint"]);
        values["alpn"] = tls["alpn"] is JsonArray alpn
            ? string.Join(",", alpn.Select(a => JsonText(a))) : JsonText(tls["alpn"]);
        values["publicKey"] = JsonText(tls["publicKey"]);
        values["shortId"] = JsonText(tls["shortId"]);
        values["allowInsecure"] = JsonText(tls["allowInsecure"]).Equals("true", StringComparison.OrdinalIgnoreCase) ? "true" : "false";
        values["pinnedPeerCertSha256"] = JsonText(tls["pinnedPeerCertSha256"]);
        values["verifyPeerCertByName"] = JsonText(tls["verifyPeerCertByName"]);
        var ws = stream["wsSettings"] as JsonObject ?? stream["httpupgradeSettings"] as JsonObject;
        var xhttp = stream["xhttpSettings"] as JsonObject;
        var http = stream["httpSettings"] as JsonObject;
        values["path"] = JsonText(ws?["path"]) is { Length: > 0 } wp ? wp :
            JsonText(xhttp?["path"]) is { Length: > 0 } xp ? xp : JsonText(http?["path"]);
        values["hostHeader"] = JsonText((ws?["headers"] as JsonObject)?["Host"]) is { Length: > 0 } hh ? hh :
            JsonText(xhttp?["host"]) is { Length: > 0 } xh ? xh :
            values.TryGetValue("hostHeader", out var proxyHost) ? proxyHost : "";
        values["serviceName"] = JsonText((stream["grpcSettings"] as JsonObject)?["serviceName"]);

        // Every other leaf of the document (other outbounds, routing, dns, inbounds, …)
        // is a preserved field with its JSON path as the label.
        var mapped = new HashSet<string>(StringComparer.Ordinal)
        {
            "remarks",
            $"outbounds[{outboundIndex}].protocol",
        };
        var document = isArray ? new JsonObject { ["__array"] = node } : root;
        foreach (var (path, leaf) in FlattenJson(document))
        {
            var realPath = isArray ? path.Replace("__array", "") .TrimStart('.') : path;
            if (mapped.Contains(realPath)) continue;
            if (IsMappedXrayJsonPath(realPath, outboundIndex)) continue;
            var key = "preserved:xrayjson-path:" + realPath;
            if (values.ContainsKey(key)) continue;
            fields.Add(Preserved(key, realPath, multiline: leaf is JsonArray));
            values[key] = leaf is JsonArray
                ? leaf.ToJsonString(new JsonSerializerOptions { WriteIndented = true })
                : JsonText(leaf);
        }
        return new DecodedProfile
        {
            ProtocolId = "xray-json", Label = "Xray JSON", Fields = fields, Values = values,
            FileName = values["name"] + ".json", OriginalRaw = raw,
            BaseJson = isArray ? document : root,
            Note = isArray ? "JSON array document: the first config is shown; the rest is preserved." : "",
        };
    }

    private static bool IsMappedXrayJsonPath(string path, int outboundIndex)
    {
        var prefix = $"outbounds[{outboundIndex}].";
        if (!path.StartsWith(prefix, StringComparison.Ordinal)) return false;
        var rest = path[prefix.Length..];
        return rest is "protocol" ||
               Regex.IsMatch(rest, @"^settings\.(vnext\[0\]|servers\[0\])\.(address|port)$") ||
               Regex.IsMatch(rest, @"^settings\.vnext\[0\]\.users\[0\]\.(id|flow|encryption)$") ||
               Regex.IsMatch(rest, @"^settings\.servers\[0\]\.(password|method)$") ||
               Regex.IsMatch(rest, @"^settings\.servers\[0\]\.users\[0\]\.(user|pass)$") ||
               Regex.IsMatch(rest, @"^settings\.servers\[0\]\.headers\..+$") ||
               Regex.IsMatch(rest, @"^streamSettings\.(network|security)$") ||
               Regex.IsMatch(rest, @"^streamSettings\.(tlsSettings|realitySettings)\.(serverName|fingerprint|alpn|allowInsecure|pinnedPeerCertSha256|verifyPeerCertByName|publicKey|shortId)$") ||
               Regex.IsMatch(rest, @"^streamSettings\.(wsSettings|httpupgradeSettings)\.(path|headers\.Host)$") ||
               Regex.IsMatch(rest, @"^streamSettings\.xhttpSettings\.(path|host)$") ||
               Regex.IsMatch(rest, @"^streamSettings\.httpSettings\.path$") ||
               Regex.IsMatch(rest, @"^streamSettings\.grpcSettings\.serviceName$");
    }

    private static ManualResult RebuildXrayJson(DecodedProfile d, IReadOnlyDictionary<string, string> values)
    {
        var isArray = d.BaseJson?.ContainsKey("__array") == true;
        var document = (JsonObject)(d.BaseJson?.DeepClone() ?? new JsonObject());
        var root = isArray
            ? (document["__array"] as JsonArray)?.OfType<JsonObject>().FirstOrDefault() ?? new JsonObject()
            : document;
        if (root["outbounds"] is not JsonArray outbounds || outbounds.Count == 0)
            return Fail("Xray JSON must contain a non-empty \"outbounds\" array.");
        var outbound = outbounds.OfType<JsonObject>().FirstOrDefault(o =>
            JsonText(o["protocol"]) is not ("freedom" or "blackhole" or "dns" or "loopback")) ??
            outbounds.OfType<JsonObject>().First();
        var protocol = Get(values, "protocol") is { Length: > 0 } p ? p.ToLowerInvariant() : "vless";
        var host = Get(values, "host");
        if (host.Length == 0) return Fail("Address is required.", "host");
        if (!int.TryParse(Get(values, "port"), out var port) || port is < 1 or > 65535)
            return Fail("Port must be between 1 and 65535.", "port");
        if (protocol is not ("socks" or "http") && Get(values, "id").Length == 0) return Fail("UUID / password is required.", "id");
        if (protocol is "socks" or "http" && Get(values, "id").Length == 0 && RawGet(values, "password").Length > 0)
            return Fail("The proxy has a password but no username.", "id");

        // Friendly fields are written through a fresh endpoint-shaped outbound, merged
        // over the original outbound so unmapped keys (tag, mux, sockopt, …) survive.
        var ep = new XrayEndpoint
        {
            Protocol = protocol, Host = host, Port = port, Id = RawGet(values, "id"),
            Password = protocol is "socks" or "http" ? RawGet(values, "password") : "",
            Headers = protocol == "http" ? RawGet(values, "headers").Trim() : "",
            Method = Get(values, "method"), Flow = Get(values, "flow"),
            Encryption = Get(values, "encryption") is { Length: > 0 } enc ? enc : "none",
            Network = protocol is "socks" or "http" ? "tcp"
                : ProfileParser.NormalizeNetwork(Get(values, "network") is { Length: > 0 } net ? net : "tcp"),
            Security = protocol is "socks" or "http"
                ? (Get(values, "proxyTls").Equals("true", StringComparison.OrdinalIgnoreCase) ? "tls" : "none")
                : Get(values, "security") is { Length: > 0 } sec ? sec.ToLowerInvariant() : "none",
            Sni = Get(values, "sni"), Fingerprint = Get(values, "fingerprint"), Alpn = Get(values, "alpn"),
            PublicKey = Get(values, "publicKey"), ShortId = Get(values, "shortId"),
            Path = Get(values, "path"), HostHeader = Get(values, "hostHeader"),
            ServiceName = Get(values, "serviceName"),
            AllowInsecure = Get(values, "allowInsecure").Equals("true", StringComparison.OrdinalIgnoreCase),
            PinnedPeerCertSha256 = Get(values, "pinnedPeerCertSha256"),
            VerifyPeerCertByName = Get(values, "verifyPeerCertByName"),
            Name = Get(values, "name"),
        };
        var fresh = ManualProfile.XrayJsonFromEndpoint(ep, Get(values, "name"));
        var freshOutbound = (fresh["outbounds"] as JsonArray)![0] as JsonObject;
        outbound["protocol"] = protocol;
        // Settings: replace the mapped target, keep other settings keys.
        var settings = outbound["settings"] as JsonObject ?? new JsonObject();
        var freshSettings = freshOutbound!["settings"] as JsonObject;
        foreach (var kv in freshSettings!) settings[kv.Key] = kv.Value?.DeepClone();
        outbound["settings"] = settings;
        if (protocol == "shadowsocks" || (protocol is "socks" or "http" && ep.Security != "tls"))
            outbound.Remove("streamSettings");
        else
        {
            var stream = outbound["streamSettings"] as JsonObject ?? new JsonObject();
            var freshStream = freshOutbound["streamSettings"] as JsonObject;
            foreach (var kv in freshStream!) stream[kv.Key] = kv.Value?.DeepClone();
            outbound["streamSettings"] = stream;
        }
        if (Get(values, "name").Length > 0) root["remarks"] = Get(values, "name");
        // Preserved leaves are re-applied (edited or not): the friendly rebuild replaces
        // settings/streamSettings wholesale, so untouched leaves such as spiderX would
        // otherwise vanish. Friendly-owned paths are never in the preserved list.
        foreach (var kv in values)
        {
            if (!kv.Key.StartsWith("preserved:xrayjson-path:", StringComparison.Ordinal)) continue;
            var path = kv.Key["preserved:xrayjson-path:".Length..];
            if (isArray) SetJsonPath(document, "__array" + (path.StartsWith('[') ? path : "." + path), kv.Value);
            else SetJsonPath(root, path, kv.Value);
        }
        var raw = (isArray ? document["__array"]! : root)
            .ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        return new ManualResult
        {
            Raw = raw,
            FileName = (Get(values, "name") is { Length: > 0 } nm ? nm : "xray") + ".json",
        };
    }
}
