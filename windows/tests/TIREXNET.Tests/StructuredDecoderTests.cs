using System.Text;
using System.Text.Json.Nodes;
using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>
/// Structured decoder round-trips for every format: decode → edit each section →
/// rebuild → decode again. Known fields must show the edits and unknown/extra
/// (preserved) fields must survive untouched.
/// </summary>
public class StructuredDecoderTests
{
    private const string Uuid = "11111111-2222-3333-4444-555555555555";
    private const string WgKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    private const string WgKey2 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    private static DecodedProfile Decode(string raw, string? fileName = null)
    {
        Assert.True(StructuredDecoder.TryDecode(raw, fileName, out var decoded, out var error), error);
        Assert.NotNull(decoded);
        Assert.NotEmpty(decoded!.Fields);
        return decoded;
    }

    private static DecodedProfile RoundTrip(string raw, Action<Dictionary<string, string>> edit,
        string? fileName = null)
    {
        var decoded = Decode(raw, fileName);
        var values = new Dictionary<string, string>(decoded.Values, StringComparer.Ordinal);
        edit(values);
        var rebuilt = decoded.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.NotNull(rebuilt.Raw);
        var again = Decode(rebuilt.Raw!, string.IsNullOrEmpty(rebuilt.FileName) ? fileName : rebuilt.FileName);
        // Every preserved field that was not edited keeps its original value.
        foreach (var field in decoded.Fields.Where(f => f.Preserved))
        {
            if (values.TryGetValue(field.Key, out var edited) &&
                decoded.Values.TryGetValue(field.Key, out var original) && edited != original)
                continue;
            Assert.True(again.Values.TryGetValue(field.Key, out var kept),
                $"Preserved field {field.Key} vanished for {decoded.ProtocolId}");
            Assert.Equal(decoded.Values[field.Key], kept);
        }
        return again;
    }

    private static string B64Url(string text) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string WithUnknownJson(string link, string scheme, string key, string jsonValue)
    {
        var token = link[scheme.Length..].Split('#')[0];
        Assert.True(ProfileParser.TryDecodeBase64(token, out var text));
        var json = JsonNode.Parse(text) as JsonObject;
        Assert.NotNull(json);
        json![key] = JsonNode.Parse(jsonValue);
        var fragment = link.Contains('#') ? link[link.IndexOf('#')..] : "";
        return scheme + B64Url(json.ToJsonString()) + fragment;
    }

    // ------------------------------------------------------------------ Xray links

    [Fact]
    public void Vless_AllSectionsEditable_UnknownQueryAndPathPreserved()
    {
        var raw = $"vless://{Uuid}@203.0.113.10:443/custom?type=tcp&security=reality&encryption=none" +
                  "&flow=xtls-rprx-vision&sni=www.example.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                  "&sid=ab12&vendor=keep-me#Old%20Name";
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "New Name";
            v["host"] = "198.51.100.7";
            v["port"] = "8443";
            v["sni"] = "cdn.example.org";
            v["flow"] = "xtls-rprx-vision-udp443";
            v["preserved:query:vendor"] = "still-here";
        });
        Assert.Equal("vless", again.ProtocolId);
        Assert.Equal("New Name", again.Values["name"]);
        Assert.Equal("198.51.100.7", again.Values["host"]);
        Assert.Equal("8443", again.Values["port"]);
        Assert.Equal("cdn.example.org", again.Values["sni"]);
        Assert.Equal("still-here", again.Values["preserved:query:vendor"]);
        Assert.Equal("/custom", again.Values["preserved:uriPath"]);
    }

    [Fact]
    public void Vmess_AllSectionsEditable_UnknownJsonPreserved()
    {
        var payload = "{\"v\":\"2\",\"ps\":\"vm-old\",\"add\":\"203.0.113.20\",\"port\":\"443\",\"id\":\"" + Uuid +
                      "\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"ws\",\"type\":\"none\",\"host\":\"front.example.com\"," +
                      "\"path\":\"/ws\",\"tls\":\"tls\",\"sni\":\"sni.example.com\",\"alpn\":\"h2\",\"fp\":\"chrome\"," +
                      "\"vendor\":{\"keep\":true}}";
        var raw = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(payload)).TrimEnd('=');
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "vm-new";
            v["host"] = "vm.example.org";
            v["path"] = "/new-ws";
            v["alterId"] = "4";
        });
        Assert.Equal("vm-new", again.Values["name"]);
        Assert.Equal("vm.example.org", again.Values["host"]);
        Assert.Equal("/new-ws", again.Values["path"]);
        Assert.Equal("4", again.Values["alterId"]);
        Assert.Contains("keep", again.Values["preserved:vmess:vendor"]);
    }

    [Fact]
    public void Trojan_AllSectionsEditable_UnknownQueryPreserved()
    {
        var raw = "trojan://p%40ss@trojan.example.com:443?type=ws&security=tls&sni=trojan.example.com" +
                  "&path=%2Ftr&host=front.example.com&vendor=x#TrojanOld";
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "TrojanNew";
            v["id"] = "new-password";
            v["path"] = "/tr2";
        });
        Assert.Equal("TrojanNew", again.Values["name"]);
        Assert.Equal("new-password", again.Values["id"]);
        Assert.Equal("/tr2", again.Values["path"]);
        Assert.Equal("x", again.Values["preserved:query:vendor"]);
    }

    [Fact]
    public void Shadowsocks_PluginAndUnknownQueryPreserved()
    {
        var cred = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:secret")).TrimEnd('=');
        var raw = $"ss://{cred}@203.0.113.30:8388?plugin=obfs-local%3Bobfs%3Dhttp&vendor=y#SSOld";
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "SSNew";
            v["port"] = "8389";
            v["id"] = "new-secret";
        });
        Assert.Equal("SSNew", again.Values["name"]);
        Assert.Equal("8389", again.Values["port"]);
        Assert.Equal("new-secret", again.Values["id"]);
        Assert.Equal("obfs-local;obfs=http", again.Values["preserved:query:plugin"]);
        Assert.Equal("y", again.Values["preserved:query:vendor"]);
    }

    // ------------------------------------------------------------------ WireGuard

    [Fact]
    public void WireGuard_AllSectionsEditable_UnknownKeysAndExtraPeerPreserved()
    {
        var raw = "# Name = WG Old\n# a comment\n[Interface]\n" +
                  $"PrivateKey = {WgKey}\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\nTable = off\n" +
                  $"[Peer]\nPublicKey = {WgKey2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = wg.example.com:51820\n" +
                  "PersistentKeepalive = 25\n" +
                  $"[Peer]\nPublicKey = {WgKey}\nAllowedIPs = 10.9.0.0/24\nEndpoint = wg2.example.com:51821\n";
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "WG New";
            v["dns"] = "9.9.9.9";
            v["endpoint"] = "wg-new.example.com:51822";
            v["preserved:wg:Interface:Table"] = "1234";
        }, "WG Old.conf");
        Assert.Equal("wireguard", again.ProtocolId);
        Assert.Equal("WG New", again.Values["name"]);
        Assert.Equal("9.9.9.9", again.Values["dns"]);
        Assert.Equal("wg-new.example.com:51822", again.Values["endpoint"]);
        Assert.Equal("1234", again.Values["preserved:wg:Interface:Table"]);
        Assert.Equal("10.9.0.0/24", again.Values["preserved:wg:Peer2:AllowedIPs"]);
    }

    [Fact]
    public void AmneziaWg_ObfuscationFieldsEditable()
    {
        var raw = "# Name = AWG\n[Interface]\n" +
                  $"PrivateKey = {WgKey}\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\n" +
                  "S1 = 10\nS2 = 20\nH1 = 100\nH2 = 200\nH3 = 300\nH4 = 400\nI1 = <b 0x1234><r 16>\n" +
                  $"[Peer]\nPublicKey = {WgKey2}\nAllowedIPs = 0.0.0.0/0\nEndpoint = awg.example.com:51820\n";
        var again = RoundTrip(raw, v =>
        {
            v["Jc"] = "6";
            v["H1"] = "101";
            v["endpoint"] = "awg2.example.com:51820";
        }, "AWG.conf");
        Assert.Equal("amneziawg", again.ProtocolId);
        Assert.Equal("6", again.Values["Jc"]);
        Assert.Equal("101", again.Values["H1"]);
        Assert.Equal("<b 0x1234><r 16>", again.Values["I1"]);
    }

    // ------------------------------------------------------------------ SlipNet / Soar

    private static string SlipLink(string tunnel, Action<string[]> fill)
    {
        var f = new string[84];
        Array.Fill(f, "");
        f[0] = "30"; f[1] = tunnel; f[2] = "Slip Old"; f[3] = "t.example.com";
        f[4] = "8.8.8.8:53:0,1.1.1.1:53:0"; f[6] = "5000"; f[8] = "1080";
        f[22] = "udp"; f[60] = "roundrobin";
        fill(f);
        return "slipnet://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Join("|", f)));
    }

    [Fact]
    public void SlipNetDnstt_AllSectionsEditable_UnmappedRecordFieldsPreserved()
    {
        var raw = SlipLink("dnstt", f =>
        {
            f[5] = "7"; f[11] = new string('a', 64); f[62] = "vendor-secret"; f[70] = "999";
        });
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "Slip New";
            v["domain"] = "t2.example.com";
            v["resolvers"] = "9.9.9.9:53";
            v["publicKey"] = new string('b', 64);
            v["preserved:slip:70"] = "1000";
        });
        Assert.Equal("slipnet-dnstt", again.ProtocolId);
        Assert.Equal("Slip New", again.Values["name"]);
        Assert.Equal("t2.example.com", again.Values["domain"]);
        Assert.Contains("9.9.9.9:53", again.Values["resolvers"]);
        Assert.Equal(new string('b', 64), again.Values["publicKey"]);
        Assert.Equal("7", again.Values["preserved:slip:5"]);
        Assert.Equal("vendor-secret", again.Values["preserved:slip:62"]);
        Assert.Equal("1000", again.Values["preserved:slip:70"]);
    }

    [Fact]
    public void SlipNetSsh_AndUnknownTunnelType_DecodeAndRebuild()
    {
        var ssh = SlipLink("ss_ssh", f =>
        {
            f[15] = "sshuser"; f[16] = "sshpass"; f[17] = "2222"; f[19] = "ssh.example.com";
            f[23] = "password";
        });
        var again = RoundTrip(ssh, v => v["sshHost"] = "ssh2.example.com");
        Assert.Equal("ssh2.example.com", again.Values["sshHost"]);
        Assert.Equal("sshuser", again.Values["sshUsername"]);

        var unknown = SlipLink("snowflake", f => { f[40] = "keep"; });
        var decoded = Decode(unknown);
        Assert.Equal("snowflake", decoded.Values["tunnelType"]);
        var rebuilt = decoded.Rebuild(decoded.Values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.Equal("keep", Decode(rebuilt.Raw!).Values["preserved:slip:40"]);
    }

    [Fact]
    public void SoarUrl_AndJson_PreservedAndImportable()
    {
        var key = Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());
        var url = $"soar://soar.example.com?pk={Uri.EscapeDataString(key)}&resolvers=8.8.8.8,1.1.1.1&country=IR&vendor=z#SoarOld";
        var again = RoundTrip(url, v =>
        {
            v["name"] = "SoarNew";
            v["domain"] = "soar2.example.com";
        });
        Assert.Equal("SoarNew", again.Values["name"]);
        Assert.Equal("soar2.example.com", again.Values["domain"]);
        Assert.Equal("z", again.Values["preserved:soar-query:vendor"]);
        // Import converts to a runnable SlipNet Soar profile.
        var imported = Assert.Single(ProfileParser.ParseText(url).Profiles);
        Assert.Equal(EngineKind.SlipNet, imported.Engine);

        var json = "{\"schema\":\"whitedns.profile\",\"version\":1,\"vendorTop\":1,\"profile\":{\"name\":\"SoarJson\"," +
                   "\"country\":\"IR\",\"server\":{\"domain\":\"soar.example.com\",\"public_key\":\"" + key + "\"}," +
                   "\"resolvers\":[\"8.8.8.8\"],\"soarSettings\":{\"dnsTransport\":\"tcp\"}}}";
        var link = "soar://" + B64Url(json);
        var againJson = RoundTrip(link, v => v["name"] = "SoarJsonNew");
        Assert.Equal("SoarJsonNew", againJson.Values["name"]);
        Assert.Equal("1", againJson.Values["preserved:soar-json:vendorTop"]);
        Assert.Equal("tcp", againJson.Values["preserved:soar-setting:dnsTransport"]);
    }

    // ------------------------------------------------------------------ DNS tunnels

    [Fact]
    public void MasterDns_AllSectionsEditable_UnknownWrapperPreserved_AndImportable()
    {
        var values = ManualProfile.Defaults("masterdns");
        values["name"] = "Master Old";
        values["domains"] = "m.example.com";
        values["encryptionKey"] = "0123456789abcdef";
        var built = ManualProfile.Build("masterdns", values);
        Assert.True(built.Ok, built.Error);
        var raw = WithUnknownJson(built.Raw!, "masterdns://", "vendor", "\"keep\"");
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "Master New";
            v["domains"] = "m2.example.com";
            v["workers"] = "8";
            v["resolvers"] = "9.9.9.9:53";
        });
        Assert.Equal("Master New", again.Values["name"]);
        Assert.Equal("m2.example.com", again.Values["domains"]);
        Assert.Equal("8", again.Values["workers"]);
        Assert.Equal("keep", again.Values["preserved:masterdns:vendor"]);
        Assert.Equal(EngineKind.MasterDns, Assert.Single(ProfileParser.ParseText(raw).Profiles).Engine);
    }

    [Theory]
    [InlineData("stormdns")]
    [InlineData("cottendns")]
    public void TomlDnsTunnels_AllSectionsEditable_UnknownTomlAndWrapperPreserved(string protocol)
    {
        var values = ManualProfile.Defaults(protocol);
        values["name"] = protocol + " old";
        values["domains"] = "d.example.com";
        values["encryptionKey"] = "0123456789abcdef";
        var built = ManualProfile.Build(protocol, values);
        Assert.True(built.Ok, built.Error);
        // Inject an unknown TOML key and an unknown wrapper key.
        var token = built.Raw![(protocol.Length + 3)..];
        Assert.True(ProfileParser.TryDecodeBase64(token, out var text));
        var json = JsonNode.Parse(text) as JsonObject;
        json!["client_config"] = json["client_config"]!.GetValue<string>() + "\nVENDOR_KEY = \"keep-toml\"";
        json["vendor"] = "keep-wrapper";
        var raw = protocol + "://" + B64Url(json.ToJsonString());
        var again = RoundTrip(raw, v =>
        {
            v["name"] = protocol + " new";
            v["encryptionKey"] = "fedcba9876543210";
            v["resolvers"] = "9.9.9.9:53";
            v["preserved:toml:VENDOR_KEY"] = "\"edited-toml\"";
        });
        Assert.Equal(protocol + " new", again.Values["name"]);
        Assert.Equal("fedcba9876543210", again.Values["encryptionKey"]);
        Assert.Equal("\"edited-toml\"", again.Values["preserved:toml:VENDOR_KEY"]);
        Assert.Equal("keep-wrapper", again.Values["preserved:" + protocol + ":vendor"]);
        Assert.Single(ProfileParser.ParseText(raw).Profiles);
    }

    [Fact]
    public void Mhrv_AndPatterniha_AllSectionsEditable_UnknownPreserved()
    {
        var mhrvValues = ManualProfile.Defaults("mhrv");
        mhrvValues["name"] = "MHRV Old";
        mhrvValues["scriptUrl"] = "https://script.google.com/macros/s/AKfycbxABCDEFGHIJ/exec";
        mhrvValues["authKey"] = "0123456789abcdef0123";
        var mhrvBuilt = ManualProfile.Build("mhrv", mhrvValues);
        Assert.True(mhrvBuilt.Ok, mhrvBuilt.Error);
        var mhrvRaw = WithUnknownJson(mhrvBuilt.Raw!, "mhrv-rs://", "vendor", "\"keep\"");
        var mhrvAgain = RoundTrip(mhrvRaw, v =>
        {
            v["frontDomain"] = "www.example.org";
            v["authKey"] = "fedcba9876543210fedc";
        });
        Assert.Equal("www.example.org", mhrvAgain.Values["frontDomain"]);
        Assert.Equal("fedcba9876543210fedc", mhrvAgain.Values["authKey"]);
        Assert.Equal("keep", mhrvAgain.Values["preserved:mhrv:vendor"]);
        Assert.Equal("8080", mhrvAgain.Values["preserved:mhrv-config:listen_port"]);

        var patternValues = ManualProfile.Defaults("patterniha");
        patternValues["name"] = "Pattern Old";
        patternValues["baseLink"] = $"vless://{Uuid}@203.0.113.10:443?type=tcp&security=tls&sni=example.com#base";
        patternValues["connectIp"] = "104.16.0.1";
        patternValues["fakeSni"] = "cdn.example.org";
        var patternBuilt = ManualProfile.Build("patterniha", patternValues);
        Assert.True(patternBuilt.Ok, patternBuilt.Error);
        var patternRaw = WithUnknownJson(patternBuilt.Raw!, "snispoof://", "vendor", "\"keep\"");
        var patternAgain = RoundTrip(patternRaw, v =>
        {
            v["fakeSni"] = "front.example.net";
            v["connectIp"] = "104.16.0.2";
        });
        Assert.Equal("front.example.net", patternAgain.Values["fakeSni"]);
        Assert.Equal("104.16.0.2", patternAgain.Values["connectIp"]);
        Assert.Equal("keep", patternAgain.Values["preserved:patterniha:vendor"]);
    }

    // ------------------------------------------------------------------ TIREXNET DNS / DNS Changer

    private static string TirexNetDnsLink()
    {
        var values = ManualProfile.Defaults("tirexnetdns");
        values["name"] = "Home DNS";
        values["domain"] = "t.hrm.qzz.io";
        values["pubkey"] = Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray())
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        values["token"] = "sample-token-not-real";
        values["resolvers"] = "8.8.8.8\n1.1.1.1";
        values["queryTypes"] = "TXT, AAAA, HTTPS";
        values["mtu"] = "110";
        values["dnsTcp"] = "auto";
        values["mode"] = "nin";
        values["quota"] = "1073741824";
        values["expiry"] = "1893456000";
        var built = ManualProfile.Build("tirexnetdns", values);
        Assert.True(built.Ok, built.Error);
        return built.Raw!;
    }

    [Fact]
    public void TirexNetDns_ManualHasEveryField_AndDecoderRoundTrips()
    {
        var keys = ManualProfile.Fields("tirexnetdns").Select(f => f.Key).ToHashSet();
        foreach (var key in new[]
                 {
                     "v", "tag", "name", "domain", "pubkey", "token", "resolvers",
                     "queryTypes", "mtu", "dnsTcp", "mode", "quota", "expiry",
                 })
            Assert.Contains(key, keys);

        var raw = WithUnknownJson(TirexNetDnsLink(), "tirexnet://", "vendor", "{\"keep\":1}");
        var decoded = Decode(raw);
        Assert.Equal("tirexnetdns", decoded.ProtocolId);
        Assert.Equal("t.hrm.qzz.io", decoded.Values["domain"]);
        Assert.Equal("sample-token-not-real", decoded.Values["token"]);
        Assert.Equal("1073741824", decoded.Values["quota"]);
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "Home DNS 2";
            v["resolvers"] = "9.9.9.9\n8.8.4.4";
            v["queryTypes"] = "TXT, MX, A";
            v["mtu"] = "128";
            v["dnsTcp"] = "only";
            v["mode"] = "global";
        });
        Assert.Equal("Home DNS 2", again.Values["name"]);
        Assert.Contains("9.9.9.9", again.Values["resolvers"]);
        Assert.Equal("TXT, MX, A", again.Values["queryTypes"]);
        Assert.Equal("128", again.Values["mtu"]);
        Assert.Equal("only", again.Values["dnsTcp"]);
        Assert.Equal("global", again.Values["mode"]);
        Assert.Contains("keep", again.Values["preserved:tirexnetdns:vendor"]);
        // Still a DNS config, never confused with a share link.
        Assert.True(TirexNetDnsProfile.IsScheme(TirexNetDnsLink()));
        Assert.False(TirexShare.IsShare(TirexNetDnsLink()));
    }

    [Fact]
    public void DnsChanger_ManualDecoderImportAndEngineCommands()
    {
        var values = ManualProfile.Defaults("dnschanger");
        values["name"] = "Cloudflare DNS";
        values["ipv4Primary"] = "1.1.1.1";
        values["ipv4Secondary"] = "1.0.0.1";
        values["ipv6Primary"] = "2606:4700:4700::1111";
        var built = ManualProfile.Build("dnschanger", values);
        Assert.True(built.Ok, built.Error);
        var raw = WithUnknownJson(built.Raw!, "dnschanger://", "vendor", "\"keep\"");
        var again = RoundTrip(raw, v => v["ipv4Primary"] = "9.9.9.9");
        Assert.Equal("9.9.9.9", again.Values["ipv4Primary"]);
        Assert.Equal("keep", again.Values["preserved:dnschanger:vendor"]);

        var profile = Assert.Single(ProfileParser.ParseText(raw).Profiles);
        Assert.Equal(EngineKind.DnsChanger, profile.Engine);
        Assert.Empty(ConfigValidator.Validate(profile));
        Assert.Equal("DNS Changer", EngineCatalog.Get(EngineKind.DnsChanger).Name);

        Assert.True(DnsChangerProfile.TryDecode(raw, out var data, out _));
        var apply = DnsChangerEngine.ApplyCommands("Wi-Fi", data!);
        Assert.Contains(apply, c => c.Contains("ipv4") && c.Contains("1.1.1.1"));
        var restore = DnsChangerEngine.RestoreCommands("Wi-Fi",
            new[] { "192.168.1.1" }, dhcpV4: false, Array.Empty<string>(), dhcpV6: true);
        Assert.Contains(restore, c => c.Contains("192.168.1.1"));
        Assert.Contains(restore, c => c.Contains("ipv6") && c.Contains("dhcp"));
    }

    // ------------------------------------------------------------------ Xray JSON / OpenVPN / Share

    [Fact]
    public void XrayJson_AllSectionsEditable_RoutingAndOtherOutboundsPreserved()
    {
        var raw = """
        {
          "remarks": "JSON Old",
          "log": { "loglevel": "warning" },
          "dns": { "servers": ["1.1.1.1"] },
          "routing": { "domainStrategy": "IPIfNonMatch", "rules": [{ "type": "field", "outboundTag": "direct", "domain": ["geosite:private"] }] },
          "outbounds": [
            { "tag": "proxy", "protocol": "vless",
              "settings": { "vnext": [{ "address": "203.0.113.10", "port": 443,
                "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision" }] }] },
              "streamSettings": { "network": "tcp", "security": "reality",
                "realitySettings": { "serverName": "www.example.com", "fingerprint": "chrome",
                  "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "shortId": "ab12", "spiderX": "/spider" } },
              "mux": { "enabled": false } },
            { "tag": "direct", "protocol": "freedom" }
          ]
        }
        """;
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "JSON New";
            v["host"] = "198.51.100.9";
            v["sni"] = "cdn.example.org";
            v["preserved:xrayjson-path:routing.domainStrategy"] = "AsIs";
        }, "JSON Old.json");
        Assert.Equal("xray-json", again.ProtocolId);
        Assert.Equal("JSON New", again.Values["name"]);
        Assert.Equal("198.51.100.9", again.Values["host"]);
        Assert.Equal("cdn.example.org", again.Values["sni"]);
        Assert.Equal("AsIs", again.Values["preserved:xrayjson-path:routing.domainStrategy"]);
        Assert.Equal("warning", again.Values["preserved:xrayjson-path:log.loglevel"]);
        Assert.Equal("freedom", again.Values["preserved:xrayjson-path:outbounds[1].protocol"]);
        Assert.Equal("/spider", again.Values["preserved:xrayjson-path:outbounds[0].streamSettings.realitySettings.spiderX"]);
    }

    [Fact]
    public void OpenVpn_AllSectionsEditable_UnknownDirectivesAndBlocksPreserved()
    {
        var raw = "# my ovpn\nclient\ndev tun\nproto udp\nremote vpn.example.com 1194\n" +
                  "resolv-retry infinite\nnobind\ncipher AES-256-GCM\nauth SHA256\nremote-random\n" +
                  "auth-user-pass\n<auth-user-pass>\nuser1\npass1\n</auth-user-pass>\n" +
                  "<ca>\n-----BEGIN CERTIFICATE-----\nMIIBsample\n-----END CERTIFICATE-----\n</ca>\n" +
                  "<extra-certs>\n-----BEGIN CERTIFICATE-----\nMIIBextra\n-----END CERTIFICATE-----\n</extra-certs>\n";
        var again = RoundTrip(raw, v =>
        {
            v["name"] = "OVPN New";
            v["remoteHost"] = "vpn2.example.com";
            v["remotePort"] = "443";
            v["proto"] = "tcp";
            v["cipher"] = "AES-128-GCM";
            v["username"] = "user2";
            v["preserved:ovpn:remote-random#1"] = "";
        }, "OVPN Old.ovpn");
        Assert.Equal("openvpn", again.ProtocolId);
        Assert.Equal("vpn2.example.com", again.Values["remoteHost"]);
        Assert.Equal("443", again.Values["remotePort"]);
        Assert.Equal("tcp", again.Values["proto"]);
        Assert.Equal("AES-128-GCM", again.Values["cipher"]);
        Assert.Equal("user2", again.Values["username"]);
        Assert.Contains("MIIBsample", again.Values["ca"]);
        Assert.Contains("MIIBextra", again.Values["preserved:ovpn-block:extra-certs"]);
        Assert.Equal("infinite", again.Values["preserved:ovpn:resolv-retry#1"]);
    }

    [Fact]
    public void ShareLink_AllSectionsEditable_UnknownFieldsPreserved_SeparateFromDns()
    {
        var inner = $"vless://{Uuid}@203.0.113.10:443?type=tcp&security=tls&sni=example.com#Inner";
        var link = TirexShare.Encode(new TirexShare.Payload
        {
            Name = "Shared Old",
            Engine = "XRAY",
            Raw = inner,
            DnsResolvers = new() { "1.1.1.1" },
            SelectedResolver = "1.1.1.1",
            Country = "IR",
            CustomSettings = new() { ["k"] = "v" },
            Extra = new() { ["vendor"] = "\"keep\"" },
        });
        // Normal share: every section editable, unknown fields preserved.
        var again = RoundTrip(link, v =>
        {
            v["name"] = "Shared New";
            v["country"] = "DE";
        });
        Assert.Equal("tirexnet-share", again.ProtocolId);
        Assert.Equal("Shared New", again.Values["name"]);
        Assert.Equal("DE", again.Values["country"]);
        Assert.Equal("false", again.Values["protected"]);
        Assert.Equal(inner, again.Values["innerRaw"]);
        Assert.Equal("\"keep\"", again.Values["preserved:share:vendor"]);

        // Turning Protected on while rebuilding creates a locked share:
        // the payload carries it (unknown fields included) and the decoder
        // then refuses to reopen it — the recipient cannot view or edit it.
        var values = new Dictionary<string, string>(again.Values) { ["protected"] = "true" };
        var rebuilt = again.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        var payload = TirexShare.Decode(rebuilt.Raw!);
        Assert.True(payload.Protected);
        Assert.Equal("Shared New", payload.Name);
        Assert.Equal("DE", payload.Country);
        Assert.Equal(inner, payload.Raw);
        Assert.Equal("\"keep\"", payload.Extra["vendor"]);
        Assert.False(StructuredDecoder.TryDecode(rebuilt.Raw, null, out _, out var err));
        Assert.Contains("protected", err, StringComparison.OrdinalIgnoreCase);
        Assert.True(TirexShare.IsShare(link));
        Assert.False(TirexNetDnsProfile.IsScheme(link));
    }

    // ------------------------------------------------------------------ manual + QR

    [Fact]
    public void ManualProtocols_CoverEveryFormat_WithFields()
    {
        var ids = ManualProfile.Protocols.Select(p => p.Id).ToHashSet();
        foreach (var id in new[]
                 {
                     "vless", "vmess", "trojan", "shadowsocks", "wireguard", "amneziawg",
                     "slipnet-ss", "slipnet-dnstt", "slipnet-vaydns", "slipnet-soar",
                     "tirexnetdns", "masterdns", "stormdns", "cottendns",
                     "patterniha", "mhrv", "dnschanger", "openvpn", "xray-json",
                 })
            Assert.Contains(id, ids);
        foreach (var protocol in ManualProfile.Protocols)
            Assert.NotEmpty(ManualProfile.Fields(protocol.Id));
    }

    [Fact]
    public void ManualOpenVpn_AndXrayJson_BuildValidProfiles()
    {
        var ovpn = ManualProfile.Defaults("openvpn");
        ovpn["name"] = "Manual OVPN";
        ovpn["remoteHost"] = "vpn.example.com";
        ovpn["ca"] = "-----BEGIN CERTIFICATE-----\nMIIBsample\n-----END CERTIFICATE-----";
        var ovpnBuilt = ManualProfile.Build("openvpn", ovpn);
        Assert.True(ovpnBuilt.Ok, ovpnBuilt.Error);
        Assert.Equal(EngineKind.OpenVpn,
            Assert.Single(ProfileParser.ParseText(ovpnBuilt.Raw!, ovpnBuilt.FileName).Profiles).Engine);

        var json = ManualProfile.Defaults("xray-json");
        json["name"] = "Manual JSON";
        json["host"] = "203.0.113.10";
        json["id"] = Uuid;
        json["sni"] = "example.com";
        var jsonBuilt = ManualProfile.Build("xray-json", json);
        Assert.True(jsonBuilt.Ok, jsonBuilt.Error);
        Assert.Equal("xray-json",
            Assert.Single(ProfileParser.ParseText(jsonBuilt.Raw!).Profiles).Protocol);
    }

    [Fact]
    public void QrDecoder_ReadsVlessAndTirexNetDns_AndRejectsBlankImages()
    {
        foreach (var text in new[]
                 {
                     $"vless://{Uuid}@203.0.113.10:443?type=tcp&security=tls&sni=example.com#QR",
                     TirexNetDnsLink(),
                 })
        {
            var (pixels, width, height) = RenderQr(text);
            var decodedText = QrDecoder.DecodeGrayscale(pixels, width, height);
            Assert.Equal(text, decodedText);
            // The scanned text opens in the structured decoder before saving.
            var decoded = Decode(decodedText!);
            Assert.NotEmpty(decoded.Fields);
        }
        var blank = new byte[100 * 100];
        Array.Fill(blank, (byte)255);
        Assert.Null(QrDecoder.DecodeGrayscale(blank, 100, 100));
    }

    private static (byte[] Pixels, int Width, int Height) RenderQr(string text)
    {
        var writer = new ZXing.QrCode.QRCodeWriter();
        var matrix = writer.encode(text, ZXing.BarcodeFormat.QR_CODE, 0, 0);
        const int scale = 8;
        const int quiet = 4;
        var width = (matrix.Width + quiet * 2) * scale;
        var height = (matrix.Height + quiet * 2) * scale;
        var pixels = new byte[width * height];
        Array.Fill(pixels, (byte)255);
        for (var y = 0; y < matrix.Height; y++)
        for (var x = 0; x < matrix.Width; x++)
        {
            if (!matrix[x, y]) continue;
            for (var dy = 0; dy < scale; dy++)
            for (var dx = 0; dx < scale; dx++)
                pixels[((y + quiet) * scale + dy) * width + (x + quiet) * scale + dx] = 0;
        }
        return (pixels, width, height);
    }

    [Fact]
    public void UnknownFormat_GetsAClearError_NotNoStructuredDecoder()
    {
        Assert.False(StructuredDecoder.TryDecode("hello world", null, out var decoded, out var error));
        Assert.Null(decoded);
        Assert.Contains("not recognised", error);
        Assert.DoesNotContain("no structured decoder", error, StringComparison.OrdinalIgnoreCase);
    }
}
