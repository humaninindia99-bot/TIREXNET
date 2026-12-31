using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>
/// 2026-12-31 Windows fix round: whitedns.profile samples (soar/cotten/master),
/// VMess variants, no-lock profiles, Query-type toggles/engine selection,
/// WireGuard/OpenVPN connect-path validation. All keys here are synthetic.
/// </summary>
public class WindowsFix20261231Tests
{
    private static string B64Url(string text) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static readonly string FakeKey =
        Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());

    private static string WhiteDns(string scheme, string extraProfile = "") =>
        scheme + "://" + B64Url(
            "{\"profile\":{\"name\":\"Sample\",\"server\":{\"domain\":\"t.example.com\",\"public_key\":\"" +
            FakeKey + "\"},\"settings\":{\"mtu\":1280,\"workers\":4,\"listen_port\":18000," +
            "\"log_level\":\"WARN\",\"custom_setting\":\"keep-me\"}," +
            "\"resolvers\":[{\"address\":\"1.1.1.1\",\"port\":53},\"8.8.8.8\"]," +
            "\"encryption\":{\"method\":1,\"key\":\"synthetic-shared-key\"}" + extraProfile +
            "},\"schema\":\"whitedns.profile\",\"version\":1,\"vendor_unknown\":{\"x\":7}}") +
            "#Sample";

    [Theory]
    [InlineData("soar")]
    [InlineData("cottendns")]
    [InlineData("masterdns")]
    public void WhiteDnsProfile_Imports_AndDecodesEveryNestedSection(string scheme)
    {
        var raw = WhiteDns(scheme);
        var parsed = ProfileParser.ParseText(raw);
        Assert.True(parsed.Profiles.Count == 1,
            scheme + ": " + string.Join("; ", parsed.Errors));
        Assert.Empty(ConfigValidator.Validate(parsed.Profiles[0]));

        Assert.True(StructuredDecoder.TryDecode(raw, null, out var decoded, out var err), err);
        Assert.NotNull(decoded);
        // Nested leaves are visible/editable as preserved fields.
        Assert.Contains(decoded!.Fields, f => f.Key.Contains("vendor_unknown"));
        Assert.Contains(decoded.Fields, f => f.Key.Contains("custom_setting"));
        Assert.Contains(decoded.Fields, f => f.Key.Contains("encryption"));

        var values = new Dictionary<string, string>(decoded.Values, StringComparer.Ordinal);
        if (scheme == "soar")
        {
            values["domain"] = "t2.example.com";
            values["resolvers"] = "9.9.9.9\n1.0.0.1";
        }
        else
        {
            values["domains"] = "t2.example.com";
            values["resolvers"] = "9.9.9.9\n1.0.0.1";
            values["encryptionKey"] = "synthetic-shared-key-2";
        }
        var rebuilt = decoded.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.True(StructuredDecoder.TryDecode(rebuilt.Raw!, null, out var again, out var err2), err2);
        Assert.Contains(again!.Values.Values, v => v.Contains("keep-me"));
        Assert.Contains(again.Values.Values, v => v.Contains("t2.example.com"));
        Assert.Single(ProfileParser.ParseText(rebuilt.Raw!).Profiles);
    }

    [Fact]
    public void WhiteDnsProfile_AliasSpellings_Import()
    {
        // settings as soarSettings, resolvers as string, encryption flat, hex key.
        var hex = Convert.ToHexString(Enumerable.Range(1, 32).Select(i => (byte)i).ToArray());
        var raw = "masterdns://" + B64Url(
            "{\"profile\":{\"name\":\"Alias\",\"server\":{\"host\":\"t.example.com\"}," +
            "\"soarSettings\":{\"encryption_method\":\"xor\",\"encryption_key\":\"synthetic\"}," +
            "\"resolvers\":\"1.1.1.1, 8.8.8.8\",\"public_key\":\"" + hex + "\"}," +
            "\"schema\":\"whitedns.profile\",\"version\":1}");
        Assert.Single(ProfileParser.ParseText(raw).Profiles);
    }

    [Fact]
    public void Vmess_UrlForm_RoundTripsAsUrl_UnknownQueryPreserved()
    {
        var raw = "vmess://11111111-2222-3333-4444-555555555555@203.0.113.10:443" +
                  "?encryption=aes-128-gcm&aid=2&type=ws&security=tls&sni=cdn.example.com" +
                  "&host=cdn.example.com&path=%2Fws&vendor=keep-me#Old";
        Assert.True(StructuredDecoder.TryDecode(raw, null, out var decoded, out var err), err);
        Assert.Equal("uri", decoded!.Form);
        Assert.Equal("2", decoded.Values["alterId"]);
        var values = new Dictionary<string, string>(decoded.Values, StringComparer.Ordinal)
        {
            ["name"] = "New",
            ["host"] = "198.51.100.7",
        };
        var rebuilt = decoded.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.StartsWith("vmess://11111111-", rebuilt.Raw);
        Assert.Contains("vendor=keep-me", rebuilt.Raw);
        Assert.Single(ProfileParser.ParseText(rebuilt.Raw!).Profiles);
    }

    [Fact]
    public void Vmess_JsonForm_NumericTypesAndUnknownPreserved()
    {
        var json = "{\"v\":2,\"ps\":\"Old\",\"add\":\"203.0.113.10\",\"port\":443," +
                   "\"id\":\"11111111-2222-3333-4444-555555555555\",\"aid\":0,\"scy\":\"auto\"," +
                   "\"net\":\"ws\",\"type\":\"none\",\"host\":\"cdn.example.com\",\"path\":\"/ws\"," +
                   "\"tls\":true,\"sni\":\"cdn.example.com\",\"vendor\":{\"nested\":[1,2]}}";
        var raw = "vmess://" + B64Url(json);
        var profile = Assert.Single(ProfileParser.ParseText(raw).Profiles);
        Assert.Empty(ConfigValidator.Validate(profile));
        Assert.True(StructuredDecoder.TryDecode(raw, null, out var decoded, out var err), err);
        Assert.Equal("tls", decoded!.Values["security"]);
        var values = new Dictionary<string, string>(decoded.Values, StringComparer.Ordinal)
        {
            ["port"] = "8443",
        };
        var rebuilt = decoded.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.True(ProfileParser.TryDecodeBase64(rebuilt.Raw!["vmess://".Length..].Split('#')[0], out var text));
        var node = JsonNode.Parse(text) as JsonObject;
        Assert.Equal(System.Text.Json.JsonValueKind.Number, node!["port"]!.GetValueKind());
        Assert.NotNull(node["vendor"]);
    }

    [Fact]
    public void ProtectedShare_On_ImportsLocked_NotEditableCopyableShareable()
    {
        var local = new Profile
        {
            Name = "Home", Engine = EngineKind.Xray, Protocol = "vless",
            Server = "203.0.113.10", Port = 443,
            Raw = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls&sni=example.com#Home",
        };
        var link = ShareExport.CreateLink(local, protectedShare: true);
        var imported = Assert.Single(ProfileParser.ParseText(link).Profiles);
        Assert.True(imported.Protected);
        Assert.NotEqual(imported.Endpoint, imported.DisplayEndpoint);
        Assert.NotNull(ShareExport.WhyNotShareable(imported));
        Assert.False(StructuredDecoder.TryDecode(link, null, out _, out var err));
        Assert.Contains("protected", err, StringComparison.OrdinalIgnoreCase);
        // Same config imported by the user themselves: fully editable.
        var own = Assert.Single(ProfileParser.ParseText(local.Raw).Profiles);
        Assert.False(own.Protected);
        Assert.True(StructuredDecoder.TryDecode(own.Raw, null, out _, out var err2), err2);
    }

    [Fact]
    public void SlipNetEnc_DecodesAllFields_AndPlainLockIsRemoved()
    {
        // Build a locked plain record, then check import unlocks + restores resolvers.
        var fields = new string[84];
        Array.Fill(fields, "");
        fields[0] = "30"; fields[1] = "dnstt"; fields[2] = "Locked";
        fields[3] = "t.example.com"; fields[4] = "";
        fields[11] = Convert.ToHexString(new byte[32]).ToLowerInvariant();
        fields[31] = "1"; fields[32] = "deadbeef"; fields[36] = "1";
        fields[37] = "1.1.1.1:53:0";
        var raw = "slipnet://" + Convert.ToBase64String(
            Encoding.UTF8.GetBytes(string.Join("|", fields))).TrimEnd('=');
        var profile = Assert.Single(ProfileParser.ParseText(raw).Profiles);
        Assert.True(SlipNetProfile.TryParse(profile.Raw, out var sn, out var err), err);
        Assert.Contains("1.1.1.1", sn!.Resolvers);
        Assert.Equal("0", sn.Fields[31]);
        Assert.Equal("", sn.Fields[32]);
        Assert.True(StructuredDecoder.TryDecode(raw, null, out var decoded, out var derr), derr);
        Assert.Contains(decoded!.Fields, f => f.Key == "preserved:slip:31");
    }

    [Fact]
    public void TirexNetDns_QueryTypesToggleField_AndEngineUsesExactlySelected()
    {
        var field = ManualProfile.Fields("tirexnetdns").Single(f => f.Key == "queryTypes");
        Assert.Equal(FieldKind.ToggleSet, field.Kind);
        Assert.Equal(new[] { "TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A" }, field.Choices);

        var values = ManualProfile.Defaults("tirexnetdns");
        values["pubkey"] = Convert.ToBase64String(new byte[32]).TrimEnd('=')
            .Replace('+', '-').Replace('/', '_');
        values["token"] = "synthetic-token";
        values["queryTypes"] = "MX, A";
        var built = ManualProfile.Build("tirexnetdns", values);
        Assert.True(built.Ok, built.Error);
        Assert.True(TirexNetDnsProfile.TryDecode(built.Raw!, out var config, out var err), err);
        Assert.Equal(new[] { "MX", "A" }, config!.QueryTypes);

        using var engine = new global::TirexNet.Dns.TirexNetDnsEngine(config);
        Assert.Equal(new[] { "MX", "A" }, engine.SelectedQueryTypes);
        Assert.Equal("idle", engine.State);

        values["queryTypes"] = "";
        Assert.False(ManualProfile.Build("tirexnetdns", values).Ok);

        var bad = new global::TirexNet.Dns.TirexNetDnsConfig
        {
            Domain = "t.example.com", Pubkey = new byte[32], Token = "synthetic",
            QueryTypes = new List<string> { "BOGUS" },
        };
        Assert.Throws<ArgumentException>(() =>
            new global::TirexNet.Dns.TirexNetDnsEngine(bad));
        Assert.True(global::TirexNet.Dns.TirexNetDnsEngine.SelfTest());
    }

    [Fact]
    public void WireGuard_MissingEndpoint_IsAClearError()
    {
        var raw = "[Interface]\nPrivateKey = " + FakeKey + "\nAddress = 10.0.0.2/32\n\n" +
                  "[Peer]\nPublicKey = " + FakeKey + "\nAllowedIPs = 0.0.0.0/0\n";
        var profile = Assert.Single(ProfileParser.ParseText(raw, "wg.conf").Profiles);
        var problems = ConfigValidator.Validate(profile);
        Assert.Contains(problems, p => p.Contains("Endpoint is missing"));
    }

    [Fact]
    public void OpenVpn_ConnectionBlock_RemoteDecodesAndRebuildsInsideBlock()
    {
        var raw = "client\ndev tun\n<connection>\nremote vpn.example.com 1194 udp\nproto udp\n</connection>\n" +
                  "auth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----\n</ca>\n" +
                  "<auth-user-pass>\nuser1\nsynthetic-pass\n</auth-user-pass>\n";
        var profile = Assert.Single(ProfileParser.ParseText(raw, "vpn.ovpn").Profiles);
        Assert.Equal("vpn.example.com", profile.Server);
        Assert.Empty(OpenVpnConfig.Validate(raw));
        Assert.True(StructuredDecoder.TryDecode(raw, "vpn.ovpn", out var decoded, out var err), err);
        Assert.Equal("vpn.example.com", decoded!.Values["remoteHost"]);
        var values = new Dictionary<string, string>(decoded.Values, StringComparer.Ordinal)
        {
            ["remoteHost"] = "vpn2.example.com",
            ["remotePort"] = "443",
            ["proto"] = "tcp",
        };
        var rebuilt = decoded.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.Contains("<connection>\nremote vpn2.example.com 443", rebuilt.Raw);
        Assert.Contains("proto tcp", rebuilt.Raw);
        Assert.Equal("vpn2.example.com",
            Assert.Single(ProfileParser.ParseText(rebuilt.Raw!, "vpn.ovpn").Profiles).Server);
    }

    [Fact]
    public void OpenVpn_ClearErrorMapping()
    {
        Assert.Contains("username or password",
            OpenVpnEngine.ClearError("AUTH_FAILED")!);
        Assert.Contains("could not be resolved",
            OpenVpnEngine.ClearError("Cannot resolve host address: x")!);
        Assert.Null(OpenVpnEngine.ClearError("Initialization Sequence Completed"));
    }
}
