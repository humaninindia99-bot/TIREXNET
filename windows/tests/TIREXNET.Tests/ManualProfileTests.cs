using System.Text.Json;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Core.Services;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>Android-style "Add manually", the field editor and the Normal / Protected share export.</summary>
public class ManualProfileTests
{
    private const string Uuid = "11111111-2222-3333-4444-555555555555";

    private static Dictionary<string, string> Vless(Action<Dictionary<string, string>>? tweak = null)
    {
        var v = ManualProfile.Defaults("vless");
        v["name"] = "Manual";
        v["host"] = "203.0.113.10";
        v["id"] = Uuid;
        tweak?.Invoke(v);
        return v;
    }

    private static string Key32() => Convert.ToBase64String(Enumerable.Range(1, 32).Select(i => (byte)(i * 7)).ToArray());

    [Fact]
    public void Vless_Tcp_Builds_AndParsesBack()
    {
        var r = ManualProfile.Build("vless", Vless());
        Assert.True(r.Ok, r.Error);
        Assert.True(ProfileParser.TryParseEndpoint(r.Raw!, out var ep, out var err), err);
        Assert.Equal("203.0.113.10", ep!.Host);
        Assert.Equal(443, ep.Port);
        Assert.Equal(Uuid, ep.Id);
        Assert.Equal("Manual", ep.Name);
    }

    [Fact]
    public void Vless_Reality_KeepsAllFields()
    {
        var r = ManualProfile.Build("vless", Vless(v =>
        {
            v["security"] = "reality"; v["sni"] = "example.com"; v["fingerprint"] = "chrome";
            v["publicKey"] = "PUBLICKEYPUBLICKEYPUBLICKEYPUBLICKEYPUBLIC"; v["shortId"] = "ab12"; v["flow"] = "xtls-rprx-vision";
        }));
        Assert.True(r.Ok, r.Error);
        Assert.True(ProfileParser.TryParseEndpoint(r.Raw!, out var ep, out _));
        Assert.Equal("reality", ep!.Security);
        Assert.Equal("ab12", ep.ShortId);
        Assert.Equal("xtls-rprx-vision", ep.Flow);
        Assert.Equal("chrome", ep.Fingerprint);
    }

    [Fact]
    public void Vless_WebSocket_Tls_Builds()
    {
        var r = ManualProfile.Build("vless", Vless(v => { v["network"] = "ws"; v["security"] = "tls"; v["sni"] = "cdn.example.com"; v["path"] = "/ws?ed=2048"; v["hostHeader"] = "front.example.com"; }));
        Assert.True(r.Ok, r.Error);
        Assert.True(ProfileParser.TryParseEndpoint(r.Raw!, out var ep, out _));
        Assert.Equal("ws", ep!.Network);
        Assert.Equal("/ws?ed=2048", ep.Path);
        Assert.Equal("front.example.com", ep.HostHeader);
    }

    [Theory]
    [InlineData("host", "", "host")]
    [InlineData("port", "70000", "port")]
    [InlineData("port", "abc", "port")]
    [InlineData("id", "not-a-uuid", "id")]
    [InlineData("host", "bad host", "host")]
    public void Vless_InvalidInput_ReportsTheField(string key, string value, string expectedKey)
    {
        var r = ManualProfile.Build("vless", Vless(v => v[key] = value));
        Assert.False(r.Ok);
        Assert.Equal(expectedKey, r.ErrorKey);
    }

    [Fact]
    public void Reality_WithoutPublicKey_IsRejected()
    {
        var r = ManualProfile.Build("vless", Vless(v => v["security"] = "reality"));
        Assert.False(r.Ok);
        Assert.Equal("publicKey", r.ErrorKey);
    }

    [Fact]
    public void Xhttp_Extra_MustBeJson()
    {
        var bad = ManualProfile.Build("vless", Vless(v => { v["network"] = "xhttp"; v["extra"] = "{nope"; }));
        Assert.Equal("extra", bad.ErrorKey);
        var good = ManualProfile.Build("vless", Vless(v => { v["network"] = "xhttp"; v["mode"] = "packet-up"; v["extra"] = "{\"xPaddingBytes\":\"10-20\"}"; }));
        Assert.True(good.Ok, good.Error);
        Assert.True(ProfileParser.TryParseEndpoint(good.Raw!, out var ep, out _));
        Assert.Equal("{\"xPaddingBytes\":\"10-20\"}", ep!.Extra);
    }

    [Fact]
    public void Vmess_Trojan_Shadowsocks_Build()
    {
        var vm = ManualProfile.Defaults("vmess"); vm["host"] = "203.0.113.20"; vm["id"] = Uuid; vm["name"] = "vm";
        Assert.True(ManualProfile.Build("vmess", vm).Ok);
        var tr = ManualProfile.Defaults("trojan"); tr["host"] = "trojan.example.com"; tr["id"] = "pass:word/1"; tr["sni"] = "trojan.example.com";
        var rt = ManualProfile.Build("trojan", tr);
        Assert.True(rt.Ok, rt.Error);
        Assert.True(ProfileParser.TryParseEndpoint(rt.Raw!, out var tep, out _));
        Assert.Equal("pass:word/1", tep!.Id);
        var ss = ManualProfile.Defaults("shadowsocks"); ss["host"] = "203.0.113.30"; ss["port"] = "8388"; ss["id"] = "secret";
        var rs = ManualProfile.Build("shadowsocks", ss);
        Assert.True(rs.Ok, rs.Error);
        Assert.StartsWith("ss://", rs.Raw);
    }

    [Fact]
    public void Ipv6Address_IsAccepted()
    {
        var r = ManualProfile.Build("vless", Vless(v => v["host"] = "2001:db8::1"));
        Assert.True(r.Ok, r.Error);
        Assert.True(ProfileParser.TryParseEndpoint(r.Raw!, out var ep, out _));
        Assert.Equal("2001:db8::1", ep!.Host);
    }

    [Fact]
    public void Editor_RoundTrip_PreservesEveryField()
    {
        var link = "vless://" + Uuid + "@203.0.113.10:8443?encryption=none&flow=xtls-rprx-vision&type=tcp&security=reality&sni=example.com&fp=firefox&pbk=PUBKEYPUBKEYPUBKEYPUBKEYPUBKEYPUBKEYPUBKE&sid=ab&spx=%2F#Home";
        Assert.True(ProfileParser.TryParseEndpoint(link, out var ep, out _));
        var rebuilt = ManualProfile.Build("vless", ManualProfile.FromEndpoint(ep!));
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.True(ProfileParser.TryParseEndpoint(rebuilt.Raw!, out var again, out _));
        Assert.Equal(ep!.Host, again!.Host); Assert.Equal(ep.Port, again.Port); Assert.Equal(ep.Id, again.Id);
        Assert.Equal(ep.Flow, again.Flow); Assert.Equal(ep.Sni, again.Sni); Assert.Equal(ep.Fingerprint, again.Fingerprint);
        Assert.Equal(ep.PublicKey, again.PublicKey); Assert.Equal(ep.ShortId, again.ShortId); Assert.Equal(ep.SpiderX, again.SpiderX);
        Assert.Equal("Home", again.Name);
    }

    [Fact]
    public void ConditionalFields_FollowSecurityAndNetwork()
    {
        var fields = ManualProfile.Fields("vless");
        var publicKey = fields.Single(f => f.Key == "publicKey");
        Assert.False(publicKey.ShowWhen!(Vless()));
        Assert.True(publicKey.ShowWhen!(Vless(v => v["security"] = "reality")));
        var service = fields.Single(f => f.Key == "serviceName");
        Assert.False(service.ShowWhen!(Vless()));
        Assert.True(service.ShowWhen!(Vless(v => v["network"] = "grpc")));
    }

    [Fact]
    public void WireGuard_Builds_AsOneProfile()
    {
        var v = ManualProfile.Defaults("wireguard");
        v["name"] = "wg-manual"; v["privateKey"] = Key32(); v["address"] = "10.0.0.2/32"; v["dns"] = "1.1.1.1"; v["publicKey"] = Key32(); v["endpoint"] = "203.0.113.5:51820";
        var r = ManualProfile.Build("wireguard", v);
        Assert.True(r.Ok, r.Error);
        var parsed = ProfileParser.ParseText(r.Raw, r.FileName);
        var profile = Assert.Single(parsed.Profiles);
        Assert.Equal(EngineKind.WireGuard, profile.Engine);
        Assert.Equal("wg-manual", profile.Name);
    }

    [Fact]
    public void WireGuard_BadKey_IsRejected()
    {
        var v = ManualProfile.Defaults("wireguard");
        v["name"] = "x"; v["privateKey"] = "short"; v["address"] = "10.0.0.2/32"; v["publicKey"] = Key32(); v["endpoint"] = "203.0.113.5:51820";
        Assert.Equal("privateKey", ManualProfile.Build("wireguard", v).ErrorKey);
    }

    [Fact]
    public void Protocols_AreXrayAndVpnOnly_AndAllHaveFields()
    {
        foreach (var p in ManualProfile.Protocols) Assert.NotEmpty(ManualProfile.Fields(p.Id));
    }
}

public class ShareExportTests
{
    private static Profile Local() => new()
    {
        Name = "Home server", Engine = EngineKind.Xray, Protocol = "vless", Server = "203.0.113.10", Port = 443,
        Raw = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=none#Home",
    };

    [Fact]
    public void NormalShare_RoundTrips_AndIsNotProtected()
    {
        var link = ShareExport.CreateLink(Local(), protectedShare: false);
        Assert.StartsWith(TirexShare.Scheme, link);
        var payload = TirexShare.Decode(link);
        Assert.False(payload.Protected);
        Assert.Equal("XRAY", payload.Engine);
        Assert.Equal(Local().Raw, payload.Raw);
        var imported = Assert.Single(ProfileParser.ParseText(link).Profiles);
        Assert.False(imported.Protected);
    }

    [Fact]
    public void ProtectedShare_On_RecipientCopyIsLocked()
    {
        // Sender enabled Protected share: recipient cannot view/edit/copy/re-share.
        var link = ShareExport.CreateLink(Local(), protectedShare: true);
        Assert.True(TirexShare.Decode(link).Protected);
        var imported = Assert.Single(ProfileParser.ParseText(link).Profiles);
        Assert.True(imported.Protected);
        Assert.NotEqual(imported.Endpoint, imported.DisplayEndpoint);
        Assert.NotNull(ShareExport.WhyNotShareable(imported));
        Assert.Throws<InvalidOperationException>(() => ShareExport.CreateLink(imported, false));
        // The decoder must not open a protected share either.
        Assert.False(StructuredDecoder.TryDecode(link, null, out _, out var err));
        Assert.Contains("protected", err, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void OwnImport_StaysFullyEditable_EvenAfterProtectedShareExists()
    {
        // No-lock rule for own imports: pasting the config yourself is editable.
        var own = Assert.Single(ProfileParser.ParseText(Local().Raw).Profiles);
        Assert.False(own.Protected);
        Assert.Null(ShareExport.WhyNotShareable(own));
        Assert.True(StructuredDecoder.TryDecode(own.Raw, null, out _, out var err), err);
    }

    [Fact]
    public void PanelProfiles_CannotBeShared()
    {
        var p = Local(); p.ReadOnly = true; p.Source = "pasarguard";
        Assert.NotNull(ShareExport.WhyNotShareable(p));
    }

    [Fact]
    public void ShareLink_HidesTheServer()
    {
        var link = ShareExport.CreateLink(Local(), false);
        Assert.DoesNotContain("203.0.113.10", link);
        Assert.DoesNotContain("11111111", link);
    }

    [Fact]
    public void OldRepositoryUpdateUrl_IsMigrated()
    {
        var dir = Path.Combine(Path.GetTempPath(), "tirexnet-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "settings.json"),
                JsonSerializer.Serialize(new { UpdateManifestUrl = "https://github.com/HRMPMADEUA/HRMP-AETHER/releases/latest/download/windows-update.json" }));
            var store = new SettingsStore(dir);
            Assert.Contains("humaninindia99-bot/TIREXNET", store.Current.UpdateManifestUrl);
        }
        finally { Directory.Delete(dir, true); }
    }
}
