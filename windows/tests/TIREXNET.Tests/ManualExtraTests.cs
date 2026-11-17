using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Core.Services;
using Xunit;

namespace TIREXNET.Tests;

public class ManualExtraTests
{
    private static Dictionary<string, string> Values(string protocol, params (string K, string V)[] set)
    {
        var d = ManualProfile.Defaults(protocol);
        foreach (var (k, v) in set) d[k] = v;
        return d;
    }

    [Fact]
    public void EveryProtocol_HasFields_AndEveryFamilyIsPresent()
    {
        foreach (var p in ManualProfile.Protocols) Assert.NotEmpty(ManualProfile.Fields(p.Id));
        var groups = ManualProfile.Protocols.Select(p => p.Group).Distinct().ToList();
        foreach (var g in new[] { "Xray", "VPN", "SlipNet", "DNS Tunnel", "Other" }) Assert.Contains(g, groups);
    }

    [Fact]
    public void SlipNetDnstt_BuildsAnImportableLink()
    {
        var r = ManualProfile.Build("slipnet-dnstt", Values("slipnet-dnstt",
            ("name", "Test"), ("domain", "t.example.com"), ("publicKey", new string('a', 64))));
        Assert.True(r.Ok, r.Error);
        Assert.Equal("", r.Kind);
        var parsed = ProfileParser.ParseText(r.Raw!);
        Assert.Single(parsed.Profiles);
        Assert.Equal(EngineKind.SlipNet, parsed.Profiles[0].Engine);
    }

    [Fact]
    public void SlipNetDnstt_RejectsABadPublicKey()
    {
        var r = ManualProfile.Build("slipnet-dnstt", Values("slipnet-dnstt", ("domain", "t.example.com"), ("publicKey", "zz")));
        Assert.False(r.Ok);
        Assert.Equal("publicKey", r.ErrorKey);
    }

    [Fact]
    public void Slipstream_IsMarkedAsAndroidOnly()
    {
        var r = ManualProfile.Build("slipnet-ss", Values("slipnet-ss", ("domain", "t.example.com")));
        Assert.True(r.Ok, r.Error);
        Assert.Equal("link", r.Kind);
        Assert.StartsWith("slipnet://", r.Raw);
    }

    [Fact]
    public void MasterDns_BuildsADnsTunnelProfile()
    {
        var r = ManualProfile.Build("masterdns", Values("masterdns", ("domains", "t.example.com"), ("encryptionKey", "0123456789abcdef")));
        Assert.True(r.Ok, r.Error);
        Assert.Equal("dns", r.Kind);
        Assert.True(DnsTunnelProfile.TryCreate(r.Raw!, out var p, out var err), err);
        Assert.Equal(EngineKind.MasterDns, p!.Engine);
    }

    [Fact]
    public void DnsTunnel_RejectsAnIpAsTunnelDomain()
    {
        var r = ManualProfile.Build("stormdns", Values("stormdns", ("domains", "1.2.3.4"), ("encryptionKey", "k")));
        Assert.False(r.Ok);
        Assert.Equal("domains", r.ErrorKey);
    }

    [Fact]
    public void Mhrv_NeedsAKeyAndProducesAShareLink()
    {
        var bad = ManualProfile.Build("mhrv", Values("mhrv", ("scriptUrl", "https://script.google.com/macros/s/AKfycbxABCDEFGHIJ/exec"), ("authKey", "short")));
        Assert.False(bad.Ok);
        var ok = ManualProfile.Build("mhrv", Values("mhrv", ("scriptUrl", "https://script.google.com/macros/s/AKfycbxABCDEFGHIJ/exec"), ("authKey", "0123456789abcdef0123")));
        Assert.True(ok.Ok, ok.Error);
        Assert.StartsWith("mhrv-rs://", ok.Raw);
    }

    [Fact]
    public void PanelNames_PreferTheRealNameOverNumberedOnes()
    {
        var skipped = new List<string>();
        var named = new RemoteConfig { Raw = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&type=tcp#Germany-1", Name = "profile 12", PanelId = "pasarguard" };
        var generic = new RemoteConfig { Raw = "vless://11111111-1111-1111-1111-111111111111@example.org:443?security=tls&type=tcp", Name = "profile 13", PanelId = "pasarguard", NameCandidates = new[] { "12", "Tehran Fast" } };
        var list = ApiClient.ToProfiles(new[] { named, generic }, "pasarguard", skipped);
        Assert.Equal(2, list.Count);
        Assert.Equal("Germany-1", list[0].Name);
        Assert.Equal("Tehran Fast", list[1].Name);
    }

    [Theory]
    [InlineData("profile 12", false)]
    [InlineData("12", false)]
    [InlineData("example.com:443", false)]
    [InlineData("Germany fast", true)]
    public void IsUsableName_RejectsPlaceholders(string name, bool expected) =>
        Assert.Equal(expected, ApiClient.IsUsableName(name));
}
