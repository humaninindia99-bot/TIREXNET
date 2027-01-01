using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>
/// TIREXNET DNS wiring: tirexnet://…#tirexnet configs import as their own engine and run on the
/// built-in engine, without being confused with tirexnet://share/v1/… share links.
/// </summary>
public class TirexNetDnsTests
{
    private static string ConfigUri(string name = "Home DNS") =>
        global::TirexNet.Dns.TirexNetDnsEngine.ToUri(new global::TirexNet.Dns.TirexNetDnsConfig
        {
            Name = name,
            Domain = "t.example.com",
            Pubkey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray(),
            Token = "test-token",
            Resolvers = new List<string> { "8.8.8.8", "1.1.1.1" },
        });

    [Fact]
    public void ParseText_TirexNetDnsConfig_BecomesATirexNetDnsProfile()
    {
        var uri = ConfigUri();
        var p = Assert.Single(ProfileParser.ParseText(uri).Profiles);
        Assert.Equal(EngineKind.TirexNetDns, p.Engine);
        Assert.Equal(9, (int)p.Engine);
        Assert.Equal("tirexnetdns", p.Protocol);
        Assert.Equal("Home DNS", p.Name);
        Assert.Equal("t.example.com", p.Server);
        Assert.Equal(uri, p.Raw);
        Assert.Equal("TD", p.ProtocolCode);
        Assert.Equal("TIREXNET DNS", p.Badge);
        Assert.Empty(ConfigValidator.Validate(p));
    }

    [Fact]
    public void ParseText_TirexNetDnsConfig_AmongOtherLines_ImportsBoth()
    {
        var text = ConfigUri() + "\nvless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=tls&sni=example.com#x";
        var r = ProfileParser.ParseText(text);
        Assert.Equal(2, r.Profiles.Count);
        Assert.Contains(r.Profiles, p => p.Engine == EngineKind.TirexNetDns);
        Assert.Contains(r.Profiles, p => p.Engine == EngineKind.Xray);
    }

    [Fact]
    public void ParseText_WrappedAndEmbeddedConfig_Imports()
    {
        var uri = ConfigUri();
        var wrapped = uri.Insert(40, "\n").Insert(90, " \u200f");
        var text = "کانفیگ:\n`" + wrapped + "`\nموفق باشی";
        var p = Assert.Single(ProfileParser.ParseText(text).Profiles);
        Assert.Equal(EngineKind.TirexNetDns, p.Engine);
        Assert.Equal(uri, p.Raw);
    }

    [Fact]
    public void ParseText_UrlEncodedAndStdBase64_Imports()
    {
        var uri = ConfigUri();
        var encoded = "TIREXNET://" + Uri.EscapeDataString(uri["tirexnet://".Length..]);
        var p = Assert.Single(ProfileParser.ParseText(encoded).Profiles);
        Assert.Equal(EngineKind.TirexNetDns, p.Engine);
    }

    [Fact]
    public void SchemeDetection_ShareLinksAreNotDnsConfigs_AndViceVersa()
    {
        Assert.True(TirexNetDnsProfile.IsScheme(ConfigUri()));
        Assert.False(TirexNetDnsProfile.IsScheme("tirexnet://share/v1/AAAA"));
        Assert.False(TirexShare.IsShare(ConfigUri()));
        Assert.True(TirexShare.IsShare("tirexnet://share/v1/AAAA"));
    }

    [Theory]
    [InlineData("tirexnet://other/thing")]
    [InlineData("tirexnet://AAAA#tirexnet")]
    [InlineData("tirexnet://#tirexnet")]
    public void MalformedDnsConfigs_GiveAnErrorAndNeverAProfile(string link)
    {
        var r = ProfileParser.ParseText(link);
        Assert.Empty(r.Profiles);
        Assert.NotEmpty(r.Errors);
    }

    [Fact]
    public void ShareLink_CarryingATirexNetDnsConfig_ImportsIt()
    {
        var link = TirexShare.Encode(new TirexShare.Payload
        {
            Name = "Shared DNS",
            Engine = "TIREXNET_DNS",
            Raw = ConfigUri(),
        });
        var p = Assert.Single(ProfileParser.ParseText(link).Profiles);
        Assert.Equal(EngineKind.TirexNetDns, p.Engine);
        Assert.Equal("Shared DNS", p.Name);
        Assert.Equal("TIREXNET_DNS", p.AndroidEngine);
    }

    [Fact]
    public void TirexNetDnsProfile_CanBeSharedAsAShareLink()
    {
        var p = Assert.Single(ProfileParser.ParseText(ConfigUri()).Profiles);
        Assert.Null(ShareExport.WhyNotShareable(p));
        Assert.Equal("TIREXNET_DNS", ShareExport.AndroidEngineName(p));
        var link = ShareExport.CreateLink(p, protectedShare: false);
        var roundTripped = Assert.Single(ProfileParser.ParseText(link).Profiles);
        Assert.Equal(EngineKind.TirexNetDns, roundTripped.Engine);
        Assert.Equal(p.Raw, roundTripped.Raw);
    }

    [Fact]
    public void Catalog_TirexNetDnsIsBuiltInProxyOnly()
    {
        var info = EngineCatalog.Get(EngineKind.TirexNetDns);
        Assert.Equal("TIREXNET DNS", info.Name);
        Assert.True(info.SupportsProxy);
        Assert.False(info.SupportsVpn);
        Assert.True(EngineCatalog.IsRuntimeAvailable(EngineKind.TirexNetDns));
        Assert.IsType<TirexNetDnsAuxEngine>(EngineCatalog.Create(EngineKind.TirexNetDns));

        var p = new Profile { Engine = EngineKind.TirexNetDns };
        foreach (var mode in new[] { ConnectionMode.Proxy, ConnectionMode.Vpn })
        {
            var s = new AppSettings { Mode = mode };
            Assert.Equal(ConnectionMode.Proxy, EngineCatalog.EffectiveMode(p, s));
            Assert.False(EngineCatalog.NeedsAdmin(p, s));
            Assert.Null(EngineCatalog.UnavailableReason(p, s));
        }
    }

    [Fact]
    public void Validator_RejectsABrokenTirexNetDnsProfile()
    {
        var p = new Profile
        {
            Name = "broken",
            Engine = EngineKind.TirexNetDns,
            Protocol = "tirexnetdns",
            Raw = "tirexnet://AAAA#tirexnet",
        };
        Assert.NotEmpty(ConfigValidator.Validate(p));
    }

    [Fact]
    public async Task Adapter_InvalidConfig_FailsCleanly_AndStopIsIdempotent()
    {
        var engine = new TirexNetDnsAuxEngine();
        Assert.Equal("TIREXNET DNS", engine.Name);
        var p = new Profile
        {
            Name = "broken",
            Engine = EngineKind.TirexNetDns,
            Protocol = "tirexnetdns",
            Raw = "tirexnet://AAAA#tirexnet",
        };
        await Assert.ThrowsAsync<EngineException>(
            () => engine.StartAsync(p, new AppSettings(), CancellationToken.None));
        await engine.StopAsync();
        await engine.StopAsync();
        Assert.Equal((0L, 0L), await engine.QueryTotalsAsync());
    }
}
