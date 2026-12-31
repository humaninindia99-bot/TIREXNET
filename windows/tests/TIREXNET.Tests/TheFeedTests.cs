using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>
/// Telegram / TheFeed wiring: thefeed:// configs import as their own engine,
/// decode section by section (unknown parameters preserved), rebuild, manual
/// entry and settings validation — the same contract as every other format.
/// </summary>
public class TheFeedTests
{
    private const string ServerKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 zero bytes, base64url
    private const string Uri =
        "thefeed://t.example.com/pass%20phrase?n=My%20Feed&sk=" + ServerKey +
        "&d=c.example.com%2Cm.example.com&r=1.1.1.1%2C8.8.8.8%3A5353&future=keepme";

    [Fact]
    public void ParseText_TheFeedConfig_BecomesATheFeedProfile()
    {
        var p = Assert.Single(ProfileParser.ParseText(Uri).Profiles);
        Assert.Equal(EngineKind.TheFeed, p.Engine);
        Assert.Equal(11, (int)p.Engine);
        Assert.Equal("thefeed", p.Protocol);
        Assert.Equal("My Feed", p.Name);
        Assert.Equal("t.example.com", p.Server);
        Assert.Equal("TF", p.ProtocolCode);
        Assert.Equal("TheFeed", p.Badge);
        Assert.Empty(ConfigValidator.Validate(p));
        Assert.Contains("future=keepme", p.Raw);
    }

    [Fact]
    public void Decode_EverySectionSeparately_AndRebuildKeepsUnknownParams()
    {
        Assert.True(StructuredDecoder.TryDecode(Uri, null, out var decoded, out var error), error);
        Assert.Equal("thefeed", decoded!.ProtocolId);
        Assert.Equal("t.example.com", decoded.Values["domain"]);
        Assert.Equal("pass phrase", decoded.Values["key"]);
        Assert.Equal(ServerKey, decoded.Values["serverKey"]);
        Assert.Contains("c.example.com", decoded.Values["extraDomains"]);
        Assert.Contains("1.1.1.1", decoded.Values["resolvers"]);
        Assert.Equal("keepme", decoded.Values["extra_future"]);

        var values = new Dictionary<string, string>(decoded.Values)
        {
            ["name"] = "Renamed",
            ["domain"] = "feed.example.org",
        };
        var rebuilt = decoded.Rebuild(values);
        Assert.True(rebuilt.Ok, rebuilt.Error);
        Assert.True(TheFeedProfile.TryDecode(rebuilt.Raw, out var cfg, out error), error);
        Assert.Equal("Renamed", cfg!.Name);
        Assert.Equal("feed.example.org", cfg.Domain);
        Assert.Equal("pass phrase", cfg.Key);
        Assert.Equal(ServerKey, cfg.ServerKey);
        Assert.Equal(new[] { "c.example.com", "m.example.com" }, cfg.ExtraDomains);
        Assert.Contains(cfg.ExtraParams, kv => kv.Key == "future" && kv.Value == "keepme");
    }

    [Fact]
    public void ManualEntry_BuildsAnImportableConfig()
    {
        Assert.Contains(ManualProfile.Protocols, p => p.Id == "thefeed");
        var fields = ManualProfile.Fields("thefeed");
        Assert.Contains(fields, f => f.Key == "domain" && f.Required);
        Assert.Contains(fields, f => f.Key == "key" && f.Required);
        var result = ManualProfile.Build("thefeed", new Dictionary<string, string>
        {
            ["name"] = "Home",
            ["domain"] = "t.example.com",
            ["key"] = "secret-pass",
            ["serverKey"] = ServerKey,
            ["extraDomains"] = "c.example.com\nm.example.com",
            ["resolvers"] = "1.1.1.1\n8.8.8.8",
        });
        Assert.True(result.Ok, result.Error);
        var p = Assert.Single(ProfileParser.ParseText(result.Raw).Profiles);
        Assert.Equal(EngineKind.TheFeed, p.Engine);
        Assert.Empty(ConfigValidator.Validate(p));
    }

    [Theory]
    [InlineData("thefeed://t.example.com/")]                       // no passphrase
    [InlineData("thefeed:///pass")]                                // no domain
    [InlineData("thefeed://not a domain/pass")]                    // invalid domain
    [InlineData("thefeed://t.example.com/pass?sk=tooshort")]       // invalid pinned key
    [InlineData("thefeed://t.example.com/pass?r=not-an-ip")]       // invalid resolver
    public void InvalidConfigs_AreRejectedWithAReason(string uri)
    {
        Assert.False(TheFeedProfile.TryDecode(uri, out _, out var error));
        Assert.NotEmpty(error);
        Assert.Empty(ProfileParser.ParseText(uri).Profiles);
    }

    [Fact]
    public void TirexNetFeedForm_ImportsWithApiBase()
    {
        var uri = "tirexnet://feed/f.example.com/pass?n=TirexNet%20Feed&sk=" + ServerKey +
                  "&api=http%3A%2F%2F116.203.60.242%3A2088&r=8.8.8.8";
        var p = Assert.Single(ProfileParser.ParseText(uri).Profiles);
        Assert.Equal(EngineKind.TheFeed, p.Engine);
        Assert.True(TheFeedProfile.TryDecode(p.Raw, out var cfg, out var error), error);
        Assert.Equal("http://116.203.60.242:2088", cfg!.ApiBase);
        Assert.StartsWith("thefeed://", p.Raw);
        Assert.Empty(ConfigValidator.Validate(p));
    }

    [Fact]
    public void Settings_DefaultServerConfig_IsValidated()
    {
        var ok = new AppSettings { TheFeedServerConfig = Uri };
        Assert.DoesNotContain(ConfigValidator.ValidateSettings(ok),
            e => e.Contains("TheFeed", StringComparison.Ordinal));
        var bad = new AppSettings { TheFeedServerConfig = "thefeed://t.example.com/" };
        Assert.Contains(ConfigValidator.ValidateSettings(bad),
            e => e.Contains("TheFeed", StringComparison.Ordinal));
        Assert.Empty(ConfigValidator.ValidateSettings(new AppSettings()));
    }

    [Fact]
    public void Catalog_TelegramNeedsNoAdminAndIsNotAVpn()
    {
        var p = Assert.Single(ProfileParser.ParseText(Uri).Profiles);
        var s = new AppSettings();
        Assert.False(EngineCatalog.NeedsAdmin(p, s));
        Assert.Equal("Telegram · TheFeed over DNS", EngineCatalog.Describe(p, s));
        Assert.IsType<TheFeedEngine>(EngineCatalog.Create(EngineKind.TheFeed));
        Assert.Contains(EngineCatalog.All, e => e.Kind == EngineKind.TheFeed && e.Name == "Telegram");
    }

    [Fact]
    public void ShareExport_KeepsTheFeedConfig()
    {
        var p = Assert.Single(ProfileParser.ParseText(Uri).Profiles);
        Assert.Equal("THEFEED", ShareExport.AndroidEngineName(p));
        var link = ShareExport.CreateLink(p, protectedShare: false);
        var back = Assert.Single(ProfileParser.ParseText(link).Profiles);
        Assert.Equal(EngineKind.TheFeed, back.Engine);
        Assert.Equal("t.example.com", back.Server);
    }
}
