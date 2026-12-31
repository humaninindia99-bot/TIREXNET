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

    private const string FullUri =
        "thefeed://f.example.com/pass?n=Feed&sk=" + ServerKey +
        "&d=d1.example.com&c=c1.example.com%2Cc2.example.com&m=m1.example.com" +
        "&api=http%3A%2F%2F116.203.60.242%3A2088&future=keepme&x=1&r=1.1.1.1%2C8.8.8.8%3A5353";

    [Fact]
    public void SyncPayload_PreservesEveryField_AndReallyProbes()
    {
        Assert.True(TheFeedProfile.TryDecode(FullUri, out var cfg, out var error), error);
        var payload = TheFeedSync.BuildProfilePayload(cfg!, existingProfile: null);
        Assert.Equal("create", payload["action"]!.GetValue<string>());
        Assert.False(payload["skipCheck"]!.GetValue<bool>()); // real probe, no false success
        var config = payload["profile"]!["config"]!.AsObject();
        Assert.Equal("f.example.com", config["domain"]!.GetValue<string>());
        Assert.Equal("pass", config["key"]!.GetValue<string>());
        Assert.Equal(ServerKey, config["serverKey"]!.GetValue<string>());
        Assert.Equal(new[] { "d1.example.com" },
            config["extraDomains"]!.AsArray().Select(n => n!.GetValue<string>()));
        Assert.Equal(new[] { "c1.example.com", "c2.example.com" },
            config["chatDomains"]!.AsArray().Select(n => n!.GetValue<string>()));
        Assert.Equal(new[] { "m1.example.com" },
            config["mtprotoDomains"]!.AsArray().Select(n => n!.GetValue<string>()));
        Assert.Equal("http://116.203.60.242:2088", config["apiBase"]!.GetValue<string>());
        Assert.Equal(new[] { "1.1.1.1", "8.8.8.8:5353" },
            config["resolvers"]!.AsArray().Select(n => n!.GetValue<string>()));
        Assert.Equal("keepme", config["extraParams"]!["future"]!.GetValue<string>());
        Assert.Equal("1", config["extraParams"]!["x"]!.GetValue<string>());
        // The full rebuilt URI round-trips every field.
        Assert.True(TheFeedProfile.TryDecode(config["tirexnetUri"]!.GetValue<string>(), out var back, out error), error);
        Assert.Equal(cfg!.ChatDomains, back!.ChatDomains);
        Assert.Equal(cfg.MtprotoDomains, back.MtprotoDomains);
        Assert.Equal(cfg.ApiBase, back.ApiBase);
        Assert.Contains(back.ExtraParams, kv => kv.Key == "future" && kv.Value == "keepme");

        var switchPayload = TheFeedSync.BuildSwitchPayload("abc");
        Assert.False(switchPayload["skipCheck"]!.GetValue<bool>());
    }

    [Fact]
    public void SyncPayload_UpdateKeepsClientStoredFields()
    {
        var existing = System.Text.Json.Nodes.JsonNode.Parse(@"
            {""id"":""p1"",""nickname"":""Mine"",""autoUpdate"":[""chan""],""pinnedChannels"":[""pin""],
             ""config"":{""domain"":""f.example.com"",""key"":""old"",""queryMode"":""scatter"",""rateLimit"":3,
                       ""timeout"":9,""scatter"":4,""autoScan"":false}}
            ")!.AsObject();
        Assert.True(TheFeedProfile.TryDecode(FullUri, out var cfg, out var error), error);
        var payload = TheFeedSync.BuildProfilePayload(cfg!, existing);
        Assert.Equal("update", payload["action"]!.GetValue<string>());
        var profile = payload["profile"]!.AsObject();
        Assert.Equal("p1", profile["id"]!.GetValue<string>());
        Assert.Equal(new[] { "chan" }, profile["autoUpdate"]!.AsArray().Select(n => n!.GetValue<string>()));
        Assert.Equal(new[] { "pin" }, profile["pinnedChannels"]!.AsArray().Select(n => n!.GetValue<string>()));
        var config = profile["config"]!.AsObject();
        Assert.Equal("scatter", config["queryMode"]!.GetValue<string>());
        Assert.Equal(3, config["rateLimit"]!.GetValue<int>());
        Assert.Equal(9, config["timeout"]!.GetValue<int>());
        Assert.Equal(4, config["scatter"]!.GetValue<int>());
        Assert.False(config["autoScan"]!.GetValue<bool>());
        Assert.Equal("pass", config["key"]!.GetValue<string>()); // config fields win
    }

    [Fact]
    public void ChooseConfig_SelectedProfileWins_ThenSettings_ThenDefault()
    {
        Assert.Equal(FullUri, TheFeedSync.ChooseConfigUri(FullUri, Uri, ""));
        Assert.Equal(Uri, TheFeedSync.ChooseConfigUri("", Uri, FullUri));
        Assert.Equal(Uri, TheFeedSync.ChooseConfigUri("not a config", "thefeed://bad/", Uri));
        Assert.Equal("", TheFeedSync.ChooseConfigUri(null, "", ""));
    }

    [Fact]
    public void Probe_ConnectedOnlyOnRealAnswer()
    {
        var connected = TheFeedSync.ParseProbe(
            @"{""configured"":true,""domain"":""f.example.com"",""channels"":[{""Name"":""a""},{""Name"":""b""}]}",
            @"{""resolvers"":[""1.1.1.1:53"",""8.8.8.8:53""],""scoreboard"":[
                {""addr"":""1.1.1.1:53"",""success"":3,""failure"":0,""avgMs"":120.5},
                {""addr"":""8.8.8.8:53"",""success"":1,""failure"":2,""avgMs"":80}]}",
            "f.example.com");
        Assert.Equal(TheFeedProbeState.Connected, connected.State);
        Assert.Equal(2, connected.ChannelCount);
        Assert.Equal(2, connected.HealthyResolvers);
        Assert.Equal(80, connected.BestLatencyMs);
        Assert.Equal("8.8.8.8:53", connected.BestResolver);

        // Saved/active config, resolvers present, but nothing answered yet.
        var checking = TheFeedSync.ParseProbe(
            @"{""configured"":true,""domain"":""f.example.com"",""channels"":[]}",
            @"{""resolvers"":[""1.1.1.1:53""],""scoreboard"":[{""addr"":""1.1.1.1:53"",""success"":0,""failure"":4,""avgMs"":0}]}",
            "f.example.com");
        Assert.Equal(TheFeedProbeState.Checking, checking.State);

        var none = TheFeedSync.ParseProbe(
            @"{""configured"":true,""domain"":""f.example.com"",""channels"":[]}",
            @"{""resolvers"":[],""scoreboard"":[]}", "f.example.com");
        Assert.Equal(TheFeedProbeState.NoResolvers, none.State);

        // A different active domain is not this config connected.
        var other = TheFeedSync.ParseProbe(
            @"{""configured"":true,""domain"":""other.example.com"",""channels"":[{""Name"":""a""}]}",
            @"{""resolvers"":[""1.1.1.1:53""],""scoreboard"":[]}", "f.example.com");
        Assert.Equal(TheFeedProbeState.NotConfigured, other.State);
        Assert.Equal(TheFeedProbeState.NotConfigured,
            TheFeedSync.ParseProbe(null, null, "f.example.com").State);
    }

    [Fact]
    public void ManualEntry_ChatAndTelegramDomainsAndExtraParams()
    {
        var fields = ManualProfile.Fields("thefeed");
        Assert.Contains(fields, f => f.Key == "chatDomains");
        Assert.Contains(fields, f => f.Key == "mtprotoDomains");
        var result = ManualProfile.Build("thefeed", new Dictionary<string, string>
        {
            ["name"] = "Home",
            ["domain"] = "f.example.com",
            ["key"] = "secret-pass",
            ["chatDomains"] = "c1.example.com\nc2.example.com",
            ["mtprotoDomains"] = "m1.example.com",
            ["resolvers"] = "1.1.1.1",
            ["extraParams"] = "future=keepme",
        });
        Assert.True(result.Ok, result.Error);
        Assert.True(TheFeedProfile.TryDecode(result.Raw, out var cfg, out var error), error);
        Assert.Equal(new[] { "c1.example.com", "c2.example.com" }, cfg!.ChatDomains);
        Assert.Equal(new[] { "m1.example.com" }, cfg.MtprotoDomains);
        Assert.Contains(cfg.ExtraParams, kv => kv.Key == "future" && kv.Value == "keepme");
    }

    [Fact]
    public void CompactUi_PaginationSearchCollapseMarkers()
    {
        var script = TheFeedCompactUi.Script;
        Assert.Contains("۲۰ پیام قبلی‌تر", script);      // load previous 20
        Assert.Contains("var PAGE = 20", script);       // newest 20 only
        Assert.Contains("tfSrc", script);               // hidden media not downloaded
        Assert.Contains("جستجو در پیام‌ها", script);     // search/filter
        Assert.Contains("'ادامه'", script);              // collapse toggle
        Assert.Contains("'بستن'", script);
        Assert.Contains("pageWindow", script);
        Assert.Contains("needsCollapse", script);
        Assert.Contains("MutationObserver", script);
        Assert.Contains("#messages", script.Replace("getElementById('messages')", "#messages"));
        Assert.Contains(".msg", script);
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

    [Fact]
    public void DefaultProfiles_AllSeededExceptChosen()
    {
        // The "only one channel" fix: every upstream default profile is
        // seeded into the client, not just the single-channel proxy one.
        var defaults = TheFeedDefaults.Profiles();
        Assert.Equal(5, defaults.Count);
        Assert.Equal(5, defaults.Select(c => c.Domain).Distinct().Count());
        Assert.All(defaults, c =>
        {
            Assert.Contains(".", c.Domain);
            Assert.NotEmpty(c.Key);
            Assert.True(TheFeedProfile.IsServerKey(c.ServerKey));
            Assert.Equal(TheFeedDefaults.Resolvers.Length, c.Resolvers.Count);
            // Each default round-trips as a valid thefeed:// config.
            Assert.True(TheFeedProfile.TryDecode(c.BuildUri(), out var back, out var error), error);
            Assert.Equal(c.Domain, back!.Domain);
        });
        Assert.True(TheFeedDefaults.Resolvers.Length > 100);

        // Seed plan: everything except the user's chosen domain.
        var chosen = defaults[0].Domain;
        var plan = TheFeedDefaults.SeedPlan(chosen);
        Assert.Equal(4, plan.Count);
        Assert.DoesNotContain(plan, c => c.Domain == chosen);
        Assert.Equal(5, TheFeedDefaults.SeedPlan(null).Count);

        // Seeding stores without probing (skipCheck); chosen sync probes.
        var seedPayload = TheFeedSync.BuildProfilePayload(plan[0], null, skipCheck: true);
        Assert.True(seedPayload["skipCheck"]!.GetValue<bool>());
        var chosenPayload = TheFeedSync.BuildProfilePayload(defaults[0], null);
        Assert.False(chosenPayload["skipCheck"]!.GetValue<bool>());
    }
}
