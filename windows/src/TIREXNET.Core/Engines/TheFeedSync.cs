using System.Text.Json;
using System.Text.Json.Nodes;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>Real connection state of the bundled TheFeed client, read back from
/// its own /api/status + /api/resolvers/active. Never inferred from "the config
/// was saved": Connected means a resolver actually answered a decryptable
/// metadata TXT probe (scoreboard success) or channels already loaded.</summary>
public enum TheFeedProbeState
{
    NotConfigured,
    NoResolvers,
    Checking,
    Connected,
}

public sealed record TheFeedProbe(
    TheFeedProbeState State,
    string Domain,
    int ChannelCount,
    int ActiveResolvers,
    int HealthyResolvers,
    double? BestLatencyMs,
    string? BestResolver)
{
    public string Summary => State switch
    {
        TheFeedProbeState.Connected =>
            $"Connected via {Domain}: {ChannelCount} channel(s), {HealthyResolvers}/{ActiveResolvers} resolver(s) answering" +
            (BestLatencyMs is { } ms ? $", best {BestResolver} {ms:0} ms" : "") + ".",
        TheFeedProbeState.Checking =>
            $"Checking resolvers for {Domain}… {ActiveResolvers} active, none has answered the metadata probe yet.",
        TheFeedProbeState.NoResolvers =>
            $"Config {Domain} is active but no resolver is available yet — add resolvers (r=) or run the resolver scanner inside Telegram.",
        _ => "No TheFeed config is active in the client yet.",
    };
}

/// <summary>
/// Pure sync/probe logic for the bundled TheFeed client (MIT upstream,
/// sartoopjj/thefeed). Kept free of process/HTTP code so the exact payload
/// and status parsing are unit-testable.
/// </summary>
public static class TheFeedSync
{
    /// <summary>Which config the Telegram page activates, in order: the
    /// profile the user selected in TIREXNET, then the Settings default,
    /// then the built-in default. Empty = let the client's own built-in
    /// public configs / previous active profile stand.</summary>
    public static string ChooseConfigUri(string? selectedProfileRaw, string? settingsConfig, string? defaultConfig)
    {
        foreach (var candidate in new[] { selectedProfileRaw, settingsConfig, defaultConfig })
        {
            var uri = (candidate ?? "").Trim();
            if (uri.Length > 0 && TheFeedProfile.TryDecode(uri, out _, out _))
                return uri;
        }
        return "";
    }

    /// <summary>
    /// The /api/profiles payload that imports/updates a config in the client.
    /// Every field of the thefeed:// URI is carried: domain, passphrase,
    /// pinned server key (sk=), extra domains (d=), chat domains (c=),
    /// Telegram domains (m=), TirexNet API base (api=), resolvers (r=) and
    /// unknown parameters verbatim (extraParams + the full rebuilt URI).
    /// Fields the client already stores for this profile (auto-update list,
    /// pinned channels, query mode, rate limit, timeout, scatter, auto-scan)
    /// are preserved instead of being reset. skipCheck is false: the client
    /// must really probe the resolvers against this config's metadata, so a
    /// dead config can never look connected.
    /// </summary>
    public static JsonObject BuildProfilePayload(
        TheFeedConfig cfg, JsonObject? existingProfile, bool skipCheck = false)
    {
        var profile = existingProfile?.DeepClone() as JsonObject ?? new JsonObject();
        var existingId = profile["id"]?.GetValue<string>() ?? "";
        profile["id"] = existingId;
        var nickname = cfg.Name.Length > 0 ? cfg.Name
            : profile["nickname"]?.GetValue<string>() is { Length: > 0 } kept ? kept
            : cfg.Domain;
        profile["nickname"] = nickname;

        var config = profile["config"]?.DeepClone() as JsonObject ?? new JsonObject();
        config["domain"] = cfg.Domain;
        config["key"] = cfg.Key;
        config["serverKey"] = cfg.ServerKey;
        config["extraDomains"] = ToArray(cfg.ExtraDomains);
        config["chatDomains"] = ToArray(cfg.ChatDomains);
        config["mtprotoDomains"] = ToArray(cfg.MtprotoDomains);
        config["apiBase"] = cfg.ApiBase;
        config["resolvers"] = ToArray(cfg.Resolvers);
        var extra = new JsonObject();
        foreach (var kv in cfg.ExtraParams) extra[kv.Key] = kv.Value;
        config["extraParams"] = extra;
        config["tirexnetUri"] = cfg.BuildUri();
        if (config["queryMode"] == null) config["queryMode"] = "single";
        if (config["rateLimit"] == null) config["rateLimit"] = 6;
        profile["config"] = config;

        return new JsonObject
        {
            ["action"] = existingId.Length > 0 ? "update" : "create",
            ["profile"] = profile,
            ["skipCheck"] = skipCheck,
        };
    }

    /// <summary>Activating a profile also runs the real resolver check,
    /// unless the caller already scanned first and put only the healthy
    /// resolvers to work (skipCheck then reuses exactly that healthy list
    /// instead of rescanning the whole shared bank).</summary>
    public static JsonObject BuildSwitchPayload(string profileId, bool skipCheck = false) =>
        new() { ["id"] = profileId, ["skipCheck"] = skipCheck };

    /// <summary>True when the client already stores exactly this config
    /// (domain, passphrase, pinned key, extra domains, nickname), so a
    /// reconcile can skip the update POST — updating the active profile
    /// re-initialises the fetcher and could reuse saved resolvers before
    /// the bounded scan has run.</summary>
    public static bool ProfileMatches(JsonObject? existingProfile, TheFeedConfig cfg)
    {
        if (existingProfile?["config"] is not JsonObject config) return false;
        string Str(string key) => config[key]?.GetValue<string>() ?? "";
        List<string> Arr(string key) => config[key] is JsonArray a
            ? a.Select(n => n?.GetValue<string>() ?? "").ToList()
            : new List<string>();
        var nickname = existingProfile["nickname"]?.GetValue<string>() ?? "";
        var expectedName = cfg.Name.Length > 0 ? cfg.Name : cfg.Domain;
        return string.Equals(Str("domain"), cfg.Domain, StringComparison.OrdinalIgnoreCase)
               && Str("key") == cfg.Key
               && Str("serverKey") == cfg.ServerKey
               && Arr("extraDomains").SequenceEqual(cfg.ExtraDomains, StringComparer.OrdinalIgnoreCase)
               && nickname == expectedName;
    }

    /// <summary>Finds the client's stored profile for a server domain.</summary>
    public static JsonObject? FindProfile(string? profilesJson, string domain)
    {
        if (string.IsNullOrWhiteSpace(profilesJson)) return null;
        try
        {
            if (JsonNode.Parse(profilesJson) is not JsonObject root) return null;
            if (root["profiles"] is not JsonArray profiles) return null;
            foreach (var node in profiles)
            {
                if (node is JsonObject p &&
                    string.Equals(p["config"]?["domain"]?.GetValue<string>(), domain,
                        StringComparison.OrdinalIgnoreCase))
                    return p;
            }
        }
        catch (JsonException) { /* a fresh client answers an empty list */ }
        return null;
    }

    /// <summary>Parses /api/status + /api/resolvers/active into an honest
    /// connection state for <paramref name="expectedDomain"/> (empty = any).</summary>
    public static TheFeedProbe ParseProbe(string? statusJson, string? activeResolversJson, string expectedDomain = "")
    {
        string domain = "";
        var channels = 0;
        var configured = false;
        try
        {
            if (JsonNode.Parse(statusJson ?? "") is JsonObject status)
            {
                configured = status["configured"]?.GetValue<bool>() == true;
                domain = status["domain"]?.GetValue<string>() ?? "";
                if (status["channels"] is JsonArray list) channels = list.Count;
            }
        }
        catch (JsonException) { /* treated as not configured */ }

        var active = 0;
        var healthy = 0;
        double? bestMs = null;
        string? bestAddr = null;
        try
        {
            if (JsonNode.Parse(activeResolversJson ?? "") is JsonObject root)
            {
                if (root["resolvers"] is JsonArray resolvers) active = resolvers.Count;
                if (root["scoreboard"] is JsonArray board)
                {
                    foreach (var node in board)
                    {
                        if (node is not JsonObject entry) continue;
                        var success = entry["success"]?.GetValue<long>() ?? 0;
                        if (success <= 0) continue;
                        healthy++;
                        var avg = entry["avgMs"]?.GetValue<double>() ?? 0;
                        if (avg > 0 && (bestMs == null || avg < bestMs))
                        {
                            bestMs = avg;
                            bestAddr = entry["addr"]?.GetValue<string>();
                        }
                    }
                }
            }
        }
        catch (JsonException) { /* no resolver data yet */ }

        if (!configured || domain.Length == 0 ||
            (expectedDomain.Length > 0 &&
             !domain.Equals(expectedDomain, StringComparison.OrdinalIgnoreCase)))
            return new TheFeedProbe(TheFeedProbeState.NotConfigured, domain, channels, active, healthy, bestMs, bestAddr);
        if (channels > 0 || healthy > 0)
            return new TheFeedProbe(TheFeedProbeState.Connected, domain, channels, active, healthy, bestMs, bestAddr);
        return new TheFeedProbe(
            active > 0 ? TheFeedProbeState.Checking : TheFeedProbeState.NoResolvers,
            domain, channels, active, healthy, bestMs, bestAddr);
    }

    private static JsonArray ToArray(IEnumerable<string> values) =>
        new(values.Select(v => (JsonNode)JsonValue.Create(v)!).ToArray());
}
