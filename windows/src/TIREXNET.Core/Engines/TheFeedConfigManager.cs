using System.Text.Json;
using System.Text.Json.Nodes;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>Where a managed TheFeed config came from.</summary>
public enum TheFeedConfigSource
{
    /// <summary>Built-in public default profile (disabled until the user enables it).</summary>
    Default,
    /// <summary>Installed/imported by the user (enabled on install unless turned off).</summary>
    User,
    /// <summary>Installed inside the bundled client's own Settings and adopted
    /// by domain; the client keeps the config itself, TIREXNET only tracks
    /// its enabled/deleted state.</summary>
    Adopted,
}

/// <summary>One TheFeed config as the management layer sees it. Identity is the
/// server domain (the bundled client stores one profile per domain).</summary>
public sealed record TheFeedManagedConfig(
    string Name,
    string Domain,
    string Uri,
    TheFeedConfigSource Source,
    bool Enabled,
    IReadOnlyList<string> Resolvers)
{
    public string Key => TheFeedConfigManager.KeyFor(Domain);
    public bool IsDefault => Source == TheFeedConfigSource.Default;
    /// <summary>Resolver group/list name in the client's Resolvers section:
    /// the config's own name, so its resolvers are grouped under it.</summary>
    public string ResolverGroupName => TheFeedConfigManager.ResolverGroupName(Name, Domain);
    /// <summary>Named list holding only this config's scan-healthy resolvers.</summary>
    public string HealthyListName => TheFeedConfigManager.HealthyListName(Name, Domain);
}

/// <summary>Last resolver scan for one config: what was probed, what answered.
/// Only <see cref="HealthyResolvers"/> are ever put to work after a scan.</summary>
public sealed class TheFeedScanResult
{
    public string Domain { get; set; } = "";
    public int ScannedCount { get; set; }
    public List<string> HealthyResolvers { get; set; } = new();
    public double? BestLatencyMs { get; set; }
    public DateTime ScannedUtc { get; set; }

    public int HealthyCount => HealthyResolvers.Count;
    public string Summary =>
        $"Resolver scan for {Domain}: {HealthyCount}/{ScannedCount} healthy" +
        (BestLatencyMs is { } ms ? $", best {ms:0} ms" : "") +
        (HealthyCount > 0
            ? " — only the healthy resolvers are active."
            : " — no resolver answered, so this config is not connected.");
}

/// <summary>
/// Persistent management state for TheFeed configs (enabled / disabled /
/// deleted tombstones / last scan). No config secrets live here — only
/// domains, adopted display names and scan outcomes — so it is stored as
/// plain JSON next to the other per-user data and survives restarts and
/// Settings saves. A deleted domain stays in <see cref="DeletedDomains"/>
/// forever (until the user installs that config again), so a deleted
/// built-in default can never be re-seeded on the next start.
/// </summary>
public sealed class TheFeedManagementState
{
    public List<string> EnabledDomains { get; set; } = new();
    public List<string> DisabledDomains { get; set; } = new();
    public List<string> DeletedDomains { get; set; } = new();
    /// <summary>Configs installed inside the bundled client, adopted by
    /// domain with their display name (the client owns the config).</summary>
    public Dictionary<string, string> AdoptedNames { get; set; } = new();
    public Dictionary<string, TheFeedScanResult> Scans { get; set; } = new();
}

/// <summary>
/// Pure management logic for TheFeed configs on Windows: which configs
/// exist (built-in defaults + user-installed + adopted), which are
/// enabled, which are deleted for good, what may sync into the bundled
/// client (enabled only), how resolvers group per config, and the
/// bounded scan plan (scan first, then work only with healthy resolvers).
/// Kept free of process/HTTP/UI code so every rule is unit-testable.
/// </summary>
public static class TheFeedConfigManager
{
    /// <summary>Resolvers probed per scan batch (light, bounded).</summary>
    public const int ScanBatchSize = 32;
    /// <summary>Hard cap on resolvers probed for one config activation.</summary>
    public const int ScanMaxCandidates = 96;
    /// <summary>Stop scanning once this many healthy resolvers are found.</summary>
    public const int ScanHealthyTarget = 4;
    /// <summary>Concurrent probes while scanning (light on the network).</summary>
    public const int ScanConcurrency = 8;
    /// <summary>Per-probe timeout, seconds.</summary>
    public const double ScanTimeoutSeconds = 4;
    /// <summary>Empty named list selected while scanning / when nothing is
    /// enabled, so no unscanned resolver pool is ever put to work.</summary>
    public const string OffListName = "TirexNet · off";

    public static string KeyFor(string? domain) => (domain ?? "").Trim().TrimEnd('.').ToLowerInvariant();

    private static bool Has(List<string> list, string key) =>
        list.Any(d => KeyFor(d) == key);

    private static void AddKey(List<string> list, string key)
    {
        if (key.Length > 0 && !Has(list, key)) list.Add(key);
    }

    private static void RemoveKey(List<string> list, string key) =>
        list.RemoveAll(d => KeyFor(d) == key);

    /// <summary>
    /// Enabled rule: deleted is never enabled; an explicit user choice
    /// wins; otherwise built-in defaults are OFF (never all connected by
    /// default) and user-installed configs are ON.
    /// </summary>
    public static bool IsEnabled(TheFeedManagementState state, string domain, TheFeedConfigSource source)
    {
        var key = KeyFor(domain);
        if (key.Length == 0 || Has(state.DeletedDomains, key)) return false;
        if (Has(state.EnabledDomains, key)) return true;
        if (Has(state.DisabledDomains, key)) return false;
        return source != TheFeedConfigSource.Default;
    }

    public static bool IsDeleted(TheFeedManagementState state, string domain) =>
        Has(state.DeletedDomains, KeyFor(domain));

    /// <summary>Records an explicit enable/disable choice (persistent).</summary>
    public static void SetEnabled(TheFeedManagementState state, string domain, bool enabled)
    {
        var key = KeyFor(domain);
        if (key.Length == 0) return;
        RemoveKey(state.DeletedDomains, key);
        if (enabled)
        {
            AddKey(state.EnabledDomains, key);
            RemoveKey(state.DisabledDomains, key);
        }
        else
        {
            AddKey(state.DisabledDomains, key);
            RemoveKey(state.EnabledDomains, key);
        }
    }

    /// <summary>
    /// Deletes a config for good: tombstoned so it is never re-seeded or
    /// re-synced after a restart (built-in defaults included), until the
    /// user installs that config again.
    /// </summary>
    public static void Delete(TheFeedManagementState state, string domain)
    {
        var key = KeyFor(domain);
        if (key.Length == 0) return;
        AddKey(state.DeletedDomains, key);
        RemoveKey(state.EnabledDomains, key);
        RemoveKey(state.DisabledDomains, key);
        state.AdoptedNames.Remove(key);
        state.Scans.Remove(key);
    }

    /// <summary>
    /// Installs a user config: clears any tombstone/disable for its domain
    /// and records the chosen enabled state (enabled by default).
    /// Returns the decoded config, or null with <paramref name="error"/>.
    /// </summary>
    public static TheFeedConfig? Install(
        TheFeedManagementState state, string? uri, bool enabled, out string error)
    {
        if (!TheFeedProfile.TryDecode(uri, out var cfg, out error) || cfg == null)
            return null;
        SetEnabled(state, cfg.Domain, enabled);
        error = "";
        return cfg;
    }

    /// <summary>Adopts a config the user installed inside the bundled
    /// client's own Settings: tracked by domain, enabled (user-installed),
    /// removable/disable-able from TIREXNET like any other config.</summary>
    public static void Adopt(TheFeedManagementState state, string domain, string? name)
    {
        var key = KeyFor(domain);
        if (key.Length == 0 || Has(state.DeletedDomains, key)) return;
        state.AdoptedNames[key] = string.IsNullOrWhiteSpace(name) ? domain : name.Trim();
        if (!Has(state.DisabledDomains, key)) AddKey(state.EnabledDomains, key);
    }

    /// <summary>
    /// The full catalog: built-in defaults, overlaid by user-installed
    /// configs (same domain = the user's config wins), plus adopted
    /// client-installed configs. Deleted configs are excluded entirely.
    /// </summary>
    public static List<TheFeedManagedConfig> Catalog(
        TheFeedManagementState state, IEnumerable<string?>? userConfigUris)
    {
        var byKey = new Dictionary<string, TheFeedManagedConfig>();
        var order = new List<string>();

        void Put(TheFeedManagedConfig entry)
        {
            if (!byKey.ContainsKey(entry.Key)) order.Add(entry.Key);
            byKey[entry.Key] = entry;
        }

        foreach (var cfg in TheFeedDefaults.Profiles())
        {
            if (IsDeleted(state, cfg.Domain)) continue;
            Put(new TheFeedManagedConfig(
                cfg.Name.Length > 0 ? cfg.Name : cfg.Domain, cfg.Domain, cfg.BuildUri(),
                TheFeedConfigSource.Default,
                IsEnabled(state, cfg.Domain, TheFeedConfigSource.Default),
                NormalizeResolvers(cfg.Resolvers)));
        }

        foreach (var uri in userConfigUris ?? Enumerable.Empty<string?>())
        {
            if (!TheFeedProfile.TryDecode(uri, out var cfg, out _) || cfg == null) continue;
            if (IsDeleted(state, cfg.Domain)) continue;
            Put(new TheFeedManagedConfig(
                cfg.Name.Length > 0 ? cfg.Name : cfg.Domain, cfg.Domain, cfg.BuildUri(),
                TheFeedConfigSource.User,
                IsEnabled(state, cfg.Domain, TheFeedConfigSource.User),
                NormalizeResolvers(cfg.Resolvers)));
        }

        foreach (var (key, name) in state.AdoptedNames)
        {
            if (byKey.ContainsKey(key) || IsDeleted(state, key)) continue;
            Put(new TheFeedManagedConfig(
                name.Length > 0 ? name : key, key, "",
                TheFeedConfigSource.Adopted,
                IsEnabled(state, key, TheFeedConfigSource.Adopted),
                Array.Empty<string>()));
        }

        return order.Select(k => byKey[k]).ToList();
    }

    /// <summary>What may sync into the bundled client: enabled configs only.
    /// Disabled/deleted configs bring no channels and are removed from the
    /// client on reconcile.</summary>
    public static List<TheFeedManagedConfig> SyncPlan(IEnumerable<TheFeedManagedConfig> catalog) =>
        catalog.Where(c => c.Enabled).ToList();

    /// <summary>
    /// The one config that becomes active (the client shows one profile's
    /// channels at a time): the explicitly chosen one when it is enabled,
    /// else the first enabled one, else none.
    /// </summary>
    public static TheFeedManagedConfig? ActiveConfig(
        IEnumerable<TheFeedManagedConfig> catalog, string? chosenDomain)
    {
        var enabled = SyncPlan(catalog);
        var chosenKey = KeyFor(chosenDomain);
        return enabled.FirstOrDefault(c => c.Key == chosenKey) ?? enabled.FirstOrDefault();
    }

    /// <summary>Resolvers grouped under their config's name, for the
    /// Resolvers section (native list and the client's named lists).</summary>
    public static List<(TheFeedManagedConfig Config, IReadOnlyList<string> Resolvers)> ResolverGroups(
        IEnumerable<TheFeedManagedConfig> catalog) =>
        catalog.Select(c => (c, c.Resolvers)).ToList();

    /// <summary>Normalizes resolver entries to host:port, de-duplicated.</summary>
    public static List<string> NormalizeResolvers(IEnumerable<string>? resolvers)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<string>();
        foreach (var raw in resolvers ?? Enumerable.Empty<string>())
        {
            var entry = (raw ?? "").Trim();
            if (entry.Length == 0 || !TheFeedProfile.IsResolver(entry)) continue;
            var normalized = NormalizeResolver(entry);
            if (seen.Add(normalized)) result.Add(normalized);
        }
        return result;
    }

    public static string NormalizeResolver(string entry)
    {
        var e = entry.Trim();
        if (e.StartsWith('['))
            return e.Contains("]:", StringComparison.Ordinal) ? e : e + ":53";
        // Bare IPv4 gets the default port; host:port and bare IPv6 stay as-is
        // (a bare IPv6 is bracketed so host:port parsing stays unambiguous).
        if (System.Net.IPAddress.TryParse(e, out var ip))
            return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? $"[{e}]:53"
                : e + ":53";
        return e;
    }

    /// <summary>
    /// Bounded scan candidates for a config: previously healthy resolvers
    /// first (they are the likeliest to answer again), then the config's
    /// own resolvers in order, capped at <see cref="ScanMaxCandidates"/>.
    /// </summary>
    public static List<string> ScanCandidates(
        TheFeedManagedConfig config, TheFeedScanResult? previous)
    {
        var ordered = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in (previous?.HealthyResolvers ?? Enumerable.Empty<string>())
                     .Concat(config.Resolvers))
        {
            var normalized = NormalizeResolver(r);
            if (seen.Add(normalized)) ordered.Add(normalized);
            if (ordered.Count >= ScanMaxCandidates) break;
        }
        return ordered;
    }

    /// <summary>Splits candidates into light scan batches.</summary>
    public static List<List<string>> ScanBatches(IReadOnlyList<string> candidates)
    {
        var batches = new List<List<string>>();
        for (var i = 0; i < candidates.Count; i += ScanBatchSize)
            batches.Add(candidates.Skip(i).Take(ScanBatchSize).ToList());
        return batches;
    }

    /// <summary>True when the client's own scanner can probe this resolver
    /// (plain IPv4 on port 53 — its probe is a real decodable-metadata
    /// check). Custom-port / IPv6 resolvers are probed by TIREXNET's own
    /// bounded DNS check instead, so no config loses its resolvers.</summary>
    public static bool IsScannerProbeable(string resolver, out string ip)
    {
        ip = "";
        var e = resolver.Trim();
        var colon = e.LastIndexOf(':');
        if (colon <= 0 || e.Count(c => c == ':') != 1) return false;
        if (e[(colon + 1)..] != "53") return false;
        if (!System.Net.IPAddress.TryParse(e[..colon], out var addr) ||
            addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            return false;
        ip = e[..colon];
        return true;
    }

    /// <summary>Named-list name for a config's resolver group: the config's
    /// name (the client caps list names at 32 chars and strips quotes).</summary>
    public static string ResolverGroupName(string? name, string domain)
    {
        var clean = CleanListName(name);
        return clean.Length > 0 ? clean : CleanListName(domain);
    }

    /// <summary>Named list holding only the scan-healthy resolvers of a
    /// config; this is the list put to work after a scan.</summary>
    public static string HealthyListName(string? name, string domain)
    {
        var baseName = ResolverGroupName(name, domain);
        const string suffix = " · سالم";
        if (baseName.Length + suffix.Length > 32)
            baseName = baseName[..(32 - suffix.Length)].TrimEnd();
        return baseName + suffix;
    }

    private static string CleanListName(string? raw)
    {
        var v = new string((raw ?? "").Where(c =>
            c is not ('\'' or '"' or '\\' or '<' or '>' or '`') && c >= 0x20).ToArray()).Trim();
        return v.Length <= 32 ? v : v[..32].TrimEnd();
    }

    // ---- client API payloads (bundled TheFeed client, pinned upstream) ----

    /// <summary>Deletes a stored profile from the client for real.</summary>
    public static JsonObject BuildDeleteProfilePayload(string profileId) =>
        new()
        {
            ["action"] = "delete",
            ["profile"] = new JsonObject { ["id"] = profileId },
            ["skipCheck"] = true,
        };

    /// <summary>Creates/updates a named resolver list (a config's group).</summary>
    public static JsonObject BuildResolverListPayload(string name, IEnumerable<string> resolvers) =>
        new()
        {
            ["name"] = name,
            ["resolvers"] = new JsonArray(NormalizeResolvers(resolvers)
                .Select(r => (JsonNode)JsonValue.Create(r)!).ToArray()),
        };

    /// <summary>Selects a named resolver list as the working pool.
    /// noScan keeps an empty list empty instead of scanning the bank.</summary>
    public static JsonObject BuildSelectListPayload(string name, bool noScan) =>
        new() { ["name"] = name, ["noScan"] = noScan };

    /// <summary>Creates an empty named list (the "off" pool).</summary>
    public static JsonObject BuildEmptyListPayload(string name) =>
        new() { ["name"] = name, ["mode"] = "empty" };

    /// <summary>Deletes a named resolver list.</summary>
    public static JsonObject BuildDeleteListPayload(string name) =>
        new() { ["name"] = name };

    /// <summary>
    /// Starts the client's real resolver scanner on a bounded target set:
    /// each target must answer a decodable metadata probe for this
    /// profile's server before it counts as healthy. Light by design —
    /// capped targets, low concurrency, short timeout, no subnet expansion.
    /// </summary>
    public static JsonObject BuildScannerStartPayload(string profileId, IEnumerable<string> targetIps) =>
        new()
        {
            ["targets"] = new JsonArray(targetIps
                .Select(ip => (JsonNode)JsonValue.Create(ip)!).ToArray()),
            ["maxIPs"] = ScanBatchSize,
            ["rateLimit"] = ScanConcurrency,
            ["timeout"] = ScanTimeoutSeconds,
            ["expandSubnet"] = false,
            ["profileId"] = profileId,
        };

    /// <summary>
    /// Applies scan-healthy resolvers as the config's healthy named list
    /// (overwrite) and selects it, so only healthy resolvers work.
    /// </summary>
    public static JsonObject BuildScannerApplyPayload(
        string profileId, string healthyListName, IEnumerable<string> healthyResolvers) =>
        new()
        {
            ["resolvers"] = new JsonArray(NormalizeResolvers(healthyResolvers)
                .Select(r => (JsonNode)JsonValue.Create(r)!).ToArray()),
            ["mode"] = "overwrite",
            ["profileId"] = profileId,
            ["listName"] = healthyListName,
        };

    /// <summary>Removes resolvers from the shared bank (deleted config's
    /// exclusive resolvers; shared ones are kept by the caller).</summary>
    public static JsonObject BuildBankDeletePayload(IEnumerable<string> resolvers) =>
        new()
        {
            ["addrs"] = new JsonArray(NormalizeResolvers(resolvers)
                .Select(r => (JsonNode)JsonValue.Create(r)!).ToArray()),
        };

    /// <summary>Parses scanner progress: state, scanned/total, healthy
    /// resolvers with latency (best first).</summary>
    public static (string State, int Scanned, int Total, List<(string Resolver, double LatencyMs)> Healthy)
        ParseScannerProgress(string? json)
    {
        var healthy = new List<(string, double)>();
        try
        {
            if (JsonNode.Parse(json ?? "") is JsonObject root)
            {
                if (root["results"] is JsonArray results)
                    foreach (var node in results)
                    {
                        if (node is not JsonObject entry) continue;
                        var ip = entry["ip"]?.GetValue<string>() ?? "";
                        if (ip.Length == 0) continue;
                        healthy.Add((NormalizeResolver(ip),
                            entry["latencyMs"]?.GetValue<double>() ?? 0));
                    }
                return (root["state"]?.GetValue<string>() ?? "",
                    root["scanned"]?.GetValue<int>() ?? 0,
                    root["total"]?.GetValue<int>() ?? 0,
                    healthy.OrderBy(h => h.Item2).ToList());
            }
        }
        catch (JsonException) { /* treated as no progress yet */ }
        return ("", 0, 0, healthy);
    }

    /// <summary>Profiles stored in the client: (id, nickname, domain).</summary>
    public static List<(string Id, string Nickname, string Domain)> ParseClientProfiles(string? json)
    {
        var result = new List<(string, string, string)>();
        try
        {
            if (JsonNode.Parse(json ?? "") is JsonObject root &&
                root["profiles"] is JsonArray profiles)
                foreach (var node in profiles)
                {
                    if (node is not JsonObject p) continue;
                    var id = p["id"]?.GetValue<string>() ?? "";
                    var domain = p["config"]?["domain"]?.GetValue<string>() ?? "";
                    if (id.Length == 0 || domain.Length == 0) continue;
                    result.Add((id, p["nickname"]?.GetValue<string>() ?? domain, domain));
                }
        }
        catch (JsonException) { /* fresh client: no profiles */ }
        return result;
    }

    /// <summary>Active profile id stored in the client ("" when none).</summary>
    public static string ParseClientActiveId(string? json)
    {
        try
        {
            if (JsonNode.Parse(json ?? "") is JsonObject root)
                return root["active"]?.GetValue<string>() ?? "";
        }
        catch (JsonException) { /* none */ }
        return "";
    }

    /// <summary>Named resolver lists stored in the client.</summary>
    public static List<string> ParseClientListNames(string? json)
    {
        var result = new List<string>();
        try
        {
            if (JsonNode.Parse(json ?? "") is JsonObject root &&
                root["lists"] is JsonArray lists)
                foreach (var node in lists)
                    if (node is JsonObject list &&
                        list["name"]?.GetValue<string>() is { Length: > 0 } name)
                        result.Add(name);
        }
        catch (JsonException) { /* none */ }
        return result;
    }
}

/// <summary>Loads/saves <see cref="TheFeedManagementState"/> as JSON in the
/// per-user data folder. Independent of Settings saves, so toggling or
/// deleting a config is persistent the moment it happens.</summary>
public sealed class TheFeedManagementStore
{
    private readonly string _path;
    private readonly object _gate = new();
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public TheFeedManagementStore(string dir) =>
        _path = Path.Combine(dir, "thefeed-management.json");

    public static TheFeedManagementStore Default { get; } = new(AppPaths.DataDir);

    public TheFeedManagementState Load()
    {
        lock (_gate)
        {
            try
            {
                if (File.Exists(_path))
                    return JsonSerializer.Deserialize<TheFeedManagementState>(
                               File.ReadAllText(_path)) ?? new TheFeedManagementState();
            }
            catch (Exception ex) when (ex is IOException or JsonException)
            {
                Log.Warn("TheFeed management state could not be read; defaults are used.");
            }
            return new TheFeedManagementState();
        }
    }

    public void Save(TheFeedManagementState state)
    {
        lock (_gate)
        {
            var tmp = _path + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(state, Json));
            File.Move(tmp, _path, true);
        }
    }

    /// <summary>Load-modify-save in one step; returns the saved state.</summary>
    public TheFeedManagementState Update(Action<TheFeedManagementState> change)
    {
        var state = Load();
        change(state);
        Save(state);
        return state;
    }
}
