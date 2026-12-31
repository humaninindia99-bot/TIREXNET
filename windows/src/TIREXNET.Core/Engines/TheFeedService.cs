using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>
/// The bundled TheFeed client (MIT, sartoopjj/thefeed, built unmodified from a
/// pinned commit — see scripts/engines.lock.json) running as a local sidecar:
/// feed channels, Mirror, end-to-end chat, Telegram (MTProto over DNS),
/// resolver bank and settings, all inside TIREXNET's Telegram page.
/// It binds 127.0.0.1 on a random port behind a per-run random password
/// (HTTP Basic, supplied by the embedded WebView), so no other local app or
/// web page can drive it. Its data (configs, chat identity, Telegram
/// sessions) lives in the per-user TIREXNET data folder.
/// </summary>
public sealed class TheFeedService
{
    public static TheFeedService Shared { get; } = new();

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly SemaphoreSlim _reconcileGate = new(1, 1);
    private ManagedProcess? _process;

    public int Port { get; private set; }
    public string Password { get; private set; } = "";
    public bool IsRunning => _process is { IsRunning: true } && Port > 0;
    public Uri? BaseUri => IsRunning ? new Uri($"http://127.0.0.1:{Port}/") : null;

    public event Action<string>? StatusChanged;

    public async Task<Uri> EnsureRunningAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsRunning && await HealthyAsync(ct).ConfigureAwait(false))
                return BaseUri!;
            StopLocked();
            if (!File.Exists(AppPaths.TheFeedExe))
                await EngineBootstrap.TryRestoreAsync(EngineKind.TheFeed, ct).ConfigureAwait(false);
            if (!File.Exists(AppPaths.TheFeedExe))
                throw new EngineException("The Telegram (TheFeed) runtime is missing from this installation (engines\\thefeed\\thefeed-client.exe). Reinstall TIREXNET.");
            Port = FreePort();
            Password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
            Redactor.AddSecret(Password);
            Directory.CreateDirectory(AppPaths.TheFeedDataDir);
            _process = ManagedProcess.Start("TheFeed", AppPaths.TheFeedExe, new[]
            {
                "-data-dir", AppPaths.TheFeedDataDir,
                "-host", "127.0.0.1",
                "-port", Port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                "-password", Password,
                "-open=false",
            }, workingDir: AppPaths.TheFeedDir);
            _process.OutputLine += line => Log.Info("[thefeed] " + line);
            _process.UnexpectedExit += code =>
            {
                Log.Warn($"TheFeed client stopped (exit {code}). It restarts when the Telegram page is opened.");
                StatusChanged?.Invoke("stopped");
            };
            var deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline)
            {
                ct.ThrowIfCancellationRequested();
                if (!_process.IsRunning)
                    throw new EngineException("The Telegram (TheFeed) client stopped while starting. " + _process.LastLines());
                if (await HealthyAsync(ct).ConfigureAwait(false))
                {
                    Log.Info($"Telegram (TheFeed) client ready on 127.0.0.1:{Port}.");
                    StatusChanged?.Invoke("ready");
                    return BaseUri!;
                }
                await Task.Delay(250, ct).ConfigureAwait(false);
            }
            throw new EngineException("The Telegram (TheFeed) client did not answer within 30 seconds. " + _process.LastLines());
        }
        finally { _gate.Release(); }
    }

    private async Task<bool> HealthyAsync(CancellationToken ct)
    {
        if (Port <= 0) return false;
        try
        {
            using var http = Client(TimeSpan.FromSeconds(3));
            using var resp = await http.GetAsync("api/status", ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            return false;
        }
    }

    private HttpClient Client(TimeSpan timeout)
    {
        var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{Port}/"), Timeout = timeout };
        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes("tirexnet:" + Password));
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", basic);
        return http;
    }

    /// <summary>Outcome of a reconcile: honest probe, the resolver scan that
    /// gated activation, and a status line combining both.</summary>
    public sealed record TheFeedReconcileResult(
        TheFeedProbe Probe, TheFeedScanResult? Scan, string? ActiveDomain)
    {
        public string Summary => Scan == null
            ? Probe.Summary
            : Scan.Summary + " " + Probe.Summary;
    }

    /// <summary>
    /// Installs a user thefeed:// config as enabled and activates it:
    /// enabled configs sync into the client, disabled/deleted ones are
    /// removed from it, resolvers are scanned first (bounded) and only
    /// the healthy ones are put to work.
    /// </summary>
    public async Task<TheFeedProbe> SyncConfigAsync(string theFeedUri, CancellationToken ct = default)
    {
        var result = await SyncConfigAsync(theFeedUri, null, null, ct).ConfigureAwait(false);
        return result.Probe;
    }

    /// <summary>As <see cref="SyncConfigAsync(string, CancellationToken)"/>,
    /// with the user's other installed configs and a status callback.</summary>
    public async Task<TheFeedReconcileResult> SyncConfigAsync(
        string theFeedUri, IEnumerable<string?>? userConfigUris,
        Action<string>? onStatus, CancellationToken ct = default)
    {
        if (!TheFeedProfile.TryDecode(theFeedUri, out var cfg, out var err) || cfg == null)
            throw new EngineException(err);
        Redactor.AddSecret(cfg.Key);
        // Installing a config yourself enables it (and clears any tombstone).
        TheFeedManagementStore.Default.Update(
            state => TheFeedConfigManager.Install(state, theFeedUri, enabled: true, out _));
        var uris = (userConfigUris ?? Enumerable.Empty<string?>()).Append(theFeedUri).ToList();
        return await ReconcileAsync(uris, cfg.Domain, onStatus, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// No config explicitly chosen: reconcile whatever is enabled. Built-in
    /// defaults are NOT seeded anymore — they stay off (and are removed
    /// from the client) until the user enables one in Settings.
    /// </summary>
    public async Task<TheFeedProbe> EnsureDefaultProfilesAsync(CancellationToken ct = default)
    {
        var result = await ReconcileAsync(null, null, null, ct).ConfigureAwait(false);
        return result.Probe;
    }

    /// <summary>
    /// Records an enable/disable choice persistently and, when the client
    /// is already running, reconciles immediately (a disabled config is
    /// removed from the client so it brings no channels). When the client
    /// is stopped the choice is saved and applied on the next start.
    /// </summary>
    public async Task<TheFeedReconcileResult?> SetEnabledAsync(
        string domain, bool enabled, IEnumerable<string?>? userConfigUris,
        Action<string>? onStatus = null, CancellationToken ct = default)
    {
        TheFeedManagementStore.Default.Update(
            state => TheFeedConfigManager.SetEnabled(state, domain, enabled));
        if (!IsRunning) return null;
        return await ReconcileAsync(userConfigUris, enabled ? domain : null, onStatus, ct)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Deletes a config for good (tombstone first, so it never returns
    /// after a restart — built-in defaults included) and removes it from
    /// the running client, its resolver lists and its exclusive bank
    /// resolvers. When the client is stopped, the tombstone makes the
    /// next start remove it before anything is shown.
    /// </summary>
    public async Task<TheFeedReconcileResult?> DeleteConfigAsync(
        string domain, IEnumerable<string?>? userConfigUris,
        Action<string>? onStatus = null, CancellationToken ct = default)
    {
        TheFeedManagementStore.Default.Update(
            state => TheFeedConfigManager.Delete(state, domain));
        if (!IsRunning) return null;
        return await ReconcileAsync(userConfigUris, null, onStatus, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// The one sync path for the Telegram page, Connect, import and the
    /// Settings management list:
    /// 1. adopt configs installed inside the client's own Settings;
    /// 2. remove disabled/deleted configs (and their resolver lists)
    ///    from the client — only enabled profiles sync or bring channels;
    /// 3. store enabled configs and their resolver groups (named lists
    ///    under each config's name);
    /// 4. scan the active config's resolvers first (bounded batches,
    ///    real decodable-metadata probe), then activate it with only the
    ///    healthy resolvers selected. No healthy resolver = not connected.
    /// </summary>
    public async Task<TheFeedReconcileResult> ReconcileAsync(
        IEnumerable<string?>? userConfigUris, string? chosenDomain,
        Action<string>? onStatus = null, CancellationToken ct = default)
    {
        // One reconcile at a time: Settings toggles/deletes/scans and the
        // Telegram page must never interleave profile/list/scan steps.
        await _reconcileGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await ReconcileLockedAsync(userConfigUris, chosenDomain, onStatus, ct)
                .ConfigureAwait(false);
        }
        finally { _reconcileGate.Release(); }
    }

    private async Task<TheFeedReconcileResult> ReconcileLockedAsync(
        IEnumerable<string?>? userConfigUris, string? chosenDomain,
        Action<string>? onStatus, CancellationToken ct)
    {
        await EnsureRunningAsync(ct).ConfigureAwait(false);
        using var http = Client(TimeSpan.FromSeconds(30));
        var store = TheFeedManagementStore.Default;
        var state = store.Load();
        var uris = (userConfigUris ?? Enumerable.Empty<string?>()).ToList();
        var catalog = TheFeedConfigManager.Catalog(state, uris);

        var profilesJson = await GetTextAsync(http, "api/profiles", ct).ConfigureAwait(false);
        var clientProfiles = TheFeedConfigManager.ParseClientProfiles(profilesJson);
        var clientActiveId = TheFeedConfigManager.ParseClientActiveId(profilesJson);

        // Configs installed inside the client's own Settings are adopted
        // (enabled, user-installed) instead of being deleted as unknown.
        var known = catalog.Select(c => c.Key).ToHashSet();
        var adoptedAny = false;
        foreach (var (_, nickname, domain) in clientProfiles)
        {
            var key = TheFeedConfigManager.KeyFor(domain);
            if (known.Contains(key) || TheFeedConfigManager.IsDeleted(state, domain)) continue;
            TheFeedConfigManager.Adopt(state, domain, nickname);
            adoptedAny = true;
        }
        if (adoptedAny)
        {
            store.Save(state);
            catalog = TheFeedConfigManager.Catalog(state, uris);
        }

        var active = TheFeedConfigManager.ActiveConfig(catalog, chosenDomain);
        onStatus?.Invoke(active == null
            ? "No TheFeed config is enabled. Enable or install one in Settings → Telegram · TheFeed."
            : $"Syncing enabled TheFeed config(s); {active.Name} will be scanned first…");

        // While reconciling/scanning, no unscanned resolver pool works.
        await EnsureOffListSelectedAsync(http, ct).ConfigureAwait(false);

        // Remove disabled + deleted configs from the client for real.
        var removeDomains = catalog.Where(c => !c.Enabled).Select(c => c.Key)
            .Concat(state.DeletedDomains.Select(TheFeedConfigManager.KeyFor))
            .ToHashSet();
        foreach (var (id, _, domain) in clientProfiles)
        {
            if (!removeDomains.Contains(TheFeedConfigManager.KeyFor(domain))) continue;
            await TryPostJsonAsync(http, "api/profiles",
                TheFeedConfigManager.BuildDeleteProfilePayload(id), ct).ConfigureAwait(false);
            Log.Info($"Telegram (TheFeed) config for {domain} removed from the client (disabled/deleted).");
        }

        // Resolver lists of disabled/deleted configs go too; a deleted
        // config's exclusive bank resolvers are removed (shared ones stay).
        var allState = store.Load();
        var undeleted = new TheFeedManagementState
        {
            EnabledDomains = allState.EnabledDomains,
            DisabledDomains = allState.DisabledDomains,
            AdoptedNames = allState.AdoptedNames,
            Scans = allState.Scans,
        };
        var everything = TheFeedConfigManager.Catalog(undeleted, uris);
        var remainingResolvers = catalog.SelectMany(c => c.Resolvers)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in everything.Where(e =>
                     removeDomains.Contains(e.Key)))
        {
            await TryDeleteJsonAsync(http, "api/resolvers/lists",
                TheFeedConfigManager.BuildDeleteListPayload(entry.ResolverGroupName), ct)
                .ConfigureAwait(false);
            await TryDeleteJsonAsync(http, "api/resolvers/lists",
                TheFeedConfigManager.BuildDeleteListPayload(entry.HealthyListName), ct)
                .ConfigureAwait(false);
            if (TheFeedConfigManager.IsDeleted(state, entry.Domain))
            {
                var exclusive = entry.Resolvers
                    .Where(r => !remainingResolvers.Contains(r)).ToList();
                if (exclusive.Count > 0)
                    await TryDeleteJsonAsync(http, "api/resolvers/bank",
                        TheFeedConfigManager.BuildBankDeletePayload(exclusive), ct)
                        .ConfigureAwait(false);
            }
        }

        // Store enabled configs (active first, so a fresh client's
        // auto-active first profile is the chosen one) without probing:
        // the bounded scan below is the probe, and it runs first.
        var enabled = TheFeedConfigManager.SyncPlan(catalog);
        var ordered = enabled
            .OrderByDescending(c => active != null && c.Key == active.Key).ToList();
        var profileIds = new Dictionary<string, string>();
        foreach (var entry in ordered)
        {
            if (entry.Uri.Length == 0) continue; // adopted: client owns it
            if (!TheFeedProfile.TryDecode(entry.Uri, out var cfg, out _) || cfg == null) continue;
            Redactor.AddSecret(cfg.Key);
            var existing = TheFeedSync.FindProfile(
                await GetTextAsync(http, "api/profiles", ct).ConfigureAwait(false), cfg.Domain);
            if (TheFeedSync.ProfileMatches(existing, cfg)) continue;
            // Store only the bounded scan candidates for the active config
            // (nothing for the others): the full resolver group is synced
            // as a named list below, and a first-create/update must not
            // drop hundreds of unscanned resolvers into the working bank.
            var stored = new TheFeedConfig
            {
                Name = cfg.Name, Domain = cfg.Domain, Key = cfg.Key,
                ServerKey = cfg.ServerKey, ExtraDomains = cfg.ExtraDomains,
                ChatDomains = cfg.ChatDomains, MtprotoDomains = cfg.MtprotoDomains,
                ApiBase = cfg.ApiBase, ExtraParams = cfg.ExtraParams,
                Resolvers = active != null && entry.Key == active.Key
                    ? TheFeedConfigManager.ScanCandidates(
                        entry, state.Scans.GetValueOrDefault(entry.Key))
                    : new List<string>(),
            };
            await PostJsonAsync(http, "api/profiles",
                TheFeedSync.BuildProfilePayload(stored, existing, skipCheck: true), ct)
                .ConfigureAwait(false);
        }
        profilesJson = await GetTextAsync(http, "api/profiles", ct).ConfigureAwait(false);
        clientProfiles = TheFeedConfigManager.ParseClientProfiles(profilesJson);
        clientActiveId = TheFeedConfigManager.ParseClientActiveId(profilesJson);
        foreach (var (id, _, domain) in clientProfiles)
            profileIds[TheFeedConfigManager.KeyFor(domain)] = id;

        // Resolver groups: each enabled config's resolvers under its name
        // in the client's Resolvers section (named lists).
        foreach (var entry in enabled.Where(e => e.Resolvers.Count > 0))
            await EnsureResolverGroupAsync(http, entry, ct).ConfigureAwait(false);

        if (active == null || !profileIds.TryGetValue(active.Key, out var activeId))
        {
            return new TheFeedReconcileResult(
                new TheFeedProbe(TheFeedProbeState.NotConfigured, "", 0, 0, 0, null, null),
                null, null);
        }

        // Scan first, then work only with the healthy resolvers.
        var scan = await ScanResolversAsync(http, active, activeId, state, onStatus, ct)
            .ConfigureAwait(false);
        store.Update(s => s.Scans[active.Key] = scan);
        onStatus?.Invoke(scan.Summary);

        if (scan.HealthyCount == 0)
        {
            await EnsureOffListSelectedAsync(http, ct).ConfigureAwait(false);
            Log.Warn("Telegram (TheFeed) scan: " + scan.Summary);
            return new TheFeedReconcileResult(
                new TheFeedProbe(TheFeedProbeState.NoResolvers, active.Domain,
                    0, 0, 0, null, null),
                scan, active.Domain);
        }

        await PostJsonAsync(http, "api/scanner/apply",
            TheFeedConfigManager.BuildScannerApplyPayload(
                activeId, active.HealthyListName, scan.HealthyResolvers), ct)
            .ConfigureAwait(false);
        if (clientActiveId != activeId)
            await PostJsonAsync(http, "api/profiles/switch",
                TheFeedSync.BuildSwitchPayload(activeId, skipCheck: true), ct)
                .ConfigureAwait(false);
        Log.Info($"Telegram (TheFeed) {active.Domain} activated with " +
                 $"{scan.HealthyCount} healthy resolver(s) after scanning {scan.ScannedCount}.");
        var result = await GetProbeAsync(active.Domain, ct).ConfigureAwait(false);
        return new TheFeedReconcileResult(result, scan, active.Domain);
    }

    /// <summary>Selects the empty "off" resolver list so no unscanned pool
    /// is put to work while reconciling or when nothing is enabled.</summary>
    private async Task EnsureOffListSelectedAsync(HttpClient http, CancellationToken ct)
    {
        var listsJson = await GetTextAsync(http, "api/resolvers/lists", ct).ConfigureAwait(false);
        if (!TheFeedConfigManager.ParseClientListNames(listsJson)
                .Contains(TheFeedConfigManager.OffListName))
            await TryPostJsonAsync(http, "api/resolvers/lists/save",
                TheFeedConfigManager.BuildEmptyListPayload(TheFeedConfigManager.OffListName), ct)
                .ConfigureAwait(false);
        await TryPostJsonAsync(http, "api/resolvers/lists/select",
            TheFeedConfigManager.BuildSelectListPayload(TheFeedConfigManager.OffListName, noScan: true), ct)
            .ConfigureAwait(false);
    }

    /// <summary>Creates/refreshes the named resolver list that groups one
    /// config's resolvers under the config's name.</summary>
    private async Task EnsureResolverGroupAsync(
        HttpClient http, TheFeedManagedConfig entry, CancellationToken ct)
    {
        await TryDeleteJsonAsync(http, "api/resolvers/lists",
            TheFeedConfigManager.BuildDeleteListPayload(entry.ResolverGroupName), ct)
            .ConfigureAwait(false);
        await TryPostJsonAsync(http, "api/resolvers/lists",
            TheFeedConfigManager.BuildResolverListPayload(entry.ResolverGroupName, entry.Resolvers), ct)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Bounded resolver scan for one config, in light batches, stopping
    /// once enough healthy resolvers answered. IPv4:53 resolvers go
    /// through the client's real scanner (decodable-metadata probe for
    /// this profile); custom-port/IPv6 resolvers get TIREXNET's bounded
    /// DNS probe so they are not lost. Progress is reported live.
    /// </summary>
    private async Task<TheFeedScanResult> ScanResolversAsync(
        HttpClient http, TheFeedManagedConfig active, string profileId,
        TheFeedManagementState state, Action<string>? onStatus, CancellationToken ct)
    {
        var candidates = TheFeedConfigManager.ScanCandidates(
            active, state.Scans.GetValueOrDefault(active.Key));
        if (candidates.Count == 0)
        {
            // Config carries no resolvers of its own: scan the shared bank
            // (scanner-found / previously imported), still bounded.
            var bankJson = await GetTextAsync(http, "api/resolvers/bank", ct).ConfigureAwait(false);
            candidates = ParseBankResolvers(bankJson)
                .Take(TheFeedConfigManager.ScanMaxCandidates).ToList();
        }

        var healthy = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        var scanned = 0;
        foreach (var batch in TheFeedConfigManager.ScanBatches(candidates))
        {
            ct.ThrowIfCancellationRequested();
            var scannerTargets = new List<(string Resolver, string Ip)>();
            var plainTargets = new List<string>();
            foreach (var resolver in batch)
            {
                if (TheFeedConfigManager.IsScannerProbeable(resolver, out var ip))
                    scannerTargets.Add((resolver, ip));
                else
                    plainTargets.Add(resolver);
            }

            if (scannerTargets.Count > 0)
            {
                // A scan the user left running in the Resolvers section
                // must not block this bounded activation scan.
                await TryPostJsonAsync(http, "api/scanner/stop", new JsonObject(), ct)
                    .ConfigureAwait(false);
                await PostJsonAsync(http, "api/scanner/start",
                    TheFeedConfigManager.BuildScannerStartPayload(
                        profileId, scannerTargets.Select(t => t.Ip)), ct)
                    .ConfigureAwait(false);
                var deadline = DateTime.UtcNow.AddSeconds(60);
                while (true)
                {
                    await Task.Delay(500, ct).ConfigureAwait(false);
                    var progressJson = await GetTextAsync(http, "api/scanner/progress", ct)
                        .ConfigureAwait(false);
                    var (scanState, done, total, found) =
                        TheFeedConfigManager.ParseScannerProgress(progressJson);
                    onStatus?.Invoke(
                        $"Scanning resolvers for {active.Name}: {scanned + done}/{candidates.Count} probed, " +
                        $"{healthy.Count + found.Count} healthy so far…");
                    if (scanState is "done" or "idle" || DateTime.UtcNow > deadline)
                    {
                        if (DateTime.UtcNow > deadline && scanState == "running")
                            await TryPostJsonAsync(http, "api/scanner/stop", new JsonObject(), ct)
                                .ConfigureAwait(false);
                        foreach (var (resolver, latency) in found)
                            healthy[resolver] = latency;
                        break;
                    }
                }
            }

            if (plainTargets.Count > 0)
            {
                using var slots = new SemaphoreSlim(TheFeedConfigManager.ScanConcurrency);
                var probes = plainTargets.Select(async resolver =>
                {
                    await slots.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        var latency = await TheFeedDnsProbe.ProbeAsync(
                            resolver, active.Domain,
                            TimeSpan.FromSeconds(TheFeedConfigManager.ScanTimeoutSeconds), ct)
                            .ConfigureAwait(false);
                        if (latency is { } ms)
                            lock (healthy) healthy[resolver] = ms;
                    }
                    finally { slots.Release(); }
                });
                await Task.WhenAll(probes).ConfigureAwait(false);
            }

            scanned += batch.Count;
            onStatus?.Invoke(
                $"Scanning resolvers for {active.Name}: {scanned}/{candidates.Count} probed, " +
                $"{healthy.Count} healthy so far…");
            if (healthy.Count >= TheFeedConfigManager.ScanHealthyTarget) break;
        }

        var orderedHealthy = healthy.OrderBy(kv => kv.Value).Select(kv => kv.Key).ToList();
        return new TheFeedScanResult
        {
            Domain = active.Domain,
            ScannedCount = scanned,
            HealthyResolvers = orderedHealthy,
            BestLatencyMs = healthy.Count > 0 ? healthy.Values.Min() : null,
            ScannedUtc = DateTime.UtcNow,
        };
    }

    private static List<string> ParseBankResolvers(string? json)
    {
        var result = new List<string>();
        try
        {
            if (JsonNode.Parse(json ?? "") is JsonObject root &&
                root["bank"] is JsonArray bank)
                foreach (var node in bank)
                    if (node is JsonObject entry &&
                        entry["addr"]?.GetValue<string>() is { Length: > 0 } addr)
                        result.Add(TheFeedConfigManager.NormalizeResolver(addr));
        }
        catch (JsonException) { /* empty bank */ }
        return result;
    }


    /// <summary>One honest status reading from the running client.</summary>
    public async Task<TheFeedProbe> GetProbeAsync(string expectedDomain = "", CancellationToken ct = default)
    {
        if (!IsRunning)
            return new TheFeedProbe(TheFeedProbeState.NotConfigured, "", 0, 0, 0, null, null);
        using var http = Client(TimeSpan.FromSeconds(10));
        var status = await GetTextAsync(http, "api/status", ct).ConfigureAwait(false);
        var active = await GetTextAsync(http, "api/resolvers/active", ct).ConfigureAwait(false);
        return TheFeedSync.ParseProbe(status, active, expectedDomain);
    }

    /// <summary>
    /// Waits (bounded) for the resolver probe to produce a real answer:
    /// a resolver that returned decryptable metadata, or loaded channels.
    /// Reports every reading through <paramref name="onUpdate"/> so the UI
    /// shows checking → connected with resolver count and latency, and
    /// returns the last reading when the wait expires — still Checking /
    /// NoResolvers, never a false Connected.
    /// </summary>
    public async Task<TheFeedProbe> ProbeAsync(
        string expectedDomain, TimeSpan timeout, Action<TheFeedProbe>? onUpdate = null,
        CancellationToken ct = default)
    {
        var deadline = DateTime.UtcNow + timeout;
        var probe = await GetProbeAsync(expectedDomain, ct).ConfigureAwait(false);
        onUpdate?.Invoke(probe);
        while (probe.State != TheFeedProbeState.Connected && DateTime.UtcNow < deadline)
        {
            await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            probe = await GetProbeAsync(expectedDomain, ct).ConfigureAwait(false);
            onUpdate?.Invoke(probe);
        }
        Log.Info("Telegram (TheFeed) probe: " + probe.Summary);
        return probe;
    }

    /// <summary>Asks the client to re-fetch feed metadata/messages now
    /// (its cache keeps serving meanwhile; upstream /api/refresh).</summary>
    public async Task RefreshAsync(CancellationToken ct = default)
    {
        await EnsureRunningAsync(ct).ConfigureAwait(false);
        // Only an enabled config may bring channels: a disabled/deleted
        // active profile (or a default the user never enabled) is not
        // refreshed, even if it is still stored in the client.
        var probe = await GetProbeAsync("", ct).ConfigureAwait(false);
        if (probe.Domain.Length > 0)
        {
            var state = TheFeedManagementStore.Default.Load();
            var catalog = TheFeedConfigManager.Catalog(state, null);
            var entry = catalog.FirstOrDefault(c =>
                c.Key == TheFeedConfigManager.KeyFor(probe.Domain));
            var enabled = entry?.Enabled ??
                          TheFeedConfigManager.IsEnabled(state, probe.Domain,
                              TheFeedConfigSource.Adopted);
            if (!enabled || TheFeedConfigManager.IsDeleted(state, probe.Domain))
                throw new EngineException(
                    $"TheFeed config {probe.Domain} is disabled/deleted, so its channels are not refreshed. " +
                    "Enable it in Settings → Telegram · TheFeed first.");
        }
        using var http = Client(TimeSpan.FromSeconds(30));
        await PostJsonAsync(http, "api/refresh", new JsonObject(), ct).ConfigureAwait(false);
    }

    private static async Task<string?> GetTextAsync(HttpClient http, string path, CancellationToken ct)
    {
        try
        {
            using var resp = await http.GetAsync(path, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode
                ? await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false)
                : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return null;
        }
    }

    /// <summary>Best-effort POST for reconcile cleanup steps: a failure is
    /// logged, never blocks the enabled configs from syncing.</summary>
    private static async Task<bool> TryPostJsonAsync(
        HttpClient http, string path, JsonObject body, CancellationToken ct)
    {
        try
        {
            await PostJsonAsync(http, path, body, ct).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is EngineException or HttpRequestException)
        {
            Log.Warn($"TheFeed client {path}: {ex.Message}");
            return false;
        }
    }

    private static async Task<bool> TryDeleteJsonAsync(
        HttpClient http, string path, JsonObject body, CancellationToken ct)
    {
        try
        {
            using var content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
            using var request = new HttpRequestMessage(HttpMethod.Delete, path) { Content = content };
            using var resp = await http.SendAsync(request, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            Log.Warn($"TheFeed client DELETE {path}: {ex.Message}");
            return false;
        }
    }

    private static async Task PostJsonAsync(HttpClient http, string path, JsonObject body, CancellationToken ct)
    {
        using var content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        using var resp = await http.PostAsync(path, content, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            var detail = (await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false)).Trim();
            throw new EngineException($"TheFeed client rejected the config ({(int)resp.StatusCode})" +
                                      (detail.Length > 0 ? ": " + detail : "."));
        }
    }

    public void Stop()
    {
        _gate.Wait();
        try { StopLocked(); }
        finally { _gate.Release(); }
    }

    private void StopLocked()
    {
        try { _process?.StopAsync().GetAwaiter().GetResult(); }
        catch (Exception ex) { Log.Warn("Stopping TheFeed client: " + ex.Message); }
        _process?.Dispose();
        _process = null;
        Port = 0;
        Password = "";
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }
}

/// <summary>
/// "Connecting" a TheFeed profile starts the local client and activates that
/// server config; the Telegram page shows feed/Mirror/chat/Telegram. It is
/// not a VPN/proxy tunnel, so disconnecting the orb leaves the client (and
/// its chat/Telegram sessions) running for the Telegram page.
/// </summary>
public sealed class TheFeedEngine : IEngine
{
    public string Name => "Telegram";
    public event Action<string>? Failed { add { } remove { } }

    public async Task StartAsync(Profile profile, AppSettings settings, CancellationToken ct)
    {
        var result = await TheFeedService.Shared.SyncConfigAsync(
            profile.Raw, new[] { settings.TheFeedServerConfig }, null, ct).ConfigureAwait(false);
        if (result.Scan is { HealthyCount: 0 } scan)
            throw new EngineException(
                scan.Summary +
                " The client keeps running in the Telegram page — check Resolvers there, then connect again.");
        var probe = result.Probe;
        if (probe.State != TheFeedProbeState.Connected)
            probe = await TheFeedService.Shared.ProbeAsync(
                probe.Domain, TimeSpan.FromSeconds(75), ct: ct).ConfigureAwait(false);
        if (probe.State != TheFeedProbeState.Connected)
            throw new EngineException(
                "Telegram (TheFeed) config is active but no resolver answered its metadata probe yet. " +
                probe.Summary +
                " The client keeps running in the Telegram page — check Resolvers there, then connect again.");
    }

    public Task StopAsync() => Task.CompletedTask;

    public Task<(long Upload, long Download)> QueryTotalsAsync() => Task.FromResult((0L, 0L));
}
