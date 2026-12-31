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

    /// <summary>
    /// Imports a thefeed:// config into the running client (create or update by
    /// server domain, resolvers merged into its bank) and makes it active.
    /// Every config field is preserved (see <see cref="TheFeedSync.BuildProfilePayload"/>)
    /// and skipCheck is false, so the client really probes its resolvers
    /// against this config's encrypted metadata. Returns the first probe
    /// reading; call <see cref="ProbeAsync"/> to wait for the real outcome —
    /// a saved config alone is never reported as connected.
    /// </summary>
    public async Task<TheFeedProbe> SyncConfigAsync(string theFeedUri, CancellationToken ct = default)
    {
        if (!TheFeedProfile.TryDecode(theFeedUri, out var cfg, out var err) || cfg == null)
            throw new EngineException(err);
        Redactor.AddSecret(cfg.Key);
        await EnsureRunningAsync(ct).ConfigureAwait(false);
        using var http = Client(TimeSpan.FromSeconds(30));

        // Seed every built-in default profile first (stored, not probed and
        // not activated), so the feed is never just the chosen profile's
        // channels; the chosen config is synced + activated last below and
        // stays the active one.
        await SeedDefaultProfilesAsync(http, cfg.Domain, ct).ConfigureAwait(false);

        var existing = TheFeedSync.FindProfile(
            await GetTextAsync(http, "api/profiles", ct).ConfigureAwait(false), cfg.Domain);
        await PostJsonAsync(http, "api/profiles",
            TheFeedSync.BuildProfilePayload(cfg, existing), ct).ConfigureAwait(false);

        var id = existing?["id"]?.GetValue<string>()
                 ?? TheFeedSync.FindProfile(
                     await GetTextAsync(http, "api/profiles", ct).ConfigureAwait(false), cfg.Domain)
                     ?["id"]?.GetValue<string>();
        if (id == null)
            throw new EngineException($"TheFeed client did not store the config for {cfg.Domain}.");
        await PostJsonAsync(http, "api/profiles/switch",
            TheFeedSync.BuildSwitchPayload(id), ct).ConfigureAwait(false);
        Log.Info($"Telegram (TheFeed) config for {cfg.Domain} imported and activated; probing resolvers…");
        return await GetProbeAsync(cfg.Domain, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Stores every built-in default profile (upstream public configs with
    /// their resolver preset) in the client without probing or activating
    /// them; <paramref name="exceptDomain"/> (the user's chosen config) is
    /// left to the normal sync. A seeding failure never blocks the chosen
    /// config — it is logged and the rest still seed.
    /// </summary>
    private async Task SeedDefaultProfilesAsync(
        HttpClient http, string? exceptDomain, CancellationToken ct)
    {
        foreach (var seed in TheFeedDefaults.SeedPlan(exceptDomain))
        {
            try
            {
                Redactor.AddSecret(seed.Key);
                var existing = TheFeedSync.FindProfile(
                    await GetTextAsync(http, "api/profiles", ct).ConfigureAwait(false),
                    seed.Domain);
                await PostJsonAsync(http, "api/profiles",
                    TheFeedSync.BuildProfilePayload(seed, existing, skipCheck: true),
                    ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is EngineException or HttpRequestException
                                       or TaskCanceledException)
            {
                Log.Warn($"Seeding default TheFeed profile {seed.Domain} failed: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// No user config chosen: seed all default profiles and, only when the
    /// client has no active profile yet, activate the first default
    /// (news) instead of leaving an empty/one-channel feed. An already
    /// active profile is never switched away from.
    /// </summary>
    public async Task<TheFeedProbe> EnsureDefaultProfilesAsync(CancellationToken ct = default)
    {
        await EnsureRunningAsync(ct).ConfigureAwait(false);
        using var http = Client(TimeSpan.FromSeconds(30));
        var probe = await GetProbeAsync("", ct).ConfigureAwait(false);
        await SeedDefaultProfilesAsync(http, exceptDomain: null, ct).ConfigureAwait(false);
        if (probe.State == TheFeedProbeState.NotConfigured)
        {
            var first = TheFeedDefaults.Profiles().FirstOrDefault();
            if (first != null)
                return await SyncConfigAsync(first.BuildUri(), ct).ConfigureAwait(false);
        }
        return await GetProbeAsync("", ct).ConfigureAwait(false);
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
        var probe = await TheFeedService.Shared.SyncConfigAsync(profile.Raw, ct).ConfigureAwait(false);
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
