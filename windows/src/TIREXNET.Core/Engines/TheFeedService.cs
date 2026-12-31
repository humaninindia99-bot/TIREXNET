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
    /// This is the same /api/profiles contract the client's own import UI uses.
    /// </summary>
    public async Task SyncConfigAsync(string theFeedUri, CancellationToken ct = default)
    {
        if (!TheFeedProfile.TryDecode(theFeedUri, out var cfg, out var err) || cfg == null)
            throw new EngineException(err);
        Redactor.AddSecret(cfg.Key);
        await EnsureRunningAsync(ct).ConfigureAwait(false);
        using var http = Client(TimeSpan.FromSeconds(30));

        var existingId = await FindProfileIdAsync(http, cfg.Domain, ct).ConfigureAwait(false);
        var profile = new JsonObject
        {
            ["id"] = existingId ?? "",
            ["nickname"] = cfg.Name.Length > 0 ? cfg.Name : cfg.Domain,
            ["config"] = new JsonObject
            {
                ["domain"] = cfg.Domain,
                ["key"] = cfg.Key,
                ["serverKey"] = cfg.ServerKey,
                ["extraDomains"] = new JsonArray(cfg.ExtraDomains.Select(d => (JsonNode)JsonValue.Create(d)!).ToArray()),
                ["resolvers"] = new JsonArray(cfg.Resolvers.Select(r => (JsonNode)JsonValue.Create(r)!).ToArray()),
                ["queryMode"] = "single",
                ["rateLimit"] = 6,
            },
        };
        var action = existingId == null ? "create" : "update";
        await PostJsonAsync(http, "api/profiles",
            new JsonObject { ["action"] = action, ["profile"] = profile, ["skipCheck"] = true }, ct).ConfigureAwait(false);

        var id = existingId ?? await FindProfileIdAsync(http, cfg.Domain, ct).ConfigureAwait(false);
        if (id != null)
            await PostJsonAsync(http, "api/profiles/switch",
                new JsonObject { ["id"] = id, ["skipCheck"] = true }, ct).ConfigureAwait(false);
        Log.Info($"Telegram (TheFeed) config for {cfg.Domain} imported and activated.");
    }

    private static async Task<string?> FindProfileIdAsync(HttpClient http, string domain, CancellationToken ct)
    {
        using var resp = await http.GetAsync("api/profiles", ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode) return null;
        var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        try
        {
            if (JsonNode.Parse(text) is not JsonObject root) return null;
            if (root["profiles"] is not JsonArray profiles) return null;
            foreach (var node in profiles)
            {
                if (node is JsonObject p &&
                    string.Equals(p["config"]?["domain"]?.GetValue<string>(), domain, StringComparison.OrdinalIgnoreCase))
                    return p["id"]?.GetValue<string>();
            }
        }
        catch (JsonException) { /* a fresh client answers an empty list */ }
        return null;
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
        await TheFeedService.Shared.SyncConfigAsync(profile.Raw, ct).ConfigureAwait(false);
    }

    public Task StopAsync() => Task.CompletedTask;

    public Task<(long Upload, long Download)> QueryTotalsAsync() => Task.FromResult((0L, 0L));
}
