using TIREXNET.Core;
using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Desktop.Platform;

namespace TIREXNET.Desktop.Engine;

/// <summary>Owns the single active connection: state machine, traffic statistics and cleanup (desktop twin of ConnectionManager).</summary>
public sealed class ConnectionService : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IEngine? _runner;
    private CancellationTokenSource? _connectCts;
    private CancellationTokenSource? _statsCts;
    private bool _proxyTouched;

    public ConnectionState State { get; private set; } = ConnectionState.Disconnected;
    public string Message { get; private set; } = "Not connected";
    public Profile? ActiveProfile { get; private set; }
    public DateTime? ConnectedSinceUtc { get; private set; }
    public TrafficSnapshot Traffic { get; private set; } = new();
    public event Action? Changed;

    private void Set(ConnectionState state, string message)
    {
        State = state;
        Message = message;
        Log.Info($"State: {state} — {message}");
        Changed?.Invoke();
    }

    public async Task ConnectAsync(Profile profile, AppSettings settings)
    {
        if (State == ConnectionState.Connecting) return;
        if (State == ConnectionState.Connected) await DisconnectAsync().ConfigureAwait(false);
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            ActiveProfile = profile;
            Traffic = new TrafficSnapshot();
            ConnectedSinceUtc = null;
            var unsupported = XrayRunner.UnsupportedReason(profile);
            if (unsupported != null) { Set(ConnectionState.Error, unsupported); return; }
            var invalid = TIREXNET.Core.Parsing.ConfigValidator.Validate(profile);
            if (invalid.Count > 0) { Set(ConnectionState.Error, "The profile is not valid: " + invalid[0]); return; }

            Set(ConnectionState.Connecting, $"Connecting to {profile.Name}…");
            _connectCts = new CancellationTokenSource();
            IEngine runner = profile.Engine == EngineKind.TirexNetDns ? new TirexNetDnsAuxEngine() : new XrayRunner();
            _runner = runner;
            runner.Failed += msg => _ = OnFailedAsync(runner, msg);
            // Desktop builds are proxy-only: a saved Windows "VPN" mode must not reach the shared config builder.
            var s = Clone(settings);
            s.Mode = ConnectionMode.Proxy;
            try
            {
                await runner.StartAsync(profile, s, _connectCts.Token).ConfigureAwait(false);
                if (s.SetSystemProxy && profile.Engine == EngineKind.Xray)
                {
                    await DesktopSystemProxy.EnableAsync(s).ConfigureAwait(false);
                    _proxyTouched = true;
                }
            }
            catch (OperationCanceledException)
            {
                await CleanupAsync(runner).ConfigureAwait(false);
                Set(ConnectionState.Disconnected, "Connection cancelled.");
                return;
            }
            catch (Exception ex)
            {
                Log.Error("Connection failed: " + ex.Message);
                await CleanupAsync(runner).ConfigureAwait(false);
                Set(ConnectionState.Error, ex is EngineException ? ex.Message : "Connection failed: " + ex.Message);
                return;
            }
            ConnectedSinceUtc = DateTime.UtcNow;
            Set(ConnectionState.Connected, $"{profile.Name} · {profile.Badge} proxy" + (_proxyTouched ? " · system proxy on" : ""));
            StartStats(runner);
        }
        finally { _gate.Release(); }
    }

    private static AppSettings Clone(AppSettings a) =>
        System.Text.Json.JsonSerializer.Deserialize<AppSettings>(System.Text.Json.JsonSerializer.Serialize(a)) ?? new AppSettings();

    private async Task CleanupAsync(IEngine runner)
    {
        try { await runner.StopAsync().ConfigureAwait(false); } catch (Exception ex) { Log.Error("Cleanup reported: " + ex.Message); }
        if (_proxyTouched || DesktopSystemProxy.IsEnabledByUs)
        {
            await DesktopSystemProxy.RestoreAsync().ConfigureAwait(false);
            _proxyTouched = false;
        }
        _runner = null;
        ConnectedSinceUtc = null;
    }

    private async Task OnFailedAsync(IEngine runner, string message)
    {
        if (!ReferenceEquals(runner, _runner)) return;
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!ReferenceEquals(runner, _runner)) return;
            StopStats();
            await CleanupAsync(runner).ConfigureAwait(false);
            Set(ConnectionState.Error, message + " The system proxy was restored.");
        }
        finally { _gate.Release(); }
    }

    public async Task DisconnectAsync()
    {
        if (State == ConnectionState.Connecting) _connectCts?.Cancel();
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            var runner = _runner;
            if (runner == null)
            {
                if (State == ConnectionState.Error) Set(ConnectionState.Disconnected, "Not connected");
                return;
            }
            Set(ConnectionState.Disconnecting, "Disconnecting…");
            StopStats();
            await CleanupAsync(runner).ConfigureAwait(false);
            Traffic = new TrafficSnapshot();
            Set(ConnectionState.Disconnected, "Not connected");
        }
        finally { _gate.Release(); }
    }

    public void ShutdownBlocking()
    {
        try { DisconnectAsync().Wait(15000); }
        catch (Exception ex) { Log.Error("Shutdown cleanup failed: " + ex.Message); }
        try { if (DesktopSystemProxy.IsEnabledByUs) DesktopSystemProxy.RestoreAsync().Wait(10000); } catch { /* exiting */ }
    }

    private void StartStats(IEngine runner)
    {
        StopStats();
        _statsCts = new CancellationTokenSource();
        var ct = _statsCts.Token;
        _ = Task.Run(async () =>
        {
            long lastUp = 0, lastDown = 0;
            var last = DateTime.UtcNow;
            var first = true;
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(1000, ct).ConfigureAwait(false);
                    var (up, down) = await runner.QueryTotalsAsync().ConfigureAwait(false);
                    var now = DateTime.UtcNow;
                    var dt = Math.Max(0.2, (now - last).TotalSeconds);
                    if (first) { lastUp = up; lastDown = down; first = false; }
                    Traffic = new TrafficSnapshot
                    {
                        UploadBytes = up,
                        DownloadBytes = down,
                        UploadBytesPerSecond = Math.Max(0, (up - lastUp) / dt),
                        DownloadBytesPerSecond = Math.Max(0, (down - lastDown) / dt),
                    };
                    lastUp = up; lastDown = down; last = now;
                    Changed?.Invoke();
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { Log.Warn("Statistics error: " + ex.Message); }
            }
        }, ct);
    }

    private void StopStats() { _statsCts?.Cancel(); _statsCts = null; }

    public void Dispose() { StopStats(); _gate.Dispose(); }
}
