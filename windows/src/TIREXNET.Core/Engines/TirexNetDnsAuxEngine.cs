using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>
/// Runs the built-in TIREXNET DNS engine (<c>tirexnet://…#tirexnet</c> configs) as a loopback
/// SOCKS5 proxy on the configured SOCKS port, exactly like the CottenDNS / MasterDNS / StormDNS
/// clients run through <see cref="DnsTunnelEngine"/> — except this engine is compiled into the
/// app (<see cref="global::TirexNet.Dns.TirexNetDnsEngine"/>), so there is no external runtime
/// to install and no child process to supervise. Proxy mode only, like the other DNS tunnels.
/// </summary>
public sealed class TirexNetDnsAuxEngine : IEngine
{
    /// <summary>DNS handshakes over slow resolvers can take a while; same order as SlipNet's default.</summary>
    internal static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(60);

    private global::TirexNet.Dns.TirexNetDnsEngine? _engine;
    private bool _stopping;
    private bool _failureReported;

    public string Name => "TIREXNET DNS";

    public event Action<string>? Failed;

    /// <summary>The engine is built in: always available, nothing to download or install.</summary>
    public static bool IsRuntimeAvailable => true;

    public async Task StartAsync(Profile profile, AppSettings settings, CancellationToken ct)
    {
        _stopping = false;
        _failureReported = false;
        if (!TirexNetDnsProfile.TryDecode(profile.Raw, out var config, out var error) || config == null)
            throw new EngineException(error);
        var settingProblems = ConfigValidator.ValidateSettings(settings);
        if (settingProblems.Count > 0)
            throw new EngineException("Settings are not valid: " + settingProblems[0]);
        if (!NetUtil.IsPortFree(settings.SocksPort))
            throw new EngineException($"Port {settings.SocksPort} is already in use. Pick another SOCKS5 port in Settings.");

        Redactor.AddSecret(profile.Raw.Trim());
        Redactor.AddSecret(config.Token);

        await StopAsync().ConfigureAwait(false);
        _stopping = false;

        var engine = new global::TirexNet.Dns.TirexNetDnsEngine(config)
        {
            OnLog = message => Log.Info("[tirexnet-dns] " + message),
        };
        _engine = engine;
        try
        {
            Log.Info($"Starting TIREXNET DNS (proxy mode, SOCKS5 127.0.0.1:{settings.SocksPort}, " +
                     $"query types: {string.Join(", ", config.QueryTypes)}).");
            // StartSocksAsync blocks on the DNS handshake and has no cancellation token of
            // its own: race it against the caller's token and the start timeout. If the
            // race is lost, Stop() closes the engine's sockets so the handshake aborts,
            // and the continuation below disposes the engine if it still comes up late,
            // so no orphan SOCKS listener is left behind.
            var start = engine.StartSocksAsync(settings.SocksPort);
            var finished = await Task.WhenAny(start, Task.Delay(StartTimeout, ct)).ConfigureAwait(false);
            if (finished != start)
            {
                _ = start.ContinueWith(t =>
                {
                    if (t.Status == TaskStatus.RanToCompletion)
                    {
                        try { engine.Dispose(); } catch { /* already stopping */ }
                    }
                }, TaskScheduler.Default);
                await StopAsync().ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
                throw new EngineException(
                    $"TIREXNET DNS did not establish its tunnel within {(int)StartTimeout.TotalSeconds} seconds. " +
                    "Check the tunnel domain and resolvers, then try again.");
            }
            await start.ConfigureAwait(false); // surface a handshake / bind failure
            if (!engine.IsConnected)
                throw new EngineException("TIREXNET DNS could not connect. Check the tunnel domain and resolvers.");
            Log.Info($"TIREXNET DNS is listening on 127.0.0.1:{settings.SocksPort} (SOCKS5).");
        }
        catch (OperationCanceledException)
        {
            await StopAsync().ConfigureAwait(false);
            throw;
        }
        catch (EngineException)
        {
            await StopAsync().ConfigureAwait(false);
            throw;
        }
        catch (Exception ex)
        {
            await StopAsync().ConfigureAwait(false);
            throw new EngineException(
                "TIREXNET DNS could not connect. Check the tunnel domain and resolvers. (" + ex.Message + ")", ex);
        }
    }

    public Task StopAsync()
    {
        _stopping = true;
        var engine = _engine;
        _engine = null;
        if (engine != null)
        {
            // Stop() joins the pump thread (up to 2 s): keep it off the caller's thread.
            return Task.Run(() =>
            {
                try { engine.Dispose(); }
                catch (Exception ex) { Log.Warn($"TIREXNET DNS cleanup: {ex.Message}"); }
            });
        }
        return Task.CompletedTask;
    }

    public Task<(long Upload, long Download)> QueryTotalsAsync()
    {
        var engine = _engine;
        if (engine == null) return Task.FromResult((0L, 0L));
        // The in-process engine has no exit event to watch like a child process does.
        // ConnectionManager polls these totals every second, so a tunnel that died on
        // its own (session dropped, re-handshake exhausted) is reported from here.
        // Reconnecting is not a failure: the engine re-handshakes with backoff.
        // Only a terminal error/stopped state is reported as Failed.
        if (!_stopping && !_failureReported && !engine.IsConnected &&
            engine.State is "error" or "stopped")
        {
            _failureReported = true;
            Failed?.Invoke("TIREXNET DNS stopped unexpectedly. The DNS tunnel session was lost." +
                (engine.LastError.Length > 0 ? " (" + engine.LastError + ")" : ""));
        }
        return Task.FromResult((engine.BytesUp, engine.BytesDown));
    }
}
