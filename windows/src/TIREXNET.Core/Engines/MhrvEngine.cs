using System.Net;
using System.Text;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Core.Engines;

/// <summary>Runs the bundled MasterHttpRelayVPN (Rust) client headless and, in VPN mode, tun2socks + Wintun on top of its SOCKS5 port.</summary>
public sealed class MhrvEngine : IEngine
{
    private ManagedProcess? _proc;
    private VpnTunnel? _tunnel;
    private bool _systemProxySet;
    private bool _stopping;
    private string? _configPath;

    public string Name => "MHRV";
    public event Action<string>? Failed;

    public static bool IsRuntimeAvailable => File.Exists(AppPaths.MhrvExe);

    private static string RunFolder => Path.Combine(AppPaths.DataDir, "mhrv");

    public async Task StartAsync(Profile profile, AppSettings settings, CancellationToken ct)
    {
        _stopping = false;
        if (!MhrvProfile.TryDecode(profile.Raw, out var data, out var error) || data == null) throw new EngineException(error);
        var settingProblems = ConfigValidator.ValidateSettings(settings);
        if (settingProblems.Count > 0) throw new EngineException("Settings are not valid: " + settingProblems[0]);
        if (!IsRuntimeAvailable) throw new EngineException("The MHRV runtime is missing from this installation. Reinstall TIREXNET.");

        var vpn = settings.Mode == ConnectionMode.Vpn;
        if (vpn)
        {
            if (!XrayEngine.IsVpnRuntimeAvailable) throw new EngineException("VPN mode needs tun2socks and Wintun, which are missing from this installation.");
            if (!Elevation.IsAdministrator()) throw new ElevationRequiredException("VPN mode needs administrator rights to create the network adapter and routes.");
        }
        if (!NetUtil.IsPortFree(settings.SocksPort)) throw new EngineException($"Port {settings.SocksPort} is already in use. Pick another SOCKS5 port in Settings.");
        var httpPort = settings.EnableHttpProxy && NetUtil.IsPortFree(settings.HttpPort) ? settings.HttpPort : NetUtil.FindFreePort();
        if (settings.EnableHttpProxy && httpPort != settings.HttpPort) Log.Warn($"HTTP port {settings.HttpPort} is busy; MHRV uses {httpPort} for its own HTTP listener.");

        foreach (var s in MhrvProfile.Secrets(profile.Raw)) Redactor.AddSecret(s);

        List<IPAddress> serverIps = new();
        if (vpn)
        {
            serverIps = await NetUtil.ResolveIpv4AddressesAsync(data.GoogleIp, ct).ConfigureAwait(false);
            if (serverIps.Count == 0) throw new EngineException(XrayEngine.DnsFailureMessage(new List<string> { data.GoogleIp }));
        }

        Directory.CreateDirectory(RunFolder);
        var env = new Dictionary<string, string> { ["APPDATA"] = RunFolder, ["XDG_CONFIG_HOME"] = RunFolder };
        _configPath = Path.Combine(RunFolder, "config.toml");
        try
        {
            // The client reads its settings from ./config.toml (and %APPDATA%\mhrv-rs); the file holds the access key, so it is
            // deleted again as soon as the engine stops.
            var toml = MhrvProfile.BuildToml(data, "127.0.0.1", httpPort, settings.SocksPort);
            await File.WriteAllTextAsync(_configPath, toml, new UTF8Encoding(false), ct).ConfigureAwait(false);
            var appDataCopy = Path.Combine(RunFolder, "mhrv-rs");
            Directory.CreateDirectory(appDataCopy);
            await File.WriteAllTextAsync(Path.Combine(appDataCopy, "config.toml"), toml, new UTF8Encoding(false), ct).ConfigureAwait(false);

            await EnsureCertificateAsync(env, ct).ConfigureAwait(false);

            Log.Info($"Starting MHRV ({(vpn ? "VPN" : "proxy")} mode).");
            var proc = ManagedProcess.Start("MHRV", AppPaths.MhrvExe, Array.Empty<string>(), RunFolder, null, env);
            proc.OutputLine += l => Log.Info("[mhrv] " + l);
            proc.UnexpectedExit += code => RaiseFailed($"MHRV stopped unexpectedly (exit code {code}). {proc.LastLines()}");
            _proc = proc;

            var ready = await NetUtil.WaitForPortAsync(settings.SocksPort, TimeSpan.FromSeconds(25), () => proc.IsRunning, ct).ConfigureAwait(false);
            if (!ready)
            {
                var running = proc.IsRunning;
                var detail = proc.LastLines(6);
                throw new EngineException("MHRV did not start" + (running ? " (it was still loading after 25 seconds)" : $" (it exited with code {proc.ExitCode?.ToString() ?? "?"})") +
                    (string.IsNullOrEmpty(detail) ? ". Check the deployment ID, key and Google edge address." : ": " + detail));
            }
            Log.Info($"MHRV is listening on 127.0.0.1:{settings.SocksPort} (SOCKS5).");

            if (vpn)
            {
                _tunnel = new VpnTunnel();
                _tunnel.Failed += msg => RaiseFailed(msg);
                await _tunnel.StartAsync(serverIps, settings, ct).ConfigureAwait(false);
            }
            else if (settings.SetSystemProxy)
            {
                SystemProxy.Enable(httpPort);
                _systemProxySet = true;
            }
        }
        catch
        {
            await StopAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>MHRV relays HTTPS through a local certificate authority; it must be trusted once (upstream's own <c>--install-cert</c>).</summary>
    private static async Task EnsureCertificateAsync(Dictionary<string, string> env, CancellationToken ct)
    {
        var marker = Path.Combine(RunFolder, "ca-installed.txt");
        if (File.Exists(marker)) return;
        Log.Info("Installing the MHRV certificate authority (first start only).");
        var psi = new System.Diagnostics.ProcessStartInfo(AppPaths.MhrvExe, "--install-cert")
        {
            WorkingDirectory = RunFolder,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;
        using var p = System.Diagnostics.Process.Start(psi);
        if (p == null) return;
        var outTask = p.StandardOutput.ReadToEndAsync();
        var errTask = p.StandardError.ReadToEndAsync();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(40));
        try { await p.WaitForExitAsync(cts.Token).ConfigureAwait(false); }
        catch (OperationCanceledException)
        {
            try { p.Kill(true); } catch (InvalidOperationException) { /* already gone */ }
            ct.ThrowIfCancellationRequested();
            Log.Warn("MHRV certificate installation timed out.");
            return;
        }
        var text = (await outTask.ConfigureAwait(false) + " " + await errTask.ConfigureAwait(false)).Trim();
        if (p.ExitCode == 0) await File.WriteAllTextAsync(marker, DateTime.UtcNow.ToString("O"), ct).ConfigureAwait(false);
        else Log.Warn($"MHRV certificate installation exited with {p.ExitCode}: {Redactor.Redact(text)}");
    }

    private void RaiseFailed(string message)
    {
        if (_stopping) return;
        Failed?.Invoke(message);
    }

    public async Task StopAsync()
    {
        _stopping = true;
        try
        {
            if (_tunnel != null)
            {
                await _tunnel.StopAsync().ConfigureAwait(false);
                _tunnel = null;
            }
            if (_systemProxySet)
            {
                SystemProxy.RestoreIfNeeded();
                _systemProxySet = false;
            }
        }
        finally
        {
            if (_proc != null)
            {
                await _proc.StopAsync().ConfigureAwait(false);
                _proc.Dispose();
                _proc = null;
            }
            try
            {
                if (_configPath != null && File.Exists(_configPath)) File.Delete(_configPath);
                var copy = Path.Combine(RunFolder, "mhrv-rs", "config.toml");
                if (File.Exists(copy)) File.Delete(copy);
            }
            catch (IOException) { /* still locked; removed on the next start */ }
            catch (UnauthorizedAccessException) { }
        }
    }

    public Task<(long Upload, long Download)> QueryTotalsAsync() => Task.FromResult((0L, 0L));
}
