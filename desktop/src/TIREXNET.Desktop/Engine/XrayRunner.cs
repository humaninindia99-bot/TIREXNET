using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using TIREXNET.Core;
using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Desktop.Platform;

namespace TIREXNET.Desktop.Engine;

/// <summary>Runs the official Xray-core binary as a local SOCKS5 / HTTP proxy (the desktop apps use proxy mode only).</summary>
public sealed class XrayRunner : IEngine, IDisposable
{
    private Process? _proc;
    private readonly ConcurrentQueue<string> _tail = new();
    private volatile bool _stopping;
    private int _apiPort;
    private (long Up, long Down) _last;
    private DateTime _lastQuery = DateTime.MinValue;

    public string Name => "Xray";

    public event Action<string>? Failed;

    public static bool IsRuntimeAvailable => File.Exists(AppPaths.XrayExe);

    private static string PidFile => Path.Combine(AppPaths.RunDir, "xray.pid");

    /// <summary>Why this profile cannot run here, or null when it can.</summary>
    public static string? UnsupportedReason(Profile p)
    {
        if (p.Engine == EngineKind.TirexNetDns) return null; // built-in engine, proxy mode
        if (p.Engine != EngineKind.Xray || p.Protocol == SniSpoofProfile.ProtocolName)
        {
            var name = p.Engine == EngineKind.Xray ? "Patterniha" : p.Badge;
            return $"{name} profiles run only in the Android and Windows apps. The Linux and macOS apps connect VLESS, VMess, Trojan, Shadowsocks, Xray JSON and TIREXNET DNS profiles.";
        }
        return null;
    }

    public async Task StartAsync(Profile profile, AppSettings settings, CancellationToken ct)
    {
        _stopping = false;
        var unsupported = UnsupportedReason(profile);
        if (unsupported != null) throw new EngineException(unsupported);
        var problems = ConfigValidator.Validate(profile);
        if (problems.Count > 0) throw new EngineException("The profile is not valid: " + problems[0]);
        var plaintext = ConfigValidator.PlaintextRejectedByXray(profile);
        if (plaintext != null) throw new EngineException(plaintext);
        var settingProblems = ConfigValidator.ValidateSettings(settings);
        if (settingProblems.Count > 0) throw new EngineException("Settings are not valid: " + settingProblems[0]);
        if (!IsRuntimeAvailable)
            throw new EngineException("The Xray runtime was not found (" + AppPaths.XrayExe + "). Reinstall TIREXNET or place the xray binary in that folder.");
        if (!NetUtil.IsPortFree(settings.SocksPort)) throw new EngineException($"Port {settings.SocksPort} is already in use. Pick another SOCKS5 port in Settings.");
        if (settings.EnableHttpProxy && !NetUtil.IsPortFree(settings.HttpPort)) throw new EngineException($"Port {settings.HttpPort} is already in use. Pick another HTTP port in Settings.");

        KillStaleProcess();
        foreach (var s in ProfileParser.CollectSecrets(profile)) Redactor.AddSecret(s);
        _apiPort = NetUtil.FindFreePort();
        var json = XrayConfigBuilder.Build(profile, settings, _apiPort, null);

        EnsureExecutable(AppPaths.XrayExe);
        var psi = new ProcessStartInfo(AppPaths.XrayExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            WorkingDirectory = AppPaths.XrayDir,
        };
        psi.ArgumentList.Add("run");
        psi.ArgumentList.Add("-config");
        psi.ArgumentList.Add("stdin:");
        psi.Environment["XRAY_LOCATION_ASSET"] = AppPaths.XrayDir;

        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        proc.OutputDataReceived += (_, e) => OnLine(e.Data);
        proc.ErrorDataReceived += (_, e) => OnLine(e.Data);
        proc.Exited += (_, _) =>
        {
            if (_stopping) return;
            int code; try { code = proc.ExitCode; } catch { code = -1; }
            Failed?.Invoke($"Xray stopped unexpectedly (exit code {code}). {Tail(4)}");
        };
        try { proc.Start(); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            throw new EngineException("Xray could not be started: " + ex.Message);
        }
        _proc = proc;
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        try
        {
            // The configuration goes over stdin so it never exists as a file on disk.
            await proc.StandardInput.WriteAsync(json).ConfigureAwait(false);
            proc.StandardInput.Close();
            File.WriteAllText(PidFile, proc.Id.ToString());
        }
        catch (IOException) { /* the exit handler reports the real reason */ }

        var ready = await NetUtil.WaitForPortAsync(settings.SocksPort, TimeSpan.FromSeconds(20), () => IsRunning, ct).ConfigureAwait(false);
        if (!ready)
        {
            var detail = Tail(6);
            var running = IsRunning;
            await StopAsync().ConfigureAwait(false);
            throw new EngineException("Xray did not start" + (running ? " (it was still loading after 20 seconds)" : "") + (detail.Length == 0 ? "." : ": " + detail));
        }
        Log.Info($"Xray is listening on 127.0.0.1:{settings.SocksPort}" + (settings.EnableHttpProxy ? $" (SOCKS5) and 127.0.0.1:{settings.HttpPort} (HTTP)." : " (SOCKS5)."));
    }

    private void OnLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line)) return;
        var safe = Redactor.Redact(line);
        _tail.Enqueue(safe);
        while (_tail.Count > 30) _tail.TryDequeue(out _);
        Log.Info("[xray] " + safe);
    }

    private string Tail(int n) => string.Join(" | ", _tail.Reverse().Take(n).Reverse());

    public bool IsRunning
    {
        get { try { return _proc != null && !_proc.HasExited; } catch (InvalidOperationException) { return false; } }
    }

    public async Task StopAsync()
    {
        _stopping = true;
        var p = _proc;
        _proc = null;
        if (p == null) return;
        try
        {
            if (!p.HasExited)
            {
                try { p.Kill(true); } catch (InvalidOperationException) { /* already gone */ }
                using var cts = new CancellationTokenSource(4000);
                try { await p.WaitForExitAsync(cts.Token).ConfigureAwait(false); } catch (OperationCanceledException) { /* give up waiting */ }
            }
        }
        catch (InvalidOperationException) { /* already gone */ }
        finally
        {
            p.Dispose();
            try { File.Delete(PidFile); } catch { /* ignore */ }
        }
    }

    /// <summary>A previous run that was killed leaves its Xray behind: stop it only if it is really our binary.</summary>
    private static void KillStaleProcess()
    {
        try
        {
            if (!File.Exists(PidFile)) return;
            if (int.TryParse(File.ReadAllText(PidFile).Trim(), out var pid))
            {
                using var p = Process.GetProcessById(pid);
                if (string.Equals(p.ProcessName, "xray", StringComparison.OrdinalIgnoreCase))
                {
                    p.Kill(true);
                    p.WaitForExit(3000);
                    Log.Info($"Stopped a leftover Xray (pid {pid}).");
                }
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or System.ComponentModel.Win32Exception) { /* not running */ }
        try { File.Delete(PidFile); } catch { /* ignore */ }
    }

    private static void EnsureExecutable(string path)
    {
        try
        {
            if (OperatingSystem.IsWindows()) return;
            var mode = File.GetUnixFileMode(path);
            var want = mode | UnixFileMode.UserExecute;
            if (want != mode) File.SetUnixFileMode(path, want);
        }
        catch { /* the start attempt reports the real problem */ }
    }

    public async Task<(long Upload, long Download)> QueryTotalsAsync()
    {
        if (!IsRunning || _apiPort == 0) return _last;
        if ((DateTime.UtcNow - _lastQuery).TotalMilliseconds < 1800) return _last;
        _lastQuery = DateTime.UtcNow;
        var (code, output) = await Proc.RunAsync(AppPaths.XrayExe, new[] { "api", "statsquery", $"--server=127.0.0.1:{_apiPort}", "-pattern", "outbound>>>" }, 4000).ConfigureAwait(false);
        if (code != 0) return _last;
        _last = ParseStats(output);
        return _last;
    }

    /// <summary>Sums uplink/downlink of every outbound except the internal ones. Accepts string or numeric values.</summary>
    public static (long Up, long Down) ParseStats(string json)
    {
        long up = 0, down = 0;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("stat", out var stats) || stats.ValueKind != JsonValueKind.Array) return (0, 0);
            foreach (var s in stats.EnumerateArray())
            {
                var name = s.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                if (!name.StartsWith("outbound>>>", StringComparison.Ordinal)) continue;
                var parts = name.Split(">>>");
                if (parts.Length < 4) continue;
                if (parts[1] is "api" or "block" or "blackhole") continue;
                long value = 0;
                if (s.TryGetProperty("value", out var v))
                {
                    if (v.ValueKind == JsonValueKind.Number) value = v.GetInt64();
                    else if (v.ValueKind == JsonValueKind.String) long.TryParse(v.GetString(), out value);
                }
                if (parts[3] == "uplink") up += value;
                else if (parts[3] == "downlink") down += value;
            }
        }
        catch (JsonException) { return (0, 0); }
        return (up, down);
    }

    public void Dispose()
    {
        try { StopAsync().Wait(5000); } catch { /* shutting down */ }
    }
}
