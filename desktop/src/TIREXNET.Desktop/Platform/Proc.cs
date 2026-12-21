using System.Diagnostics;
using System.Text;

namespace TIREXNET.Desktop.Platform;

/// <summary>Runs helper tools (gsettings, networksetup, xdg-open…) with arguments passed as a list, never through a shell.</summary>
public static class Proc
{
    public static async Task<(int Code, string Output)> RunAsync(string file, IEnumerable<string> args, int timeoutMs = 15000)
    {
        var psi = new ProcessStartInfo(file)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = new Process { StartInfo = psi };
        var sb = new StringBuilder();
        p.OutputDataReceived += (_, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
        try { p.Start(); }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return (-1, $"Could not start {Path.GetFileName(file)}: {ex.Message}");
        }
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        using var cts = new CancellationTokenSource(timeoutMs);
        try { await p.WaitForExitAsync(cts.Token).ConfigureAwait(false); }
        catch (OperationCanceledException)
        {
            try { p.Kill(true); } catch { /* ignore */ }
            return (-2, "Timed out waiting for " + Path.GetFileName(file));
        }
        p.WaitForExit();
        lock (sb) return (p.ExitCode, sb.ToString().Trim());
    }

    /// <summary>True when an executable with this name is found on PATH.</summary>
    public static bool OnPath(string name)
    {
        var path = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try { if (File.Exists(Path.Combine(dir, name))) return true; } catch { /* ignore */ }
        }
        return false;
    }

    /// <summary>Opens a URL or folder with the desktop's default handler.</summary>
    public static void OpenExternal(string target)
    {
        try
        {
            var opener = TIREXNET.Core.AppPaths.IsMac ? "open" : "xdg-open";
            var psi = new ProcessStartInfo(opener) { UseShellExecute = false, CreateNoWindow = true };
            psi.ArgumentList.Add(target);
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            TIREXNET.Core.Log.Warn("Could not open " + target + ": " + ex.Message);
        }
    }
}
