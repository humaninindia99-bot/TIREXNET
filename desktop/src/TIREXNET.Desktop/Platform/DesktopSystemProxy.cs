using System.Text.Json;
using TIREXNET.Core;
using TIREXNET.Core.Models;

namespace TIREXNET.Desktop.Platform;

/// <summary>
/// "Set / Clear system proxy" for Linux (GNOME via gsettings, KDE via kwriteconfig) and macOS (networksetup), the same idea
/// as v2rayN on Windows: point the desktop at the local proxy and always restore what was there before. The previous values
/// are written to a backup file first, so a crash never leaves the proxy pointing at a dead port.
/// </summary>
public static class DesktopSystemProxy
{
    private sealed class Backup
    {
        public string Kind { get; set; } = "";
        public Dictionary<string, string> Values { get; set; } = new();
        /// <summary>macOS: per network service, three "enabled|server|port" entries (web, secure web, socks).</summary>
        public Dictionary<string, string[]> Services { get; set; } = new();
    }

    private static string BackupPath => Path.Combine(AppPaths.DataDir, "proxy-backup.json");

    /// <summary>True while the desktop still points at TIREXNET (the backup file exists until it is restored).</summary>
    public static bool IsEnabledByUs => File.Exists(BackupPath);

    public static string Describe()
    {
        if (AppPaths.IsMac) return "macOS network services (networksetup)";
        return IsKde() ? "KDE Plasma (kioslaverc)" : (Proc.OnPath("gsettings") ? "GNOME / GTK desktop (gsettings)" : "no supported desktop proxy tool found");
    }

    private static bool IsKde() =>
        (Environment.GetEnvironmentVariable("XDG_CURRENT_DESKTOP") ?? "").Contains("KDE", StringComparison.OrdinalIgnoreCase);

    // ------------------------------------------------------------------ parsing helpers (unit tested)

    /// <summary>`networksetup -listallnetworkservices`: the first line is a notice, a leading '*' marks a disabled service.</summary>
    public static List<string> ParseServices(string output)
    {
        var list = new List<string>();
        var first = true;
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.TrimEnd('\r').Trim();
            if (first) { first = false; if (line.StartsWith("An asterisk", StringComparison.OrdinalIgnoreCase)) continue; }
            if (line.Length == 0 || line.StartsWith('*')) continue;
            list.Add(line);
        }
        return list;
    }

    /// <summary>`networksetup -getwebproxy svc` prints "Enabled: Yes / Server: x / Port: n / ..." → "enabled|server|port".</summary>
    public static string ParseGetProxy(string output)
    {
        var enabled = "0"; var server = ""; var port = "0";
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            var i = line.IndexOf(':');
            if (i < 0) continue;
            var key = line[..i].Trim();
            var val = line[(i + 1)..].Trim();
            if (key.Equals("Enabled", StringComparison.OrdinalIgnoreCase)) enabled = val.Equals("Yes", StringComparison.OrdinalIgnoreCase) || val == "1" ? "1" : "0";
            else if (key.Equals("Server", StringComparison.OrdinalIgnoreCase)) server = val;
            else if (key.Equals("Port", StringComparison.OrdinalIgnoreCase)) port = val;
        }
        return $"{enabled}|{server}|{port}";
    }

    // ------------------------------------------------------------------ enable / restore

    public static async Task EnableAsync(AppSettings s)
    {
        if (IsEnabledByUs) await RestoreAsync().ConfigureAwait(false); // never stack on top of our own earlier change
        if (AppPaths.IsMac) await EnableMacAsync(s).ConfigureAwait(false);
        else if (IsKde()) await EnableKdeAsync(s).ConfigureAwait(false);
        else await EnableGnomeAsync(s).ConfigureAwait(false);
        Log.Info("System proxy set to the local proxy (" + Describe() + ").");
    }

    public static async Task RestoreAsync()
    {
        try
        {
            if (!File.Exists(BackupPath)) return;
            var b = JsonSerializer.Deserialize<Backup>(File.ReadAllText(BackupPath)) ?? new Backup();
            switch (b.Kind)
            {
                case "gnome": await RestoreGnomeAsync(b).ConfigureAwait(false); break;
                case "kde": await RestoreKdeAsync(b).ConfigureAwait(false); break;
                case "mac": await RestoreMacAsync(b).ConfigureAwait(false); break;
            }
            File.Delete(BackupPath);
            Log.Info("System proxy restored.");
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            Log.Warn("Could not restore the system proxy: " + ex.Message);
        }
    }

    private static void SaveBackup(Backup b) => File.WriteAllText(BackupPath, JsonSerializer.Serialize(b));

    // ---- GNOME
    private static readonly (string Schema, string Key)[] GnomeKeys =
    {
        ("org.gnome.system.proxy", "mode"),
        ("org.gnome.system.proxy.http", "host"), ("org.gnome.system.proxy.http", "port"),
        ("org.gnome.system.proxy.https", "host"), ("org.gnome.system.proxy.https", "port"),
        ("org.gnome.system.proxy.socks", "host"), ("org.gnome.system.proxy.socks", "port"),
    };

    private static async Task EnableGnomeAsync(AppSettings s)
    {
        if (!Proc.OnPath("gsettings")) throw new EngineException("gsettings was not found, so the system proxy cannot be set on this desktop. Use the local proxy addresses shown on the Dashboard in your applications.");
        var b = new Backup { Kind = "gnome" };
        foreach (var (schema, key) in GnomeKeys)
        {
            var (code, outp) = await Proc.RunAsync("gsettings", new[] { "get", schema, key }).ConfigureAwait(false);
            if (code != 0) throw new EngineException("The GNOME proxy settings are not accessible: " + outp);
            b.Values[schema + " " + key] = outp.Trim();
        }
        SaveBackup(b);
        var http = s.EnableHttpProxy ? s.HttpPort : s.SocksPort;
        await Set("org.gnome.system.proxy.http", "host", "'127.0.0.1'").ConfigureAwait(false);
        await Set("org.gnome.system.proxy.http", "port", http.ToString()).ConfigureAwait(false);
        await Set("org.gnome.system.proxy.https", "host", "'127.0.0.1'").ConfigureAwait(false);
        await Set("org.gnome.system.proxy.https", "port", http.ToString()).ConfigureAwait(false);
        await Set("org.gnome.system.proxy.socks", "host", "'127.0.0.1'").ConfigureAwait(false);
        await Set("org.gnome.system.proxy.socks", "port", s.SocksPort.ToString()).ConfigureAwait(false);
        await Set("org.gnome.system.proxy", "mode", "'manual'").ConfigureAwait(false);
    }

    private static async Task Set(string schema, string key, string value)
    {
        var (code, outp) = await Proc.RunAsync("gsettings", new[] { "set", schema, key, value }).ConfigureAwait(false);
        if (code != 0) throw new EngineException($"Could not change {schema} {key}: {outp}");
    }

    private static async Task RestoreGnomeAsync(Backup b)
    {
        // The mode goes first: the previous (usually 'none') mode takes effect at once, then the old host/port values return.
        if (b.Values.TryGetValue("org.gnome.system.proxy mode", out var mode)) await Safe(() => Set("org.gnome.system.proxy", "mode", mode)).ConfigureAwait(false);
        foreach (var (schema, key) in GnomeKeys.Skip(1))
            if (b.Values.TryGetValue(schema + " " + key, out var v)) await Safe(() => Set(schema, key, v)).ConfigureAwait(false);
    }

    // ---- KDE
    private static string? KdeTool(bool write) =>
        new[] { write ? "kwriteconfig6" : "kreadconfig6", write ? "kwriteconfig5" : "kreadconfig5" }.FirstOrDefault(Proc.OnPath);

    private static async Task EnableKdeAsync(AppSettings s)
    {
        var w = KdeTool(true); var r = KdeTool(false);
        if (w == null || r == null) throw new EngineException("kwriteconfig was not found, so the system proxy cannot be set on this KDE desktop.");
        var b = new Backup { Kind = "kde" };
        foreach (var key in new[] { "ProxyType", "httpProxy", "httpsProxy", "socksProxy" })
        {
            var (_, outp) = await Proc.RunAsync(r, new[] { "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key }).ConfigureAwait(false);
            b.Values[key] = outp.Trim();
        }
        SaveBackup(b);
        var http = s.EnableHttpProxy ? s.HttpPort : s.SocksPort;
        await KdeWrite(w, "httpProxy", $"http://127.0.0.1:{http}").ConfigureAwait(false);
        await KdeWrite(w, "httpsProxy", $"http://127.0.0.1:{http}").ConfigureAwait(false);
        await KdeWrite(w, "socksProxy", $"socks://127.0.0.1:{s.SocksPort}").ConfigureAwait(false);
        await KdeWrite(w, "ProxyType", "1").ConfigureAwait(false);
        await KdeNotifyAsync().ConfigureAwait(false);
    }

    private static async Task KdeWrite(string tool, string key, string value)
    {
        var (code, outp) = await Proc.RunAsync(tool, new[] { "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key, value }).ConfigureAwait(false);
        if (code != 0) throw new EngineException("Could not change the KDE proxy settings: " + outp);
    }

    private static Task KdeNotifyAsync() =>
        Proc.RunAsync("dbus-send", new[] { "--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:" });

    private static async Task RestoreKdeAsync(Backup b)
    {
        var w = KdeTool(true);
        if (w == null) return;
        foreach (var key in new[] { "httpProxy", "httpsProxy", "socksProxy", "ProxyType" })
            if (b.Values.TryGetValue(key, out var v)) await Safe(() => KdeWrite(w, key, key == "ProxyType" && v.Length == 0 ? "0" : v)).ConfigureAwait(false);
        await KdeNotifyAsync().ConfigureAwait(false);
    }

    // ---- macOS
    private const string Ns = "/usr/sbin/networksetup";

    private static async Task EnableMacAsync(AppSettings s)
    {
        var (code, list) = await Proc.RunAsync(Ns, new[] { "-listallnetworkservices" }).ConfigureAwait(false);
        if (code != 0) throw new EngineException("macOS network services are not accessible: " + list);
        var services = ParseServices(list);
        if (services.Count == 0) throw new EngineException("No active macOS network service was found.");
        var b = new Backup { Kind = "mac" };
        foreach (var svc in services)
        {
            var entry = new string[3];
            var verbs = new[] { "-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy" };
            for (var i = 0; i < 3; i++)
            {
                var (_, outp) = await Proc.RunAsync(Ns, new[] { verbs[i], svc }).ConfigureAwait(false);
                entry[i] = ParseGetProxy(outp);
            }
            b.Services[svc] = entry;
        }
        SaveBackup(b);
        var http = s.EnableHttpProxy ? s.HttpPort : s.SocksPort;
        foreach (var svc in services)
        {
            await MacRun("-setwebproxy", svc, "127.0.0.1", http.ToString()).ConfigureAwait(false);
            await MacRun("-setsecurewebproxy", svc, "127.0.0.1", http.ToString()).ConfigureAwait(false);
            await MacRun("-setsocksfirewallproxy", svc, "127.0.0.1", s.SocksPort.ToString()).ConfigureAwait(false);
        }
    }

    private static async Task MacRun(params string[] args)
    {
        var (code, outp) = await Proc.RunAsync(Ns, args).ConfigureAwait(false);
        if (code != 0) throw new EngineException("networksetup failed: " + outp);
    }

    private static async Task RestoreMacAsync(Backup b)
    {
        var setVerbs = new[] { "-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy" };
        var stateVerbs = new[] { "-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate" };
        foreach (var (svc, entries) in b.Services)
        {
            for (var i = 0; i < 3 && i < entries.Length; i++)
            {
                var parts = entries[i].Split('|');
                var wasOn = parts.Length > 0 && parts[0] == "1";
                var server = parts.Length > 1 ? parts[1] : "";
                var port = parts.Length > 2 ? parts[2] : "0";
                var idx = i;
                if (server.Length > 0 && port != "0")
                    await Safe(() => MacRun(setVerbs[idx], svc, server, port)).ConfigureAwait(false);
                await Safe(() => MacRun(stateVerbs[idx], svc, wasOn ? "on" : "off")).ConfigureAwait(false);
            }
        }
    }

    private static async Task Safe(Func<Task> action)
    {
        try { await action().ConfigureAwait(false); }
        catch (EngineException ex) { Log.Warn(ex.Message); }
    }
}
