using System.Runtime.InteropServices;

namespace TIREXNET.Core;

/// <summary>
/// Linux / macOS replacement for the Windows AppPaths: same member names (the linked Core sources use them), but
/// per-user data lives in the XDG / Application Support folders and executables have no ".exe" suffix.
/// </summary>
public static class AppPaths
{
    public static bool IsMac => RuntimeInformation.IsOSPlatform(OSPlatform.OSX);
    public static bool IsLinux => RuntimeInformation.IsOSPlatform(OSPlatform.Linux);

    public static string AppDir => AppContext.BaseDirectory;
    public static string EnginesDir => Path.Combine(AppDir, "engines");

    private static string Home => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

    private static string Base(string xdgVar, string xdgFallback, string macFolder)
    {
        var over = Environment.GetEnvironmentVariable("TIREXNET_DATA_DIR");
        if (!string.IsNullOrEmpty(over)) return over;
        if (IsMac) return Path.Combine(Home, "Library", "Application Support", macFolder);
        var x = Environment.GetEnvironmentVariable(xdgVar);
        var root = string.IsNullOrEmpty(x) ? Path.Combine(Home, xdgFallback) : x;
        return Path.Combine(root, "tirexnet");
    }

    private static string Ensure(string path)
    {
        Directory.CreateDirectory(path);
        TrySetPrivate(path);
        return path;
    }

    /// <summary>The data folders hold encrypted profiles and the key: owner-only (0700) on Unix.</summary>
    public static void TrySetPrivate(string path)
    {
        try
        {
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        catch { /* best effort */ }
    }

    public static string DataDir => Ensure(Base("XDG_CONFIG_HOME", ".config", "TIREXNET"));
    public static string LogDir => Ensure(Path.Combine(Base("XDG_STATE_HOME", ".local/state", "TIREXNET"), "logs"));
    public static string RunDir => Ensure(Path.Combine(Base("XDG_STATE_HOME", ".local/state", "TIREXNET"), "run"));
    public static string MachineDir => Ensure(Path.Combine(Base("XDG_STATE_HOME", ".local/state", "TIREXNET"), "machine"));

    /// <summary>Engines shipped next to the app first, then the per-user engines folder.</summary>
    public static string UserEnginesDir => Path.Combine(Base("XDG_DATA_HOME", ".local/share", "TIREXNET"), "engines");

    public static string XrayDir
    {
        get
        {
            var bundled = Path.Combine(EnginesDir, "xray");
            if (File.Exists(Path.Combine(bundled, "xray"))) return bundled;
            var user = Path.Combine(UserEnginesDir, "xray");
            return File.Exists(Path.Combine(user, "xray")) ? user : bundled;
        }
    }

    public static string XrayExe => Path.Combine(XrayDir, "xray");

    // The remaining engines exist only on Windows / Android. The names stay so the shared parsers compile.
    public static string MasterDnsDir => Path.Combine(EnginesDir, "masterdns");
    public static string MasterDnsExe => Path.Combine(MasterDnsDir, "masterdnsvpn-client");
    public static string CottenDnsDir => Path.Combine(EnginesDir, "cottendns");
    public static string CottenDnsExe => Path.Combine(CottenDnsDir, "cottendns-client");
    public static string StormDnsDir => Path.Combine(EnginesDir, "stormdns");
    public static string StormDnsExe => Path.Combine(StormDnsDir, "stormdns-client");
}
