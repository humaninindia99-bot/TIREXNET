using TIREXNET.Core;
using TIREXNET.Core.Services;
using TIREXNET.Desktop.Engine;

namespace TIREXNET.Desktop;

/// <summary>Application-wide singletons (settings, encrypted stores, API client, connection service).</summary>
public static class AppState
{
    public static SettingsStore Settings { get; private set; } = null!;
    public static ProfileStore Profiles { get; private set; } = null!;
    public static SessionStore Sessions { get; private set; } = null!;
    public static ApiClient Api { get; private set; } = null!;
    public static ConnectionService Service { get; private set; } = null!;
    public static string Version { get; } = typeof(AppState).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
    public static List<string> StartupLinks { get; } = new();

    public static void Initialize()
    {
        var dir = AppPaths.DataDir;
        Settings = new SettingsStore(dir);
        Profiles = new ProfileStore(dir);
        Sessions = new SessionStore(dir);
        Api = new ApiClient();
        Service = new ConnectionService();
    }

    public static string FormatBytes(double bytes)
    {
        string[] u = { "B", "KB", "MB", "GB", "TB" };
        var i = 0;
        while (bytes >= 1024 && i < u.Length - 1) { bytes /= 1024; i++; }
        return i == 0 ? $"{bytes:0} {u[i]}" : $"{bytes:0.0} {u[i]}";
    }
}
