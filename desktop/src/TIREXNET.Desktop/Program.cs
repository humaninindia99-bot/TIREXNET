using Avalonia;
using TIREXNET.Core;

namespace TIREXNET.Desktop;

public static class Program
{
    // Held for the whole run: a second instance cannot take the lock, so two copies never fight over the proxy ports.
    private static FileStream? _instanceLock;

    [STAThread]
    public static int Main(string[] args)
    {
        try
        {
            _instanceLock = new FileStream(Path.Combine(AppPaths.RunDir, "instance.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            Console.Error.WriteLine("TIREXNET is already running.");
            return 0;
        }

        foreach (var a in args)
            if (a.Contains("://", StringComparison.Ordinal)) AppState.StartupLinks.Add(a);

        AppDomain.CurrentDomain.UnhandledException += (_, e) => Log.Error("Unhandled: " + (e.ExceptionObject as Exception)?.Message);
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect().LogToTrace();
}
