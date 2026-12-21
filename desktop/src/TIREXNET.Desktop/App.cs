using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Desktop.Platform;
using TIREXNET.Desktop.UI;

namespace TIREXNET.Desktop;

public sealed class App : Application
{
    public static bool TrayAvailable { get; private set; }
    private static TrayIcon? _tray;
    private static NativeMenuItem? _toggle, _status, _proxyItem;
    private static MainWindow? _window;

    public override void Initialize()
    {
        Styles.Add(new FluentTheme());
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            AppState.Initialize();
            Log.Info($"TIREXNET desktop {AppState.Version} starting on {System.Runtime.InteropServices.RuntimeInformation.OSDescription}.");
            _ = Task.Run(async () =>
            {
                // A crash can leave the desktop proxy pointing at a dead port: put the previous values back.
                if (DesktopSystemProxy.IsEnabledByUs) await DesktopSystemProxy.RestoreAsync();
            });
            _window = new MainWindow();
            desktop.MainWindow = _window;
            desktop.ShutdownRequested += (_, _) => AppState.Service.ShutdownBlocking();
            CreateTray(desktop);
            if (AppState.Settings.Current.StartMinimized && TrayAvailable)
                Dispatcher.UIThread.Post(() => _window.Hide(), DispatcherPriority.Background);
        }
        base.OnFrameworkInitializationCompleted();
    }

    private void CreateTray(IClassicDesktopStyleApplicationLifetime desktop)
    {
        try
        {
            _status = new NativeMenuItem("TIREXNET — Offline") { IsEnabled = false };
            var open = new NativeMenuItem("Open TIREXNET");
            open.Click += (_, _) => _window?.ShowFromTray();
            _toggle = new NativeMenuItem("Connect");
            _toggle.Click += async (_, _) => { if (_window != null) await _window.ToggleConnectionAsync(); };
            _proxyItem = new NativeMenuItem("Set system proxy");
            _proxyItem.Click += async (_, _) =>
            {
                var s = AppState.Settings.Current;
                try
                {
                    if (DesktopSystemProxy.IsEnabledByUs) { s.SetSystemProxy = false; AppState.Settings.Save(); await DesktopSystemProxy.RestoreAsync(); }
                    else { s.SetSystemProxy = true; s.EnableHttpProxy = true; AppState.Settings.Save(); await DesktopSystemProxy.EnableAsync(s); }
                }
                catch (EngineException ex) { Notify("System proxy", ex.Message); }
                RefreshTray();
            };
            var quit = new NativeMenuItem("Quit");
            quit.Click += (_, _) =>
            {
                if (_window != null) _window.QuitRequested = true;
                desktop.Shutdown();
            };
            var menu = new NativeMenu();
            menu.Add(_status);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(open);
            menu.Add(_toggle);
            menu.Add(_proxyItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(quit);
            _tray = new TrayIcon
            {
                Icon = new WindowIcon(MainWindow.LoadLogo()),
                ToolTipText = "TIREXNET",
                Menu = menu,
                IsVisible = true,
            };
            _tray.Clicked += (_, _) => _window?.ShowFromTray();
            TrayIcon.SetIcons(this, new TrayIcons { _tray });
            TrayAvailable = true;
            if (_window != null) _window.StateChanged += RefreshTray;
            RefreshTray();
        }
        catch (Exception ex)
        {
            TrayAvailable = false;
            Log.Warn("The tray icon is not available on this desktop: " + ex.Message);
        }
    }

    private static void RefreshTray()
    {
        if (!TrayAvailable) return;
        var st = AppState.Service.State;
        var idle = st is ConnectionState.Disconnected or ConnectionState.Error;
        var text = st == ConnectionState.Connected ? "Connected" : (idle ? "Disconnected" : "Working…");
        var sel = AppState.Profiles.Selected;
        if (_status != null) _status.Header = "TIREXNET — " + text + (st == ConnectionState.Connected && sel != null ? " · " + sel.Name : "");
        if (_toggle != null) _toggle.Header = idle ? "Connect" : "Disconnect";
        if (_proxyItem != null) _proxyItem.Header = DesktopSystemProxy.IsEnabledByUs ? "Clear system proxy" : "Set system proxy";
        if (_tray != null) _tray.ToolTipText = "TIREXNET — " + text;
    }

    /// <summary>Best-effort desktop notification (the tray API has no balloons, so the OS notifier is used).</summary>
    public static void Notify(string title, string text)
    {
        try
        {
            if (AppPaths.IsMac)
            {
                var script = $"display notification \"{Escape(text)}\" with title \"{Escape(title)}\"";
                _ = Proc.RunAsync("/usr/bin/osascript", new[] { "-e", script });
            }
            else if (Proc.OnPath("notify-send"))
            {
                _ = Proc.RunAsync("notify-send", new[] { "--app-name=TIREXNET", title, text });
            }
        }
        catch { /* notifications are optional */ }
    }

    private static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", " ");
}
