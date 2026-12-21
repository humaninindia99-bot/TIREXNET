using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Desktop.Engine;
using TIREXNET.Desktop.Platform;

namespace TIREXNET.Desktop.UI;

public enum PageId { Dashboard, Profiles, Account, Settings, Logs }

/// <summary>Application shell: sidebar navigation, page host and the connection plumbing. Pages live in MainWindow.*.cs.</summary>
public sealed partial class MainWindow : Window
{
    private PageId _page = PageId.Dashboard;
    private readonly Border _host = new() { Padding = new Thickness(28, 24) };
    private readonly DispatcherTimer _clock = new() { Interval = TimeSpan.FromSeconds(1) };
    public bool QuitRequested { get; set; }
    public event Action? StateChanged;

    public MainWindow()
    {
        Title = "TIREXNET";
        Width = 1120;
        Height = 720;
        MinWidth = 980;
        MinHeight = 640;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        try { Icon = new WindowIcon(LoadLogo()); } catch (Exception ex) { Log.Warn("Window icon failed: " + ex.Message); }

        AppState.Service.Changed += () => Dispatcher.UIThread.Post(OnServiceChanged);
        AppState.Profiles.Changed += () => Dispatcher.UIThread.Post(OnProfilesChanged);
        Log.LineAdded += line => Dispatcher.UIThread.Post(() => AppendLog(line));
        _clock.Tick += (_, _) => UpdateLive();
        _clock.Start();

        ApplyTheme(AppState.Settings.Current.DarkTheme, rebuild: false);
        BuildShell();
        Closing += OnClosing;
        Opened += async (_, _) => await StartupAsync();
    }

    public static Bitmap LoadLogo() => new(AssetLoader.Open(new Uri("avares://TIREXNET/Assets/tirexnet.png")));

    // ------------------------------------------------------------------ theme + shell

    public void ApplyTheme(bool dark, bool rebuild = true)
    {
        Pal.Apply(dark);
        if (Application.Current != null) Application.Current.RequestedThemeVariant = dark ? Avalonia.Styling.ThemeVariant.Dark : Avalonia.Styling.ThemeVariant.Light;
        Background = Pal.B("bg0");
        if (rebuild) BuildShell();
    }

    private void BuildShell()
    {
        if (_host.Parent is Panel oldParent) oldParent.Children.Remove(_host); // a control can have only one parent
        var root = new Grid { ColumnDefinitions = new ColumnDefinitions("232,*"), Background = Pal.B("bg0") };
        var side = BuildSidebar();
        Grid.SetColumn(side, 0);
        Grid.SetColumn(_host, 1);
        root.Children.Add(side);
        root.Children.Add(_host);
        Content = root;
        ShowPage(_page);
    }

    private Control BuildSidebar()
    {
        var col = new DockPanel { Margin = new Thickness(16, 24, 16, 16), LastChildFill = true };

        var brand = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(8, 0, 0, 26) };
        var tile = new Border
        {
            Width = 34, Height = 34, CornerRadius = new CornerRadius(4), Background = Pal.B("accent"),
            Child = Kit.Icon(Icons.Hex, 22, "onAccent", 2),
        };
        var names = new StackPanel { Margin = new Thickness(10, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
        names.Children.Add(Kit.Txt("TIREXNET", 17, true));
        names.Children.Add(Kit.Overline("secure tunnel"));
        brand.Children.Add(tile);
        brand.Children.Add(names);
        DockPanel.SetDock(brand, Dock.Top);
        col.Children.Add(brand);

        // bottom block: status + version
        var st = AppState.Service.State;
        var bottom = new StackPanel { Margin = new Thickness(8, 0, 0, 0) };
        var statusRow = new StackPanel { Orientation = Orientation.Horizontal };
        statusRow.Children.Add(new Border { Width = 10, Height = 10, CornerRadius = new CornerRadius(5), Background = Pal.B(ToneOf(st)), Margin = new Thickness(0, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center });
        statusRow.Children.Add(Kit.Txt(st switch { ConnectionState.Connected => "Connected", ConnectionState.Connecting => "Connecting…", ConnectionState.Disconnecting => "Closing…", ConnectionState.Error => "Error", _ => "Offline" }, 13, true));
        bottom.Children.Add(statusRow);
        bottom.Children.Add(new TextBlock { Text = "v" + AppState.Version, FontFamily = Pal.Mono, FontSize = 11, Foreground = Pal.B("dim"), Margin = new Thickness(0, 6, 0, 0) });
        DockPanel.SetDock(bottom, Dock.Bottom);
        col.Children.Add(bottom);

        var nav = new StackPanel { Spacing = 6 };
        nav.Children.Add(NavItem(PageId.Dashboard, "Dashboard", Icons.Home));
        nav.Children.Add(NavItem(PageId.Profiles, "Profiles", Icons.Profiles));
        nav.Children.Add(NavItem(PageId.Account, "Account", Icons.Account));
        nav.Children.Add(NavItem(PageId.Settings, "Settings", Icons.Settings));
        nav.Children.Add(NavItem(PageId.Logs, "Logs & diagnostics", Icons.Logs));
        col.Children.Add(nav);

        return new Border
        {
            Background = Pal.B("bg1"),
            BorderBrush = Pal.B("stroke"),
            BorderThickness = new Thickness(0, 0, 2, 0),
            Child = col,
        };
    }

    private Control NavItem(PageId id, string label, string icon)
    {
        var active = _page == id;
        var fg = active ? "onAccent" : "text";
        var row = new StackPanel { Orientation = Orientation.Horizontal };
        row.Children.Add(Kit.Icon(icon, 20, fg, 1.9));
        row.Children.Add(new TextBlock { Text = label, Foreground = Pal.B(fg), FontWeight = FontWeight.SemiBold, FontSize = 14, Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center });
        var b = new Border
        {
            Child = row,
            Padding = new Thickness(12, 10),
            CornerRadius = new CornerRadius(4),
            BorderThickness = new Thickness(2),
            BorderBrush = active ? Pal.B("stroke") : Brushes.Transparent,
            Background = active ? Pal.B("accent") : Brushes.Transparent,
            Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand),
            Focusable = true,
        };
        Kit.Wire(b, () => Navigate(id));
        return b;
    }

    public void Navigate(PageId id)
    {
        _page = id;
        BuildShell();
    }

    private void ShowPage(PageId id)
    {
        _pulse?.Stop();
        _pulse = null;
        ClearPageRefs();
        Control page = id switch
        {
            PageId.Profiles => BuildProfilesPage(),
            PageId.Account => BuildAccountPage(),
            PageId.Settings => BuildSettingsPage(),
            PageId.Logs => BuildLogsPage(),
            _ => BuildDashboardPage(),
        };
        _host.Child = page;
    }

    private static string ToneOf(ConnectionState st) => st switch
    {
        ConnectionState.Connected => "mint",
        ConnectionState.Connecting => "amber",
        ConnectionState.Error => "red",
        _ => "dim",
    };

    // ------------------------------------------------------------------ lifecycle

    private async Task StartupAsync()
    {
        foreach (var link in AppState.StartupLinks.ToList()) ImportText(link, null);
        AppState.StartupLinks.Clear();
        await Task.CompletedTask;
    }

    private void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        if (!QuitRequested && AppState.Settings.Current.CloseToTray && App.TrayAvailable)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        AppState.Service.ShutdownBlocking();
    }

    public void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    private void OnServiceChanged()
    {
        BuildShellKeepingPage();
        StateChanged?.Invoke();
        var st = AppState.Service.State;
        if (st == ConnectionState.Error && !IsVisible) App.Notify("Connection failed", Redactor.Redact(AppState.Service.Message));
    }

    private void OnProfilesChanged()
    {
        if (_page is PageId.Dashboard or PageId.Profiles) BuildShellKeepingPage();
    }

    /// <summary>Rebuilds the shell for the current page, except pages that hold typed input (Account, Settings) or a live log.</summary>
    private void BuildShellKeepingPage()
    {
        if (_page is PageId.Account or PageId.Settings or PageId.Logs)
        {
            // Only the sidebar status needs refreshing there.
            if (Content is Grid g && g.Children.Count > 0)
            {
                var side = BuildSidebar();
                Grid.SetColumn(side, 0);
                g.Children[0] = side;
            }
            return;
        }
        BuildShell();
    }

    // ------------------------------------------------------------------ connect / disconnect

    public async Task ToggleConnectionAsync()
    {
        var st = AppState.Service.State;
        if (st is ConnectionState.Connected or ConnectionState.Connecting) await AppState.Service.DisconnectAsync();
        else if (st != ConnectionState.Disconnecting) await ConnectSelectedAsync();
    }

    public async Task ConnectSelectedAsync()
    {
        var profile = AppState.Profiles.Selected;
        if (profile == null)
        {
            await Dialogs.Error(this, "Add or select a profile first (see the Profiles page).");
            return;
        }
        var unsupported = XrayRunner.UnsupportedReason(profile);
        if (unsupported != null) { await Dialogs.Error(this, unsupported); return; }
        if (!XrayRunner.IsRuntimeAvailable)
        {
            await Dialogs.Error(this, "The Xray runtime was not found at:\n" + AppPaths.XrayExe + "\n\nReinstall TIREXNET, or download Xray-core and place the 'xray' binary (with geoip.dat and geosite.dat) in that folder.");
            return;
        }
        AppState.Settings.Current.LastProfileId = profile.Id;
        await AppState.Service.ConnectAsync(profile, AppState.Settings.Current);
    }
}
