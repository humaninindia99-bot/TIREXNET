using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Desktop.Platform;

namespace TIREXNET.Desktop.UI;

public sealed partial class MainWindow
{
    private TextBlock? _timerText, _downText, _upText, _totalText, _sessionText;
    private Border? _halo;
    private DispatcherTimer? _pulse;
    private string _hint = "";

    private void ClearPageRefs()
    {
        _timerText = _downText = _upText = _totalText = _sessionText = null;
        _halo = null;
        _logBox = null;
    }

    private static string Fmt(TimeSpan d) => $"{(int)d.TotalHours:00}:{d.Minutes:00}:{d.Seconds:00}";

    private void UpdateLive()
    {
        var m = AppState.Service;
        var connected = m.State == ConnectionState.Connected && m.ConnectedSinceUtc.HasValue;
        var dur = connected ? Fmt(DateTime.UtcNow - m.ConnectedSinceUtc!.Value) : "00:00:00";
        if (_timerText != null) _timerText.Text = dur;
        if (_sessionText != null) _sessionText.Text = dur;
        if (_downText != null) _downText.Text = connected ? AppState.FormatBytes(m.Traffic.DownloadBytesPerSecond) + "/s" : "0 B/s";
        if (_upText != null) _upText.Text = connected ? AppState.FormatBytes(m.Traffic.UploadBytesPerSecond) + "/s" : "0 B/s";
        if (_totalText != null) _totalText.Text = connected ? $"{AppState.FormatBytes(m.Traffic.DownloadBytes)} / {AppState.FormatBytes(m.Traffic.UploadBytes)}" : "0 B / 0 B";
    }

    private Control BuildDashboardPage()
    {
        var grid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("*,340"),
            RowDefinitions = new RowDefinitions("*,Auto"),
        };
        var hero = BuildHero();
        var right = BuildServerColumn();
        var stats = BuildStatTiles();
        Grid.SetColumn(hero, 0); Grid.SetRow(hero, 0);
        Grid.SetColumn(right, 1); Grid.SetRow(right, 0);
        Grid.SetColumnSpan(stats, 2); Grid.SetRow(stats, 1);
        right.Margin = new Thickness(16, 0, 0, 0);
        stats.Margin = new Thickness(0, 16, 0, 0);
        grid.Children.Add(hero);
        grid.Children.Add(right);
        grid.Children.Add(stats);
        UpdateLive();
        return grid;
    }

    private (string Headline, string Label, string Chip, string Tone, string Detail) StateText()
    {
        var m = AppState.Service;
        var sel = AppState.Profiles.Selected;
        return m.State switch
        {
            ConnectionState.Connected => ("Connection secured", "DISCONNECT", "SECURE", "mint",
                string.IsNullOrWhiteSpace(m.Message) ? $"Connected through {sel?.Name ?? "your server"}." : m.Message),
            ConnectionState.Connecting => ("Connecting…", "CANCEL", "CONNECTING", "amber",
                string.IsNullOrWhiteSpace(m.Message) ? "Establishing a secure tunnel…" : m.Message),
            ConnectionState.Disconnecting => ("Closing connection…", "PLEASE WAIT", "CLOSING", "dim",
                string.IsNullOrWhiteSpace(m.Message) ? "Restoring your network settings…" : m.Message),
            ConnectionState.Error => ("Connection failed", "RETRY", "ERROR", "red",
                string.IsNullOrWhiteSpace(m.Message) ? "The connection could not be established." : m.Message),
            _ => ("Start your connection", "CONNECT", "OFFLINE", "dim",
                sel == null ? "Add or select a server to begin." : $"Press the orb to connect through {sel.Name}."),
        };
    }

    private Control BuildHero()
    {
        var st = AppState.Service.State;
        var (headline, label, chip, tone, detail) = StateText();
        var s = AppState.Settings.Current;
        var body = new StackPanel { HorizontalAlignment = HorizontalAlignment.Stretch };

        var top = new DockPanel();
        var chipEl = Kit.Chip(chip, tone);
        DockPanel.SetDock(chipEl, Dock.Left);
        top.Children.Add(chipEl);
        _timerText = new TextBlock { Text = "00:00:00", FontFamily = Pal.Mono, FontSize = 14, FontWeight = FontWeight.Bold, Foreground = Pal.B("muted"), HorizontalAlignment = HorizontalAlignment.Right, IsVisible = st == ConnectionState.Connected };
        top.Children.Add(_timerText);
        body.Children.Add(top);

        var orb = BuildOrb(st);
        orb.HorizontalAlignment = HorizontalAlignment.Center;
        orb.Margin = new Thickness(0, 14, 0, 8);
        body.Children.Add(orb);

        body.Children.Add(new TextBlock { Text = headline, FontSize = 24, FontWeight = FontWeight.Bold, Foreground = Pal.B("text"), HorizontalAlignment = HorizontalAlignment.Center });
        var shown = detail.Length > 260 ? detail[..260].TrimEnd() + "…" : detail;
        var d = Kit.Txt(shown, 13, false, st == ConnectionState.Error ? "red" : "muted", true);
        d.TextAlignment = TextAlignment.Center;
        d.HorizontalAlignment = HorizontalAlignment.Center;
        d.MaxWidth = 460;
        d.Margin = new Thickness(0, 6, 0, 14);
        body.Children.Add(d);
        body.Children.Add(new TextBlock { Text = label, FontFamily = Pal.Mono, FontSize = 12, FontWeight = FontWeight.Bold, Foreground = Pal.B("dim"), HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 0, 0, 16) });

        // SYSTEM PROXY card (v2rayN style: Set / Clear)
        var on = DesktopSystemProxy.IsEnabledByUs;
        var sp = new StackPanel();
        var head = new DockPanel();
        var stateTxt = new TextBlock
        {
            Text = on ? "ON · 127.0.0.1:" + s.HttpPort : (s.SetSystemProxy ? "AUTO (on connect)" : "OFF"),
            FontFamily = Pal.Mono, FontSize = 12, FontWeight = FontWeight.Bold,
            Foreground = Pal.B(on ? "mint" : "dim"), HorizontalAlignment = HorizontalAlignment.Right,
        };
        var title = Kit.Overline("System proxy");
        DockPanel.SetDock(title, Dock.Left);
        head.Children.Add(title);
        head.Children.Add(stateTxt);
        sp.Children.Add(head);
        var btns = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
        btns.Children.Add(Kit.Btn("Set system proxy", async () => await SetSystemProxyAsync(), BtnKind.Primary, true));
        btns.Children.Add(Kit.Btn("Clear system proxy", async () => await ClearSystemProxyAsync(), BtnKind.Ghost, true));
        sp.Children.Add(btns);
        var hint = string.IsNullOrEmpty(_hint)
            ? $"Local proxy: SOCKS5 127.0.0.1:{s.SocksPort}, HTTP 127.0.0.1:{s.HttpPort}. Applies to {DesktopSystemProxy.Describe()}; terminal tools need their own proxy variables."
            : _hint;
        sp.Children.Add(Kit.Txt(hint, 12, false, "muted", true));
        body.Children.Add(new Border
        {
            Background = Pal.B("bg2"), BorderBrush = Pal.B("stroke"), BorderThickness = new Thickness(2),
            CornerRadius = new CornerRadius(6), Padding = new Thickness(14), Child = sp,
        });

        return Kit.Card(new ScrollViewer { VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto, Content = body }, 20);
    }

    private Control BuildOrb(ConnectionState st)
    {
        var (fill, rim, glyph, halo, haloAlpha) = st switch
        {
            ConnectionState.Connected => ("accent", "stroke", "onAccent", "accent", (byte)0x40),
            ConnectionState.Connecting => ("bg1", "amber", "amber", "amber", (byte)0x30),
            ConnectionState.Disconnecting => ("bg1", "dim", "dim", "dim", (byte)0x24),
            ConnectionState.Error => ("bg1", "red", "red", "red", (byte)0x30),
            _ => ("bg1", "stroke", "text", "text", (byte)0x00),
        };
        _halo = new Border { Width = 216, Height = 216, CornerRadius = new CornerRadius(108), Background = Pal.Tint(halo, haloAlpha) };
        var disc = new Border
        {
            Width = 176, Height = 176, CornerRadius = new CornerRadius(88),
            Background = Pal.B(fill), BorderBrush = Pal.B(rim), BorderThickness = new Thickness(4),
            Child = Kit.Icon(Icons.Power, 72, glyph, 2.2),
            Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand),
            Focusable = true,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        if (disc.Child is Control ic) { ic.HorizontalAlignment = HorizontalAlignment.Center; ic.VerticalAlignment = VerticalAlignment.Center; }
        Kit.Wire(disc, async () => { if (st != ConnectionState.Disconnecting) await ToggleConnectionAsync(); });
        var g = new Grid { Width = 216, Height = 216 };
        g.Children.Add(_halo);
        g.Children.Add(disc);
        if (st == ConnectionState.Connecting)
        {
            var up = false;
            _pulse = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(650) };
            var halo2 = _halo;
            _pulse.Tick += (_, _) => { up = !up; halo2.Opacity = up ? 1 : 0.25; };
            _pulse.Start();
        }
        return g;
    }

    private Control BuildServerColumn()
    {
        var sel = AppState.Profiles.Selected;
        var col = new Grid { RowDefinitions = new RowDefinitions("Auto,*") };

        var one = new StackPanel();
        one.Children.Add(Kit.Overline("Selected server"));
        var row = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 10, 0, 0) };
        row.Children.Add(Badge(sel?.ProtocolCode ?? "—", true));
        var t = new StackPanel { Margin = new Thickness(12, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center };
        t.Children.Add(Kit.Txt(sel?.Name ?? "No profile selected", 16, true));
        t.Children.Add(Kit.Txt(sel == null ? "Add one on the Profiles page." : sel.Summary, 12, false, "muted", true));
        row.Children.Add(t);
        one.Children.Add(row);
        var selCard = Kit.Card(one, 16);
        selCard.Margin = new Thickness(0, 0, 0, 14);
        Grid.SetRow(selCard, 0);
        col.Children.Add(selCard);

        var list = new StackPanel { Spacing = 8 };
        var all = SortedProfiles();
        var idle = AppState.Service.State is ConnectionState.Disconnected or ConnectionState.Error;
        foreach (var p in all) list.Children.Add(ProfileRow(p, sel?.Id == p.Id, idle, () => { AppState.Profiles.SelectedId = p.Id; }));
        if (all.Count == 0) list.Children.Add(Kit.Txt("No servers yet. Open Profiles to paste a link, import a file, or sign in on the Account page.", 13, false, "muted", true));
        var inner = new Grid { RowDefinitions = new RowDefinitions("Auto,*") };
        inner.Children.Add(Kit.Overline("Servers"));
        var sv = new ScrollViewer { VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto, Content = list, Margin = new Thickness(0, 10, 0, 0) };
        Grid.SetRow(sv, 1);
        inner.Children.Add(sv);
        var listCard = Kit.Card(inner, 16);
        Grid.SetRow(listCard, 1);
        col.Children.Add(listCard);
        return col;
    }

    private List<Profile> SortedProfiles()
    {
        var all = AppState.Profiles.All().ToList();
        if (AppState.Settings.Current.SortByPing) all = all.OrderBy(x => x.PingMs > 0 ? x.PingMs : int.MaxValue).ToList();
        return all;
    }

    private static Control Badge(string code, bool accent)
    {
        return new Border
        {
            Width = 40, Height = 40, CornerRadius = new CornerRadius(20),
            Background = Pal.B(accent ? "accent" : "bg2"),
            BorderBrush = Pal.B("stroke"), BorderThickness = new Thickness(2),
            Child = new TextBlock { Text = code, FontFamily = Pal.Mono, FontWeight = FontWeight.Bold, FontSize = 12, Foreground = Pal.B(accent ? "onAccent" : "text"), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center },
        };
    }

    private static string PingTone(Profile p) => p.PingMs switch
    {
        > 0 and < 250 => "mint",
        > 0 and < 700 => "amber",
        > 0 => "red",
        -2 or -3 => "red",
        _ => "dim",
    };

    private Control ProfileRow(Profile p, bool selected, bool enabled, Action onSelect)
    {
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto") };
        var badge = Badge(p.ProtocolCode, selected);
        grid.Children.Add(badge);
        var text = new StackPanel { Margin = new Thickness(12, 0, 8, 0), VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(Kit.Txt(p.Name, 14, true));
        text.Children.Add(Kit.Txt($"{p.Badge} · {p.DisplayEndpoint}", 11, false, "muted"));
        Grid.SetColumn(text, 1);
        grid.Children.Add(text);
        var ping = new Border
        {
            Padding = new Thickness(8, 3), CornerRadius = new CornerRadius(4), BorderThickness = new Thickness(2),
            BorderBrush = Pal.Tint(PingTone(p), 0x96), Background = Pal.Tint(PingTone(p), 0x22),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new TextBlock { Text = p.PingText, FontFamily = Pal.Mono, FontSize = 11, FontWeight = FontWeight.Bold, Foreground = Pal.B(PingTone(p)) },
        };
        Grid.SetColumn(ping, 2);
        grid.Children.Add(ping);
        var card = new Border
        {
            Child = grid, Padding = new Thickness(10), CornerRadius = new CornerRadius(6), BorderThickness = new Thickness(2),
            BorderBrush = Pal.B(selected ? "accent" : "stroke"),
            Background = Pal.B(selected ? "bg2" : "bg1"),
            Opacity = enabled ? 1 : 0.6,
            Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Hand),
        };
        if (enabled) Kit.Wire(card, onSelect);
        return card;
    }

    private Control BuildStatTiles()
    {
        var g = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*,*,*") };
        Control Tile(int col, string label, string initial, out TextBlock value)
        {
            var v = new TextBlock { Text = initial, FontFamily = Pal.Mono, FontSize = 18, FontWeight = FontWeight.Bold, Foreground = Pal.B("text"), Margin = new Thickness(0, 6, 0, 0) };
            value = v;
            var s = new StackPanel();
            s.Children.Add(Kit.Overline(label));
            s.Children.Add(v);
            var card = Kit.Card(s, 14);
            card.Margin = new Thickness(col == 0 ? 0 : 8, 0, col == 3 ? 0 : 8, 0);
            Grid.SetColumn(card, col);
            return card;
        }
        g.Children.Add(Tile(0, "Session", "00:00:00", out _sessionText));
        g.Children.Add(Tile(1, "Download", "0 B/s", out _downText));
        g.Children.Add(Tile(2, "Upload", "0 B/s", out _upText));
        g.Children.Add(Tile(3, "Total ↓ / ↑", "0 B / 0 B", out _totalText));
        return g;
    }

    // ------------------------------------------------------------------ system proxy actions

    private static bool EngineUsesSystemProxy(Profile? p) => p == null || p.Engine == EngineKind.Xray;

    private async Task SetSystemProxyAsync()
    {
        var s = AppState.Settings.Current;
        var wasHttp = s.EnableHttpProxy;
        s.SetSystemProxy = true;
        s.EnableHttpProxy = true;
        AppState.Settings.Save();
        var m = AppState.Service;
        try
        {
            if (m.State == ConnectionState.Connected && EngineUsesSystemProxy(m.ActiveProfile))
            {
                if (!wasHttp) _hint = "System proxy will be set on the next connection (the HTTP proxy was off).";
                else { await DesktopSystemProxy.EnableAsync(s); _hint = $"System proxy set to 127.0.0.1:{s.HttpPort}."; }
            }
            else _hint = "System proxy will be set automatically as soon as you connect.";
        }
        catch (Exception ex) when (ex is EngineException or UnauthorizedAccessException)
        {
            _hint = "Could not set the system proxy: " + Redactor.Redact(ex.Message);
        }
        BuildShell();
    }

    private async Task ClearSystemProxyAsync()
    {
        var s = AppState.Settings.Current;
        s.SetSystemProxy = false;
        AppState.Settings.Save();
        await DesktopSystemProxy.RestoreAsync();
        _hint = "System proxy cleared. Programs connect directly (or use their own proxy settings).";
        BuildShell();
    }
}
