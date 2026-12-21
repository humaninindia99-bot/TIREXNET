using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Desktop.Platform;

namespace TIREXNET.Desktop.UI;

public sealed partial class MainWindow
{
    private Control SectionCard(string title, params Control[] items)
    {
        var s = new StackPanel();
        s.Children.Add(Kit.Txt(title, 16, true));
        foreach (var i in items) s.Children.Add(i);
        var card = Kit.Card(s, 18);
        card.Margin = new Thickness(0, 0, 0, 14);
        return card;
    }

    private Control BuildSettingsPage()
    {
        var cur = AppState.Settings.Current;
        var col = new StackPanel { MaxWidth = 660, HorizontalAlignment = HorizontalAlignment.Left };
        col.Children.Add(Kit.PageTitle("Settings"));
        var sub = Kit.Txt("Proxy listeners, DNS, latency and privacy — saved per user.", 13, false, "muted", true);
        sub.Margin = new Thickness(0, 4, 0, 14);
        col.Children.Add(sub);

        var dark = Kit.Check("Dark theme", cur.DarkTheme);
        dark.Margin = new Thickness(0, 10, 0, 0);
        dark.IsCheckedChanged += (_, _) =>
        {
            var on = dark.IsChecked == true;
            if (on == AppState.Settings.Current.DarkTheme) return;
            AppState.Settings.Current.DarkTheme = on;
            AppState.Settings.Save();
            ApplyTheme(on);
        };
        col.Children.Add(SectionCard("Appearance", dark));

        var socks = Kit.Field(cur.SocksPort.ToString());
        var http = Kit.Field(cur.HttpPort.ToString());
        var ports = new Grid { ColumnDefinitions = new ColumnDefinitions("*,*"), Margin = new Thickness(0, 10, 0, 0) };
        var l = Kit.Labeled("SOCKS5 port", socks); l.Margin = new Thickness(0, 0, 8, 0);
        var r = Kit.Labeled("HTTP proxy port", http); r.Margin = new Thickness(8, 0, 0, 0);
        Grid.SetColumn(r, 1);
        ports.Children.Add(l); ports.Children.Add(r);
        var enHttp = Kit.Check("Enable the HTTP proxy", cur.EnableHttpProxy);
        var sysProxy = Kit.Check($"Set the system proxy automatically when connected (cleared on disconnect) — {DesktopSystemProxy.Describe()}", cur.SetSystemProxy);
        col.Children.Add(SectionCard("Local proxy",
            Kit.Txt("Listeners are bound to 127.0.0.1 only and are never reachable from other devices.", 12, false, "muted", true),
            ports, enHttp, sysProxy));

        var dns = Kit.Field(cur.Dns);
        var presets = new WrapPanel();
        foreach (var (n, v) in new[] { ("Cloudflare", "1.1.1.1, 1.0.0.1"), ("Google", "8.8.8.8, 8.8.4.4"), ("Quad9", "9.9.9.9, 149.112.112.112"), ("Default", "") })
        {
            var val = v;
            presets.Children.Add(Kit.Btn(n, () => dns.Text = val, BtnKind.Ghost, true));
        }
        col.Children.Add(SectionCard("DNS",
            Kit.Txt("DNS servers (comma separated, empty = profile / system default)", 12, false, "muted", true), dns, presets));

        var pingUrl = Kit.Field(cur.PingTestUrl);
        var sortPing = Kit.Check("Sort profiles by ping (fastest first)", cur.SortByPing);
        var pingRes = Kit.Txt("", 12, false, "muted");
        pingRes.VerticalAlignment = VerticalAlignment.Center;
        var pingRow = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 0) };
        pingRow.Children.Add(Kit.Btn("Test URL now", async () => await TestPingUrlAsync(pingUrl.Text ?? "", pingRes), BtnKind.Ghost, true));
        pingRow.Children.Add(pingRes);
        col.Children.Add(SectionCard("Latency", Kit.Txt("Ping test URL", 12, false, "muted"), pingUrl, sortPing, pingRow));

        var tray = Kit.Check("Keep running in the system tray when the window is closed", cur.CloseToTray);
        var startMin = Kit.Check("Start minimized to the tray", cur.StartMinimized);
        col.Children.Add(SectionCard("Application", tray, startMin));

        var xray = XrayRunner_IsAvailable()
            ? $"Xray-core: found ({AppPaths.XrayExe})"
            : $"Xray-core: NOT FOUND — expected at {AppPaths.XrayExe}";
        col.Children.Add(SectionCard("Engines",
            Kit.Txt(xray, 12, false, XrayRunner_IsAvailable() ? "mint" : "red", true),
            Kit.Txt("This app runs VLESS, VMess, Trojan, Shadowsocks and Xray JSON profiles as a local proxy. WireGuard, AmneziaWG, SlipNet and the other engines run in the Android and Windows apps.", 12, false, "muted", true)));

        var note = Kit.Txt("", 12, false, "muted", true);
        note.Margin = new Thickness(0, 6, 0, 0);
        col.Children.Add(SectionCard("Data & privacy",
            Kit.Txt("Profiles and panel sign-in are encrypted (AES-256-GCM) with a key that only your user account can read. Logs hide secrets. A small cache remembers the last IP address of each server so reconnecting is instant. Nothing is sent to the developers.", 12, false, "muted", true),
            Kit.Wrap(
                Kit.Btn("Open data folder", () => Proc.OpenExternal(AppPaths.DataDir), BtnKind.Ghost, true),
                Kit.Btn("Clear server address cache", () => { ServerResolver.ClearCache(); note.Text = "Saved server addresses were cleared."; }, BtnKind.Ghost, true)),
            note));

        col.Children.Add(SectionCard("About",
            Kit.Txt($"TIREXNET desktop v{AppState.Version} · {System.Runtime.InteropServices.RuntimeInformation.OSDescription}", 12, false, "muted", true),
            Kit.Wrap(
                Kit.Btn("Developer channel (t.me/TirexNet)", () => Proc.OpenExternal("https://t.me/TirexNet"), BtnKind.Ghost, true),
                Kit.Btn("Developer ID (t.me/HRMPMADEUA)", () => Proc.OpenExternal("https://t.me/HRMPMADEUA"), BtnKind.Ghost, true))));

        var msg = Kit.Txt("", 12, false, "muted", true);
        msg.Margin = new Thickness(4, 0, 0, 10);
        col.Children.Add(msg);
        col.Children.Add(Kit.Btn("Save settings", () =>
        {
            var copy = JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(AppState.Settings.Current)) ?? new AppSettings();
            if (!int.TryParse(socks.Text?.Trim(), out var sp)) { Say(msg, "SOCKS5 port must be a number.", true); return; }
            if (!int.TryParse(http.Text?.Trim(), out var hp)) { Say(msg, "HTTP port must be a number.", true); return; }
            copy.SocksPort = sp; copy.HttpPort = hp;
            copy.EnableHttpProxy = enHttp.IsChecked == true;
            copy.SetSystemProxy = sysProxy.IsChecked == true;
            copy.Dns = (dns.Text ?? "").Trim();
            copy.PingTestUrl = (pingUrl.Text ?? "").Trim();
            copy.SortByPing = sortPing.IsChecked == true;
            copy.CloseToTray = tray.IsChecked == true;
            copy.StartMinimized = startMin.IsChecked == true;
            copy.Mode = ConnectionMode.Proxy;
            var problems = ConfigValidator.ValidateSettings(copy);
            if (problems.Count > 0) { Say(msg, problems[0], true); return; }
            AppState.Settings.Save(copy);
            Say(msg, AppState.Service.State == ConnectionState.Connected
                ? "Saved. Port and DNS changes apply the next time you connect."
                : "Settings saved.", false);
        }, BtnKind.Primary));
        return new ScrollViewer { VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto, Content = col };
    }

    private static bool XrayRunner_IsAvailable() => Engine.XrayRunner.IsRuntimeAvailable;

    private static void Say(TextBlock t, string text, bool error)
    {
        t.Text = text;
        t.Foreground = Pal.B(error ? "red" : "mint");
    }

    private static async Task TestPingUrlAsync(string url, TextBlock result)
    {
        url = url.Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps))
        {
            result.Text = "Invalid URL.";
            return;
        }
        result.Text = "Testing…";
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
            var sw = System.Diagnostics.Stopwatch.StartNew();
            using var resp = await http.GetAsync(u, HttpCompletionOption.ResponseHeadersRead);
            sw.Stop();
            result.Text = $"{(int)resp.StatusCode} · {sw.ElapsedMilliseconds} ms";
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            result.Text = "Failed: " + ex.Message;
        }
    }
}
