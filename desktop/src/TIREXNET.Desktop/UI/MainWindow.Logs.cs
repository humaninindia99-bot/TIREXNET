using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Desktop.Platform;

namespace TIREXNET.Desktop.UI;

public sealed partial class MainWindow
{
    private TextBox? _logBox;

    private void AppendLog(string line)
    {
        if (_logBox == null) return;
        _logBox.Text = (_logBox.Text ?? "") + line + "\n";
        _logBox.CaretIndex = _logBox.Text.Length;
    }

    private Control BuildLogsPage()
    {
        var page = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };
        page.Children.Add(Kit.PageTitle("Logs & diagnostics"));

        var box = new TextBox
        {
            IsReadOnly = true,
            AcceptsReturn = true,
            FontFamily = Pal.Mono,
            FontSize = 12,
            TextWrapping = TextWrapping.NoWrap,
            Background = Brushes.Transparent,
            Foreground = Pal.B("text"),
            BorderThickness = new Thickness(0),
            Text = string.Join("\n", Log.Snapshot()) + "\n",
        };
        _logBox = box;
        ScrollViewer.SetVerticalScrollBarVisibility(box, Avalonia.Controls.Primitives.ScrollBarVisibility.Auto);
        ScrollViewer.SetHorizontalScrollBarVisibility(box, Avalonia.Controls.Primitives.ScrollBarVisibility.Auto);

        var actions = new WrapPanel { Margin = new Thickness(0, 14, 0, 8) };
        actions.Children.Add(Kit.Btn("Run diagnostics", async () => await RunDiagnosticsAsync(), BtnKind.Primary));
        actions.Children.Add(Kit.Btn("Copy", async () => { if (Clipboard != null) await Clipboard.SetTextAsync(box.Text ?? ""); }));
        actions.Children.Add(Kit.Btn("Clear", () => { Log.Clear(); box.Text = ""; }));
        actions.Children.Add(Kit.Btn("Open log folder", () => Proc.OpenExternal(AppPaths.LogDir)));
        Grid.SetRow(actions, 1);
        page.Children.Add(actions);

        var card = Kit.Card(box, 6);
        Grid.SetRow(card, 2);
        page.Children.Add(card);
        return page;
    }

    private async Task RunDiagnosticsAsync()
    {
        var s = AppState.Settings.Current;
        var sb = new StringBuilder();
        sb.AppendLine("=== TIREXNET diagnostics ===");
        sb.AppendLine($"Version: {AppState.Version} · {System.Runtime.InteropServices.RuntimeInformation.OSDescription} · {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}");
        sb.AppendLine($"Xray runtime: {(File.Exists(AppPaths.XrayExe) ? "found" : "MISSING")} ({AppPaths.XrayExe})");
        sb.AppendLine($"SOCKS5 port {s.SocksPort}: {(NetUtil.IsPortFree(s.SocksPort) ? "free" : "in use")}");
        sb.AppendLine($"HTTP port {s.HttpPort}: {(NetUtil.IsPortFree(s.HttpPort) ? "free" : "in use")}");
        sb.AppendLine($"System proxy backend: {DesktopSystemProxy.Describe()} · set by TIREXNET: {DesktopSystemProxy.IsEnabledByUs}");
        sb.AppendLine($"Connection: {AppState.Service.State} — {AppState.Service.Message}");
        try
        {
            var ips = await NetUtil.ResolveIpv4AddressesAsync("netherrap.extraservices.ir", new CancellationTokenSource(8000).Token);
            sb.AppendLine("Panel DNS lookup: " + (ips.Count > 0 ? string.Join(", ", ips) : "no address found"));
        }
        catch (Exception ex) { sb.AppendLine("Panel DNS lookup failed: " + ex.Message); }
        foreach (var line in sb.ToString().TrimEnd().Split('\n')) Log.Info(line.TrimEnd());
    }
}
