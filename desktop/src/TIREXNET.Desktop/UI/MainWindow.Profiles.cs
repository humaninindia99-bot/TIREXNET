using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Platform.Storage;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Core.Services;
using TIREXNET.Desktop.Platform;

namespace TIREXNET.Desktop.UI;

public sealed partial class MainWindow
{
    private bool _pinging;
    private string _profileNote = "";

    private Control BuildProfilesPage()
    {
        var sel = AppState.Profiles.Selected;
        var page = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*,Auto") };

        var title = Kit.PageTitle("Profiles");
        page.Children.Add(title);

        var actions = new WrapPanel { Margin = new Thickness(0, 14, 0, 8) };
        actions.Children.Add(Kit.Btn("Paste from clipboard", async () => await ImportClipboardAsync(), BtnKind.Primary));
        actions.Children.Add(Kit.Btn("Add link", async () => await ImportLinkAsync()));
        actions.Children.Add(Kit.Btn("Import file", async () => await ImportFileAsync()));
        actions.Children.Add(Kit.Btn("Ping all", async () => await PingAllAsync()));
        actions.Children.Add(Kit.Btn("Smart connect", async () => await SmartConnectAsync()));
        actions.Children.Add(Kit.Btn("Rename", async () => await RenameAsync()));
        actions.Children.Add(Kit.Btn("Share", async () => await ShareAsync()));
        actions.Children.Add(Kit.Btn("Delete", async () => await DeleteAsync(), BtnKind.Danger));
        Grid.SetRow(actions, 1);
        page.Children.Add(actions);

        var list = new StackPanel { Spacing = 8 };
        var all = SortedProfiles();
        var idle = AppState.Service.State is ConnectionState.Disconnected or ConnectionState.Error;
        foreach (var p in all) list.Children.Add(ProfileRow(p, sel?.Id == p.Id, idle, () => { AppState.Profiles.SelectedId = p.Id; }));
        if (all.Count == 0)
        {
            var empty = Kit.Txt("No profiles yet. Paste a vless://, vmess://, trojan://, ss:// or tirexnet:// link, import a config file, or sign in on the Account page.", 13, false, "muted", true);
            empty.TextAlignment = Avalonia.Media.TextAlignment.Center;
            empty.HorizontalAlignment = HorizontalAlignment.Center;
            empty.MaxWidth = 420;
            empty.Margin = new Thickness(0, 40);
            list.Children.Add(empty);
        }
        var listCard = Kit.Card(new ScrollViewer { VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto, Content = list }, 12);
        Grid.SetRow(listCard, 2);
        page.Children.Add(listCard);

        var detail = new StackPanel();
        detail.Children.Add(Kit.Overline("Selected profile"));
        var text = !string.IsNullOrEmpty(_profileNote) ? _profileNote : (sel == null ? "" : FormatProfileDetail(sel));
        var d = Kit.Txt(text, 12, false, "muted", true);
        d.Margin = new Thickness(0, 4, 0, 0);
        detail.Children.Add(d);
        var detailCard = Kit.Card(detail, 14);
        detailCard.Margin = new Thickness(0, 12, 0, 0);
        Grid.SetRow(detailCard, 3);
        page.Children.Add(detailCard);
        return page;
    }

    /// <summary>One-line summary of decoded fields. Secrets (UUID, passwords, keys) are never shown.</summary>
    private static string FormatProfileDetail(Profile p)
    {
        if (p.Protected) return $"{p.Name} — {p.Badge}, {p.Protocol.ToUpperInvariant()} · Protected profile: server details are hidden";
        var sb = new StringBuilder();
        sb.Append($"{p.Name} — {p.Badge}, {p.Protocol.ToUpperInvariant()} · Source: {p.SourceLabel}");
        if (p.Engine == EngineKind.Xray && ProfileParser.TryParseEndpoint(p.Raw, out var ep, out _) && ep != null)
        {
            sb.Append($" · Address: {ep.Host} · Port: {ep.Port}");
            if (!string.IsNullOrEmpty(ep.Network)) sb.Append($" · Network: {ep.Network}");
            sb.Append($" · Security: {(string.IsNullOrEmpty(ep.Security) ? "none" : ep.Security)}");
            if (!string.IsNullOrEmpty(ep.Sni)) sb.Append($" · SNI: {ep.Sni}");
        }
        else sb.Append($" · Endpoint: {p.Endpoint}");
        if (p.ReadOnly) sb.Append(" · Synced from your account (read-only)");
        return sb.ToString();
    }

    private void SetNote(string text)
    {
        _profileNote = text;
        if (_page == PageId.Profiles) BuildShell();
    }

    // ------------------------------------------------------------------ import

    private async Task ImportClipboardAsync()
    {
        string? text = null;
        try { text = await (Clipboard?.GetTextAsync() ?? Task.FromResult<string?>(null)); }
        catch (Exception ex) { Log.Warn("Clipboard read failed: " + ex.Message); }
        if (string.IsNullOrWhiteSpace(text)) { await Dialogs.Info(this, "The clipboard has no text. Copy a profile link first."); return; }
        await ImportTextAsync(text, null);
    }

    private async Task ImportLinkAsync()
    {
        var text = await Dialogs.Prompt(this, "Add link", "Paste one or more configs (one per line): vless://, vmess://, trojan://, ss://, tirexnet://…#tirexnet (TIREXNET DNS), tirexnet://share/v1/… Each line becomes a profile.", "", true);
        if (!string.IsNullOrWhiteSpace(text)) await ImportTextAsync(text, null);
    }

    private async Task ImportFileAsync()
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions { Title = "Import profile", AllowMultiple = false });
        if (files.Count == 0) return;
        try
        {
            await using var stream = await files[0].OpenReadAsync();
            if (stream.CanSeek && stream.Length > 2_000_000) { await Dialogs.Error(this, "That file is too large to be a profile."); return; }
            using var reader = new StreamReader(stream);
            await ImportTextAsync(await reader.ReadToEndAsync(), files[0].Name);
        }
        catch (IOException ex) { await Dialogs.Error(this, "The file could not be read: " + ex.Message); }
    }

    /// <summary>Also used for links passed on the command line (tirexnet://, vless://…).</summary>
    private void ImportText(string text, string? fileName) => _ = ImportTextAsync(text, fileName);

    private async Task ImportTextAsync(string? text, string? fileName)
    {
        var result = ProfileParser.ParseText(text, fileName);
        var good = new List<Profile>();
        var problems = new List<string>(result.Errors);
        foreach (var p in result.Profiles)
        {
            var v = ConfigValidator.Validate(p);
            if (v.Count == 0) good.Add(p); else problems.Add($"{p.Name}: {v[0]}");
        }
        var added = AppState.Profiles.Import(good);
        var sb = new StringBuilder();
        if (added > 0) sb.AppendLine($"Imported {added} profile(s).");
        else if (good.Count > 0) sb.AppendLine("Those profiles are already in your list.");
        var notRunnable = good.Count(p => XrayRunner_Unsupported(p));
        if (notRunnable > 0) sb.AppendLine($"{notRunnable} of them use an engine that runs only in the Android and Windows apps; they are kept but cannot connect here.");
        if (problems.Count > 0)
        {
            if (sb.Length > 0) sb.AppendLine();
            sb.AppendLine("Not imported:");
            foreach (var pr in problems.Take(8)) sb.AppendLine("• " + pr);
            if (problems.Count > 8) sb.AppendLine($"… and {problems.Count - 8} more.");
        }
        if (sb.Length == 0) sb.AppendLine("No profile was found in that text.");
        if (added > 0 && problems.Count == 0 && notRunnable == 0) Log.Info(sb.ToString().Trim());
        else if (problems.Count > 0 && added == 0 && good.Count == 0) await Dialogs.Error(this, sb.ToString().Trim());
        else await Dialogs.Info(this, sb.ToString().Trim());
    }

    private static bool XrayRunner_Unsupported(Profile p) => Engine.XrayRunner.UnsupportedReason(p) != null;

    // ------------------------------------------------------------------ actions on the selected profile

    private async Task RenameAsync()
    {
        var p = AppState.Profiles.Selected;
        if (p == null) return;
        if (p.Protected) { await Dialogs.Info(this, "This profile was shared as protected: it can be connected, disconnected and deleted, but not renamed."); return; }
        if (p.ReadOnly) { await Dialogs.Info(this, "Profiles synced from your account are read-only."); return; }
        var name = await Dialogs.Prompt(this, "Rename profile", "Profile name:", p.Name);
        if (!string.IsNullOrWhiteSpace(name)) AppState.Profiles.Rename(p.Id, name!.Trim());
    }

    private async Task ShareAsync()
    {
        var p = AppState.Profiles.Selected;
        if (p == null) return;
        var why = ShareExport.WhyNotShareable(p);
        if (why != null) { await Dialogs.Info(this, why); return; }
        await Dialogs.Share(this, p, async text =>
        {
            var cb = Clipboard;
            if (cb != null) await cb.SetTextAsync(text);
        });
    }

    private async Task DeleteAsync()
    {
        var p = AppState.Profiles.Selected;
        if (p == null) return;
        if (p.ReadOnly) { await Dialogs.Info(this, "Profiles synced from your account cannot be deleted. Sign out to remove them."); return; }
        var m = AppState.Service;
        if (m.ActiveProfile?.Id == p.Id && m.State is ConnectionState.Connected or ConnectionState.Connecting)
        {
            await Dialogs.Info(this, "Disconnect before deleting the active profile.");
            return;
        }
        if (await Dialogs.Confirm(this, $"Delete \"{p.Name}\"?", "Delete")) AppState.Profiles.Remove(p.Id);
    }

    // ------------------------------------------------------------------ ping / smart connect

    /// <summary>TCP-connect latency of every profile (see PingService semantics on Windows). Returns the fastest runnable one.</summary>
    private async Task<Profile?> RunPingAsync()
    {
        var all = AppState.Profiles.All().ToList();
        if (all.Count == 0) { await Dialogs.Info(this, "There are no profiles to test."); return null; }
        _pinging = true;
        SetNote($"Testing {all.Count} profile(s)…");
        try
        {
            var gate = new SemaphoreSlim(4);
            var tasks = all.Select(async p =>
            {
                await gate.WaitAsync();
                try { p.PingMs = await TcpPingAsync(p); }
                finally { gate.Release(); }
            });
            await Task.WhenAll(tasks);
            var best = all.Where(p => p.PingMs > 0 && !XrayRunner_Unsupported(p) && ConfigValidator.Validate(p).Count == 0
                                      && ConfigValidator.PlaintextRejectedByXray(p) == null)
                          .OrderBy(p => p.PingMs).FirstOrDefault();
            var ok = all.Count(p => p.PingMs > 0);
            SetNote($"Ping finished: {ok} of {all.Count} reachable." +
                    (best == null ? " No connectable profile responded." : $" Fastest: {best.Name} ({best.PingMs} ms). Measured by TCP connect; this does not prove the proxy works."));
            return best;
        }
        finally { _pinging = false; }
    }

    private static async Task<int> TcpPingAsync(Profile p)
    {
        if (string.IsNullOrWhiteSpace(p.Server) || p.Port is < 1 or > 65535) return -1;
        var best = int.MaxValue;
        var timedOut = false;
        for (var i = 0; i < 2; i++)
        {
            using var client = new System.Net.Sockets.TcpClient();
            using var cts = new CancellationTokenSource(3000);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                await client.ConnectAsync(p.Server, p.Port, cts.Token);
                sw.Stop();
                best = Math.Min(best, (int)Math.Max(1, sw.ElapsedMilliseconds));
            }
            catch (OperationCanceledException) { timedOut = true; }
            catch (Exception ex) when (ex is System.Net.Sockets.SocketException or IOException) { }
        }
        return best != int.MaxValue ? best : (timedOut ? -2 : -3);
    }

    private async Task PingAllAsync()
    {
        if (_pinging) return;
        await RunPingAsync();
        BuildShellKeepingPage();
    }

    private async Task SmartConnectAsync()
    {
        if (_pinging) return;
        if (AppState.Service.State is ConnectionState.Connected or ConnectionState.Connecting)
        {
            await Dialogs.Info(this, "Disconnect first, then use Smart connect to pick the fastest profile.");
            return;
        }
        var best = await RunPingAsync();
        if (best == null)
        {
            await Dialogs.Error(this, "Smart connect found no reachable profile that this app can run.");
            return;
        }
        AppState.Profiles.SelectedId = best.Id;
        await ConnectSelectedAsync();
    }
}
