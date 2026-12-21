using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Core.Services;

namespace TIREXNET.Desktop.UI;

public sealed partial class MainWindow
{
    private string _panel = ApiClient.PanelPasarGuard;
    private string _accountText = "";
    private string _accountMsg = "";

    private Control BuildAccountPage()
    {
        var col = new StackPanel { MaxWidth = 580, HorizontalAlignment = HorizontalAlignment.Left };
        col.Children.Add(Kit.PageTitle("Account"));
        var sub = Kit.Txt("Sign in to your TIREXNET subscription to load your servers automatically.", 13, false, "muted", true);
        sub.Margin = new Thickness(0, 4, 0, 16);
        col.Children.Add(sub);

        var inner = new StackPanel();
        inner.Children.Add(Kit.Overline("Panel"));
        var seg = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 8, 0, 12) };
        seg.Children.Add(Seg("PasarGuard · Xray", _panel == ApiClient.PanelPasarGuard, () => SwitchPanel(ApiClient.PanelPasarGuard)));
        seg.Children.Add(Seg("AliPanel · WireGuard", _panel == ApiClient.PanelAliPanel, () => SwitchPanel(ApiClient.PanelAliPanel)));
        inner.Children.Add(seg);

        var session = AppState.Sessions.Get(_panel);
        inner.Children.Add(Kit.Txt(session == null ? "Not signed in" : $"Signed in as {session.Username}", 13, true, session == null ? "muted" : "mint"));
        inner.Children.Add(new Border { Height = 12 });

        var msg = Kit.Txt(_accountMsg, 12, false, "muted", true);
        msg.Margin = new Thickness(0, 8, 0, 0);

        if (session == null)
        {
            var user = Kit.Field("", "Username");
            var pass = Kit.Field("", "Password", true);
            inner.Children.Add(Kit.Txt("Username", 12, false, "muted"));
            inner.Children.Add(user);
            inner.Children.Add(Kit.Txt("Password", 12, false, "muted"));
            inner.Children.Add(pass);
            Border? signIn = null;
            signIn = Kit.Btn("Sign in", async () => await SignInAsync(user.Text ?? "", pass.Text ?? "", msg), BtnKind.Primary);
            pass.KeyDown += async (_, e) => { if (e.Key == Avalonia.Input.Key.Enter) await SignInAsync(user.Text ?? "", pass.Text ?? "", msg); };
            inner.Children.Add(signIn);
        }
        else
        {
            if (_accountText.Length > 0) inner.Children.Add(Kit.Txt(_accountText, 13, false, "text", true));
            var row = new WrapPanel { Margin = new Thickness(0, 12, 0, 0) };
            row.Children.Add(Kit.Btn("Refresh & sync servers", async () => await SyncAsync(msg), BtnKind.Primary));
            row.Children.Add(Kit.Btn("Sign out", async () => await SignOutAsync(msg)));
            inner.Children.Add(row);
        }
        inner.Children.Add(msg);
        col.Children.Add(Kit.Card(inner, 20));
        var note = Kit.Txt("Account creation is not available in the desktop app yet. Sessions are stored encrypted for your user account.", 12, false, "muted", true);
        note.Margin = new Thickness(4, 12, 0, 0);
        col.Children.Add(note);
        return new ScrollViewer { VerticalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Auto, Content = col };
    }

    private static Control Seg(string text, bool on, Action click)
    {
        var b = Kit.Btn(text, click, on ? BtnKind.Primary : BtnKind.Ghost, true);
        return b;
    }

    private void SwitchPanel(string panel)
    {
        _panel = panel;
        _accountMsg = "";
        _accountText = "";
        BuildShell();
    }

    private async Task SignInAsync(string user, string pass, TextBlock msg)
    {
        user = user.Trim();
        if (user.Length == 0 || pass.Length == 0) { msg.Text = "Enter your username and password."; return; }
        msg.Text = "Signing in…";
        try
        {
            var token = await AppState.Api.LoginAsync(user, pass, _panel);
            AppState.Sessions.Set(_panel, token, user);
            _accountMsg = "";
            await SyncAsync(msg, rebuild: false);
            BuildShell();
        }
        catch (ApiException ex) when (ex.StatusCode is 401 or 403) { msg.Text = "The username or password is not correct."; }
        catch (ApiException ex) { msg.Text = "The server could not sign you in (" + ex.StatusCode + "). Try again later."; }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { msg.Text = "Could not reach the server. Check your internet connection and try again."; }
    }

    private async Task SyncAsync(TextBlock msg, bool rebuild = true)
    {
        var panel = _panel;
        var session = AppState.Sessions.Get(panel);
        if (session == null) return;
        msg.Text = "Syncing…";
        try
        {
            var info = await AppState.Api.GetAccountAsync(session.Token);
            var limit = info.LimitBytes > 0 ? AppState.FormatBytes(info.LimitBytes) : "unlimited";
            _accountText =
                $"Account: {info.Username}\nSubscription: {info.PanelUsername} · {info.Status}\n" +
                $"Usage: {AppState.FormatBytes(info.UsedBytes)} of {limit}\n" +
                $"Expires: {(string.IsNullOrEmpty(info.Expire) ? "no expiry date" : info.Expire)}";
            var configs = await AppState.Api.GetConfigsAsync(session.Token, panel);
            var skipped = new List<string>();
            var profiles = ApiClient.ToProfiles(configs, panel, skipped);
            var valid = new List<Profile>();
            foreach (var p in profiles)
            {
                var v = ConfigValidator.Validate(p);
                if (v.Count == 0) valid.Add(p); else skipped.Add($"{p.Name}: {v[0]}");
            }
            AppState.Profiles.ReplaceSynced(panel, valid);
            var text = $"{valid.Count} server(s) synced.";
            if (skipped.Count > 0) text += $" {skipped.Count} entr{(skipped.Count == 1 ? "y was" : "ies were")} skipped: " + skipped[0];
            _accountMsg = text;
            foreach (var s in skipped) Log.Warn("Sync skipped: " + s);
        }
        catch (ApiException ex) when (ex.StatusCode == 401)
        {
            AppState.Sessions.Remove(panel);
            _accountMsg = "Your session expired. Please sign in again.";
        }
        catch (ApiException ex) { _accountMsg = "The server answered with an error (" + ex.StatusCode + "). Try again later."; }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { _accountMsg = "Could not reach the server. Check your internet connection."; }
        if (rebuild) BuildShell(); else msg.Text = _accountMsg;
    }

    private async Task SignOutAsync(TextBlock msg)
    {
        var panel = _panel;
        var session = AppState.Sessions.Get(panel);
        if (session == null) return;
        var m = AppState.Service;
        if (m.ActiveProfile?.Source == panel && m.State is ConnectionState.Connected or ConnectionState.Connecting)
        {
            await Dialogs.Info(this, "Disconnect before signing out.");
            return;
        }
        try { await AppState.Api.LogoutAsync(session.Token); }
        catch (Exception ex) when (ex is ApiException or HttpRequestException or TaskCanceledException) { /* local sign-out still proceeds */ }
        AppState.Sessions.Remove(panel);
        AppState.Profiles.RemoveBySource(panel);
        _accountText = "";
        _accountMsg = "Signed out.";
        BuildShell();
    }
}
