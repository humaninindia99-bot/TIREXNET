using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using TIREXNET.Core;
using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Core.Services;

namespace TIREXNET.UI
{
    /// <summary>
    /// Telegram page: the bundled TheFeed client (feed channels, Mirror,
    /// end-to-end chat, Telegram over DNS, resolver bank, settings) shown
    /// inside TIREXNET. The client runs locally on 127.0.0.1 behind a
    /// per-run password that only this WebView is given.
    /// </summary>
    public partial class MainWindow
    {
        private bool _telegramBusy;
        private bool _telegramWebViewReady;
        private System.Threading.CancellationTokenSource? _telegramProbeCts;

        private async void OnTelegramPageOpened()
        {
            _ = CheckTirexNetServerAsync();
            if (AppServices.Settings.Current.TheFeedAutoStart)
                await StartTelegramAsync(syncDefaultConfig: true);
        }

        /// <summary>The config this page activates: the selected TheFeed
        /// profile first, then the Settings default, then the built-in one.</summary>
        private string ChosenTheFeedConfig()
        {
            var selected = AppServices.Profiles.Selected;
            return TheFeedSync.ChooseConfigUri(
                selected is { Engine: EngineKind.TheFeed } ? selected.Raw : null,
                AppServices.Settings.Current.TheFeedServerConfig,
                TheFeedProfile.DefaultServerConfig);
        }

        private async void OnTelegramCheckServer(object sender, RoutedEventArgs e) =>
            await CheckTirexNetServerAsync(showError: true);

        /// <summary>Real status from the configured TirexNet Feed server (/api/v1/meta).</summary>
        private async Task CheckTirexNetServerAsync(bool showError = false)
        {
            var apiBase = AppServices.Settings.Current.TheFeedApiBase;
            if (string.IsNullOrWhiteSpace(apiBase)) apiBase = TheFeedProfile.DefaultApiBase;
            try
            {
                var status = await TirexNetFeedApi.GetStatusAsync(apiBase);
                TheFeedServerStatus.Text = status.Summary;
                if (!TheFeedService.Shared.IsRunning)
                    TelegramStatus.Text = status.Summary + " · " + apiBase;
                Log.Info("TirexNet Feed server: " + status.Summary);
            }
            catch (Exception ex)
            {
                TheFeedServerStatus.Text = $"TirexNet Feed server {apiBase} did not answer: {ex.Message}";
                if (showError) Dialogs.Error(this, TheFeedServerStatus.Text);
                Log.Warn("TirexNet Feed server check failed: " + ex.Message);
            }
        }

        private async void OnTelegramStart(object sender, RoutedEventArgs e) =>
            await StartTelegramAsync(syncDefaultConfig: true);

        private async Task StartTelegramAsync(bool syncDefaultConfig, string? configUri = null)
        {
            if (_telegramBusy) return;
            _telegramBusy = true;
            TelegramStartButton.IsEnabled = false;
            try
            {
                TelegramStatus.Text = "Starting the local TheFeed client…";
                var uri = await TheFeedService.Shared.EnsureRunningAsync();
                // Page open / Start / Connect all activate the chosen config:
                // an explicit one (Connect, import, use-selected), else the
                // selected profile, else the Settings/built-in default.
                var config = (configUri ?? "").Trim();
                if (config.Length == 0 && syncDefaultConfig) config = ChosenTheFeedConfig();
                string? probeDomain = null;
                if (config.Length > 0)
                {
                    TelegramStatus.Text = "Importing the server config and probing its resolvers…";
                    var probe = await TheFeedService.Shared.SyncConfigAsync(config);
                    probeDomain = probe.Domain;
                    TelegramStatus.Text = probe.Summary;
                }
                else if (syncDefaultConfig)
                {
                    // No chosen config: seed every built-in default profile
                    // (and activate the news one on a fresh client) so the
                    // feed is not a single announcement channel.
                    TelegramStatus.Text = "Seeding the built-in TheFeed profiles…";
                    var probe = await TheFeedService.Shared.EnsureDefaultProfilesAsync();
                    probeDomain = probe.Domain;
                    TelegramStatus.Text = probe.Summary;
                }
                await EnsureTelegramWebViewAsync();
                TelegramWebView.Source = uri;
                TelegramWebView.Visibility = Visibility.Visible;
                TelegramPlaceholder.Visibility = Visibility.Collapsed;
                Log.Info("Telegram page ready.");
                if (probeDomain != null) _ = WatchTheFeedProbeAsync(probeDomain);
                else _ = WatchTheFeedProbeAsync("");
            }
            catch (Exception ex)
            {
                TelegramWebView.Visibility = Visibility.Collapsed;
                TelegramPlaceholder.Visibility = Visibility.Visible;
                TelegramPlaceholderTitle.Text = "Telegram could not start";
                TelegramPlaceholderText.Text = ex.Message +
                    "\n\nCheck the Logs page for details, then press Start Telegram again. " +
                    "If the WebView2 runtime is missing, install Microsoft Edge WebView2 Runtime and retry.";
                TelegramStatus.Text = "Telegram stopped: " + ex.Message;
                Log.Error("Telegram start failed: " + ex.Message);
            }
            finally
            {
                _telegramBusy = false;
                TelegramStartButton.IsEnabled = true;
            }
        }

        /// <summary>Shows the real probe outcome (checking → connected with
        /// resolver count/latency and channel count) in the status line.
        /// Bounded: after the wait the last honest reading stays shown.</summary>
        private async Task WatchTheFeedProbeAsync(string domain)
        {
            _telegramProbeCts?.Cancel();
            var cts = new System.Threading.CancellationTokenSource();
            _telegramProbeCts = cts;
            try
            {
                var probe = await TheFeedService.Shared.ProbeAsync(
                    domain, TimeSpan.FromMinutes(3),
                    p => Dispatcher.Invoke(() => TelegramStatus.Text =
                        p.Summary + " Feed · Mirror · Chat · Telegram · Resolvers · Settings are in the bar below."),
                    cts.Token);
                if (probe.State != TheFeedProbeState.Connected)
                    TelegramStatus.Text = probe.Summary +
                        " Feed channels load from cache meanwhile; check Resolvers inside Telegram.";
            }
            catch (OperationCanceledException) { /* superseded or stopped */ }
            catch (Exception ex) { Log.Warn("Telegram probe watch: " + ex.Message); }
        }

        private async void OnTelegramRefresh(object sender, RoutedEventArgs e)
        {
            try
            {
                TelegramStatus.Text = "Refreshing feed channels and messages…";
                await TheFeedService.Shared.RefreshAsync();
                _ = WatchTheFeedProbeAsync("");
            }
            catch (Exception ex)
            {
                TelegramStatus.Text = "Refresh failed: " + ex.Message;
                Log.Warn("Telegram refresh failed: " + ex.Message);
            }
        }

        private async Task EnsureTelegramWebViewAsync()
        {
            if (_telegramWebViewReady) return;
            Directory.CreateDirectory(AppPaths.TheFeedWebViewDir);
            var env = await CoreWebView2Environment.CreateAsync(null, AppPaths.TheFeedWebViewDir);
            await TelegramWebView.EnsureCoreWebView2Async(env);
            var core = TelegramWebView.CoreWebView2;
            // TirexNet compact-messages layer (pagination, search, collapse)
            // over the unmodified upstream UI; idempotent in-page.
            await core.AddScriptToExecuteOnDocumentCreatedAsync(TheFeedCompactUi.Script);
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = true;
            // The local client is password-gated; only this WebView knows it.
            core.BasicAuthenticationRequested += (_, args) =>
            {
                args.Response.UserName = "tirexnet";
                args.Response.Password = TheFeedService.Shared.Password;
            };
            // External links (t.me, …) open in the system browser, not in-app.
            core.NewWindowRequested += (_, args) =>
            {
                args.Handled = true;
                OpenExternal(args.Uri);
            };
            core.NavigationStarting += (_, args) =>
            {
                if (Uri.TryCreate(args.Uri, UriKind.Absolute, out var u) &&
                    !u.IsLoopback && u.Scheme is "http" or "https")
                {
                    args.Cancel = true;
                    OpenExternal(args.Uri);
                }
            };
            _telegramWebViewReady = true;
        }

        private void OpenExternal(string uri)
        {
            try
            {
                if (Uri.TryCreate(uri, UriKind.Absolute, out var u) && u.Scheme is "http" or "https")
                    System.Diagnostics.Process.Start(
                        new System.Diagnostics.ProcessStartInfo(uri) { UseShellExecute = true });
            }
            catch (Exception ex) { Log.Warn("Opening link failed: " + ex.Message); }
        }

        private async void OnTelegramImport(object sender, RoutedEventArgs e)
        {
            var text = Dialogs.Prompt(this, "Import TheFeed config",
                "Paste a thefeed:// config (feed, Mirror, chat and Telegram server). " +
                "It is saved as a profile and activated in Telegram right away.", "", true);
            if (string.IsNullOrWhiteSpace(text)) return;
            ImportText(text, null);
            var line = text.Trim().Split('\n')[0].Trim();
            if (TheFeedProfile.IsScheme(line))
                await StartTelegramAsync(syncDefaultConfig: false, configUri: line);
        }

        private async void OnTelegramUseSelected(object sender, RoutedEventArgs e)
        {
            var p = AppServices.Profiles.Selected;
            if (p == null || p.Engine != EngineKind.TheFeed)
            {
                Dialogs.Info(this, "Select a thefeed:// profile on the Profiles page first " +
                                   "(or import one here).");
                return;
            }
            await StartTelegramAsync(syncDefaultConfig: false, configUri: p.Raw);
        }

        private async void OnTelegramReload(object sender, RoutedEventArgs e)
        {
            // Reload re-syncs the chosen config (selected profile first),
            // then reloads the page so channels/messages come from it.
            await StartTelegramAsync(syncDefaultConfig: true);
            if (_telegramWebViewReady) TelegramWebView.Reload();
        }

        private void OnTelegramStop(object sender, RoutedEventArgs e)
        {
            _telegramProbeCts?.Cancel();
            TheFeedService.Shared.Stop();
            TelegramWebView.Visibility = Visibility.Collapsed;
            TelegramPlaceholder.Visibility = Visibility.Visible;
            TelegramPlaceholderTitle.Text = "Telegram stopped";
            TelegramPlaceholderText.Text =
                "The local TheFeed client is stopped. Your configs, chat identity and " +
                "Telegram sessions stay saved on this PC. Press Start Telegram to continue.";
            TelegramStatus.Text = "Telegram is stopped.";
        }
    }
}
