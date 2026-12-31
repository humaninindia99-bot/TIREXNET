using System;
using System.Collections.Generic;
using System.Linq;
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
                // Page open / Start / Connect reconcile the managed configs:
                // only enabled ones sync (defaults are off until enabled,
                // deleted ones never return), resolvers are scanned first
                // and only healthy ones work. An explicit config (Connect,
                // import, use-selected) is installed enabled; otherwise the
                // selected profile / Settings default is chosen when enabled.
                var config = (configUri ?? "").Trim();
                if (config.Length == 0 && syncDefaultConfig) config = ChosenTheFeedConfig();
                string? probeDomain = null;
                var scanSummary = "";
                if (config.Length > 0 && configUri != null)
                {
                    var result = await TheFeedService.Shared.SyncConfigAsync(
                        config, UserTheFeedConfigUris(),
                        text => Dispatcher.Invoke(() => TelegramStatus.Text = text));
                    probeDomain = result.ActiveDomain;
                    scanSummary = result.Scan?.Summary ?? "";
                    TelegramStatus.Text = result.Summary;
                }
                else if (syncDefaultConfig)
                {
                    string? chosenDomain = null;
                    if (config.Length > 0 &&
                        TheFeedProfile.TryDecode(config, out var chosen, out _) && chosen != null)
                    {
                        var entry = TheFeedCatalog().FirstOrDefault(c => c.Key ==
                            TheFeedConfigManager.KeyFor(chosen.Domain));
                        if (entry is { Enabled: true }) chosenDomain = chosen.Domain;
                        else TelegramStatus.Text =
                            $"{chosen.Domain} is disabled/deleted, so it brings no channels. " +
                            "Enable it in Settings → Telegram · TheFeed.";
                    }
                    var result = await TheFeedService.Shared.ReconcileAsync(
                        UserTheFeedConfigUris(), chosenDomain,
                        text => Dispatcher.Invoke(() => TelegramStatus.Text = text));
                    probeDomain = result.ActiveDomain;
                    scanSummary = result.Scan?.Summary ?? "";
                    TelegramStatus.Text = result.Summary;
                }
                RefreshTheFeedManagementUi();
                await EnsureTelegramWebViewAsync();
                TelegramWebView.Source = uri;
                TelegramWebView.Visibility = Visibility.Visible;
                TelegramPlaceholder.Visibility = Visibility.Collapsed;
                Log.Info("Telegram page ready.");
                if (probeDomain != null) _ = WatchTheFeedProbeAsync(probeDomain, scanSummary);
                else _ = WatchTheFeedProbeAsync("", scanSummary);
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
        private async Task WatchTheFeedProbeAsync(string domain, string prefix = "")
        {
            _telegramProbeCts?.Cancel();
            var cts = new System.Threading.CancellationTokenSource();
            _telegramProbeCts = cts;
            try
            {
                var probe = await TheFeedService.Shared.ProbeAsync(
                    domain, TimeSpan.FromMinutes(3),
                    p => Dispatcher.Invoke(() => TelegramStatus.Text =
                        (prefix.Length > 0 ? prefix + " " : "") + p.Summary +
                        " Feed · Mirror · Chat · Telegram · Resolvers · Settings are in the bar below."),
                    cts.Token);
                if (probe.State != TheFeedProbeState.Connected)
                    TelegramStatus.Text = (prefix.Length > 0 ? prefix + " " : "") + probe.Summary +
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
        // -------------------------------------------------- config management
        // Settings → Telegram · TheFeed: install any thefeed:// config,
        // enable/disable each config separately, delete for good
        // (tombstone), resolver groups per config, bounded scan first.

        private bool _theFeedManageBusy;

        private System.Collections.Generic.List<string?> UserTheFeedConfigUris()
        {
            var uris = new System.Collections.Generic.List<string?>();
            foreach (var p in AppServices.Profiles.All())
                if (p.Engine == EngineKind.TheFeed) uris.Add(p.Raw);
            uris.Add(AppServices.Settings.Current.TheFeedServerConfig);
            return uris;
        }

        private System.Collections.Generic.List<TheFeedManagedConfig> TheFeedCatalog() =>
            TheFeedConfigManager.Catalog(
                TheFeedManagementStore.Default.Load(), UserTheFeedConfigUris());

        private void RefreshTheFeedManagementUi()
        {
            if (TheFeedConfigList == null) return;
            var state = TheFeedManagementStore.Default.Load();
            var catalog = TheFeedCatalog();
            TheFeedConfigList.Children.Clear();
            TheFeedResolverGroups.Children.Clear();

            foreach (var entry in catalog)
            {
                var scan = state.Scans.GetValueOrDefault(entry.Key);
                var row = new System.Windows.Controls.Grid { Margin = new Thickness(0, 0, 0, 8) };
                row.ColumnDefinitions.Add(new System.Windows.Controls.ColumnDefinition { Width = GridLength.Auto });
                row.ColumnDefinitions.Add(new System.Windows.Controls.ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new System.Windows.Controls.ColumnDefinition { Width = GridLength.Auto });
                row.ColumnDefinitions.Add(new System.Windows.Controls.ColumnDefinition { Width = GridLength.Auto });

                var toggle = new System.Windows.Controls.CheckBox
                {
                    Content = "Enabled",
                    IsChecked = entry.Enabled,
                    Tag = entry.Domain,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 10, 0),
                };
                toggle.Checked += OnTheFeedToggle;
                toggle.Unchecked += OnTheFeedToggle;
                row.Children.Add(toggle);

                var source = entry.Source switch
                {
                    TheFeedConfigSource.Default => "Built-in default",
                    TheFeedConfigSource.Adopted => "Installed in Telegram settings",
                    _ => "Installed by you",
                };
                var detail = new System.Windows.Controls.StackPanel();
                detail.Children.Add(new System.Windows.Controls.TextBlock
                {
                    Text = entry.Name,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = (System.Windows.Media.Brush)FindResource("TextBrush"),
                    TextWrapping = TextWrapping.Wrap,
                });
                detail.Children.Add(new System.Windows.Controls.TextBlock
                {
                    Text = $"{entry.Domain} · {source} · {(entry.Enabled ? "enabled" : "disabled — brings no channels")}" +
                           (scan == null ? "" : $"\n{scan.Summary}"),
                    Style = (Style)FindResource("Caption"),
                    TextWrapping = TextWrapping.Wrap,
                });
                System.Windows.Controls.Grid.SetColumn(detail, 1);
                row.Children.Add(detail);

                var scanButton = new System.Windows.Controls.Button
                {
                    Content = "Scan & use",
                    Style = (Style)FindResource("GhostButton"),
                    Tag = entry.Domain,
                    IsEnabled = entry.Enabled && !_theFeedManageBusy,
                    Margin = new Thickness(8, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                };
                scanButton.Click += OnTheFeedScanConfig;
                System.Windows.Controls.Grid.SetColumn(scanButton, 2);
                row.Children.Add(scanButton);

                var deleteButton = new System.Windows.Controls.Button
                {
                    Content = "Delete",
                    Style = (Style)FindResource("GhostButton"),
                    Tag = entry.Domain,
                    IsEnabled = !_theFeedManageBusy,
                    Margin = new Thickness(8, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                };
                deleteButton.Click += OnTheFeedDeleteConfig;
                System.Windows.Controls.Grid.SetColumn(deleteButton, 3);
                row.Children.Add(deleteButton);

                TheFeedConfigList.Children.Add(row);

                // Resolver group under this config's name.
                var healthy = scan?.HealthyResolvers ?? new System.Collections.Generic.List<string>();
                var ordered = entry.Resolvers
                    .OrderByDescending(r => healthy.Contains(r, StringComparer.OrdinalIgnoreCase))
                    .ToList();
                var lines = ordered.Take(40).Select(r =>
                    (healthy.Contains(r, StringComparer.OrdinalIgnoreCase) ? "✓ healthy  " : "·  ") + r);
                var body = entry.Resolvers.Count == 0
                    ? "No resolvers in this config — the shared resolver bank is scanned (bounded) when it connects."
                    : string.Join("\n", lines) +
                      (ordered.Count > 40
                          ? $"\n… and {ordered.Count - 40} more (full group: named list \"{entry.ResolverGroupName}\" in Resolvers)"
                          : "");
                var expander = new System.Windows.Controls.Expander
                {
                    Header = $"{entry.Name} — {entry.Resolvers.Count} resolver(s)" +
                             (scan == null ? " · not scanned yet"
                                 : $" · scan: {scan.HealthyCount}/{scan.ScannedCount} healthy"),
                    Margin = new Thickness(0, 0, 0, 6),
                    Content = new System.Windows.Controls.TextBlock
                    {
                        Text = body,
                        Style = (Style)FindResource("Caption"),
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(4, 4, 0, 0),
                    },
                };
                TheFeedResolverGroups.Children.Add(expander);
            }

            if (catalog.Count == 0)
                TheFeedConfigList.Children.Add(new System.Windows.Controls.TextBlock
                {
                    Text = "No TheFeed configs. Install one above.",
                    Style = (Style)FindResource("Caption"),
                });
        }

        private void SetTheFeedManageStatus(string text) =>
            Dispatcher.Invoke(() => TheFeedManageStatus.Text = text);

        private async void OnTheFeedInstallConfig(object sender, RoutedEventArgs e)
        {
            if (_theFeedManageBusy) return;
            var text = (SetTheFeedInstallConfig.Text ?? "").Trim();
            var line = text.Split('\n')[0].Trim();
            if (!TheFeedProfile.TryDecode(line, out var cfg, out var error) || cfg == null)
            {
                Dialogs.Error(this, error.Length > 0 ? error : "Paste a thefeed:// config first.");
                return;
            }
            var enabled = SetTheFeedInstallEnabled.IsChecked == true;
            _theFeedManageBusy = true;
            try
            {
                TheFeedManagementStore.Default.Update(state =>
                    TheFeedConfigManager.Install(state, line, enabled, out _));
                // Keep it as a normal encrypted profile too (Profiles /
                // Connect / decoder / share all keep working).
                var existing = AppServices.Profiles.All().FirstOrDefault(p =>
                    p.Engine == EngineKind.TheFeed &&
                    TheFeedProfile.TryDecode(p.Raw, out var old, out _) && old != null &&
                    TheFeedConfigManager.KeyFor(old.Domain) == TheFeedConfigManager.KeyFor(cfg.Domain));
                if (existing != null)
                {
                    existing.Raw = cfg.BuildUri();
                    existing.Name = cfg.Name.Length > 0 ? cfg.Name : cfg.Domain;
                    existing.Server = cfg.Domain;
                    AppServices.Profiles.Update(existing);
                    AppServices.Profiles.SelectedId = existing.Id;
                }
                else if (TheFeedProfile.TryCreate(line, out var profile, out _) && profile != null)
                {
                    AppServices.Profiles.Add(profile);
                    AppServices.Profiles.SelectedId = profile.Id;
                }
                SetTheFeedInstallConfig.Text = "";
                RefreshTheFeedManagementUi();
                if (!enabled)
                {
                    SetTheFeedManageStatus(
                        $"Installed {cfg.Domain} disabled. Enable it here when you want its channels.");
                    return;
                }
                if (!TheFeedService.Shared.IsRunning)
                {
                    SetTheFeedManageStatus(
                        $"Installed {cfg.Domain} enabled. Its resolvers are scanned first when Telegram opens; only healthy ones will work.");
                    return;
                }
                SetTheFeedManageStatus($"Installed {cfg.Domain} enabled. Scanning its resolvers…");
                var result = await TheFeedService.Shared.ReconcileAsync(
                    UserTheFeedConfigUris(), cfg.Domain, SetTheFeedManageStatus);
                SetTheFeedManageStatus(result.Summary);
            }
            catch (Exception ex)
            {
                SetTheFeedManageStatus("Install failed: " + ex.Message);
                Log.Warn("TheFeed install: " + ex.Message);
            }
            finally
            {
                _theFeedManageBusy = false;
                RefreshTheFeedManagementUi();
            }
        }

        private async void OnTheFeedToggle(object sender, RoutedEventArgs e)
        {
            if (_theFeedManageBusy) return;
            if (sender is not System.Windows.Controls.CheckBox box ||
                box.Tag is not string domain) return;
            var enabled = box.IsChecked == true;
            _theFeedManageBusy = true;
            try
            {
                var result = await TheFeedService.Shared.SetEnabledAsync(
                    domain, enabled, UserTheFeedConfigUris(), SetTheFeedManageStatus);
                SetTheFeedManageStatus(result?.Summary ??
                    $"{domain} is now {(enabled ? "enabled" : "disabled")}. " +
                    (enabled
                        ? "It syncs (after a resolver scan) when Telegram opens."
                        : "It brings no channels and is removed from the client on the next start."));
                if (result != null) TelegramStatus.Text = result.Summary;
            }
            catch (Exception ex)
            {
                SetTheFeedManageStatus("Could not change " + domain + ": " + ex.Message);
                Log.Warn("TheFeed toggle: " + ex.Message);
            }
            finally
            {
                _theFeedManageBusy = false;
                RefreshTheFeedManagementUi();
            }
        }

        private async void OnTheFeedDeleteConfig(object sender, RoutedEventArgs e)
        {
            if (_theFeedManageBusy) return;
            if (sender is not System.Windows.Controls.Button button ||
                button.Tag is not string domain) return;
            var entry = TheFeedCatalog().FirstOrDefault(c => c.Key == TheFeedConfigManager.KeyFor(domain));
            if (!Dialogs.Confirm(this,
                    $"Delete \"{entry?.Name ?? domain}\" ({domain}) for good?\n\n" +
                    "It is removed from the Telegram client and never comes back after a restart" +
                    (entry?.IsDefault == true ? " — built-in defaults included." : ".") +
                    "\nInstall the config again if you want it back."))
                return;
            _theFeedManageBusy = true;
            try
            {
                // Remove the stored profile(s) and the Settings default too,
                // so nothing re-installs it behind the tombstone's back.
                foreach (var p in AppServices.Profiles.All().Where(p =>
                             p.Engine == EngineKind.TheFeed &&
                             TheFeedProfile.TryDecode(p.Raw, out var old, out _) && old != null &&
                             TheFeedConfigManager.KeyFor(old.Domain) == TheFeedConfigManager.KeyFor(domain))
                             .ToList())
                    AppServices.Profiles.Remove(p.Id);
                var settings = AppServices.Settings.Current;
                if (TheFeedProfile.TryDecode(settings.TheFeedServerConfig, out var def, out _) &&
                    def != null &&
                    TheFeedConfigManager.KeyFor(def.Domain) == TheFeedConfigManager.KeyFor(domain))
                {
                    settings.TheFeedServerConfig = "";
                    AppServices.Settings.Save();
                    SetTheFeedConfig.Text = "";
                }
                var result = await TheFeedService.Shared.DeleteConfigAsync(
                    domain, UserTheFeedConfigUris(), SetTheFeedManageStatus);
                SetTheFeedManageStatus(
                    $"Deleted {domain} for good; it will not return after a restart." +
                    (result == null ? "" : " " + result.Summary));
                if (result != null) TelegramStatus.Text = result.Summary;
            }
            catch (Exception ex)
            {
                SetTheFeedManageStatus("Delete failed: " + ex.Message);
                Log.Warn("TheFeed delete: " + ex.Message);
            }
            finally
            {
                _theFeedManageBusy = false;
                RefreshTheFeedManagementUi();
            }
        }

        private async void OnTheFeedScanConfig(object sender, RoutedEventArgs e)
        {
            if (_theFeedManageBusy) return;
            if (sender is not System.Windows.Controls.Button button ||
                button.Tag is not string domain) return;
            _theFeedManageBusy = true;
            try
            {
                SetTheFeedManageStatus($"Scanning resolvers for {domain} (bounded)…");
                var result = await TheFeedService.Shared.ReconcileAsync(
                    UserTheFeedConfigUris(), domain, SetTheFeedManageStatus);
                SetTheFeedManageStatus(result.Summary);
                TelegramStatus.Text = result.Summary;
            }
            catch (Exception ex)
            {
                SetTheFeedManageStatus("Scan failed: " + ex.Message);
                Log.Warn("TheFeed scan: " + ex.Message);
            }
            finally
            {
                _theFeedManageBusy = false;
                RefreshTheFeedManagementUi();
            }
        }

        private void OnTelegramOpenConfigSettings(object sender, RoutedEventArgs e)
        {
            NavSettings.IsChecked = true;
            RefreshTheFeedManagementUi();
        }

    }
}
