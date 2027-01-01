using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using TIREXNET.Core;
using TIREXNET.Core.Engines;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Core.Services;
using DiagUtil = TIREXNET.Core.Services.Diagnostics;

namespace TIREXNET.UI
{
    public partial class MainWindow : Window
    {
        private readonly DispatcherTimer _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        private System.Windows.Forms.NotifyIcon? _tray;
        private System.Windows.Forms.ToolStripMenuItem? _trayToggle;
        private System.Windows.Forms.ToolStripMenuItem? _traySetProxy;
        private System.Drawing.Icon? _icon;
        private bool _exiting;
        private bool _ready;
        private bool _loading = true;
        private bool _syncing;
        private bool _balloonShown;
        private System.Windows.Forms.ToolStripMenuItem? _trayStatus;
        private ConnectionState? _lastUiState;
        private readonly List<(System.Windows.Shapes.Ellipse Star, double Fx, double Fy)> _stars = new();

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

        public MainWindow()
        {
            InitializeComponent();
            _ready = true;
            SizeChanged += (_, _) => PlaceStars();
            VersionText.Text = "v" + (typeof(MainWindow).Assembly.GetName().Version?.ToString(3) ?? "1.0.0");
            AboutVersion.Text = "TIREXNET for Windows " + VersionText.Text + " · https://github.com/humaninindia99-bot/TIREXNET";
            AdminBadge.Text = Elevation.IsAdministrator() ? "Running as administrator" : "Standard user";
            LoadIcon();
            CreateTray();

            AppServices.Profiles.Changed += () => Dispatcher.BeginInvoke(new Action(RefreshProfiles));
            AppServices.Manager.Changed += () => Dispatcher.BeginInvoke(new Action(UpdateConnectionUi));
            Log.LineAdded += OnLogLine;
            _timer.Tick += (_, _) => UpdateLive();
            _timer.Start();

            LoadSettingsToUi();
            RefreshProfiles();
            RefreshAccountView();
            UpdateConnectionUi();
            LogBox.Text = string.Join("\n", Log.Snapshot()) + "\n";
            _loading = false;
            Log.Info("TIREXNET started.");
            if (AppServices.Profiles.LoadFailed)
                Log.Warn("Saved profiles could not be read. They may belong to a different Windows user.");

            Dispatcher.BeginInvoke(new Action(async () => await StartupTasksAsync()), DispatcherPriority.ApplicationIdle);
        }

        /// <summary>Creates the window handle without showing it (start minimized to the tray).</summary>
        public void PrepareHidden() => new WindowInteropHelper(this).EnsureHandle();

        private Window? OwnerOrNull => IsVisible ? this : null;

        // ------------------------------------------------------------------ startup / shutdown

        private async Task StartupTasksAsync()
        {
            try
            {
                SystemProxy.RestoreIfNeeded();
                if (RunState.HasPending())
                {
                    if (Elevation.IsAdministrator())
                    {
                        var r = await Recovery.CleanupAsync();
                        Log.Info("Cleaned up a previous session: " + r);
                    }
                    else if (Dialogs.Confirm(OwnerOrNull, "A previous TIREXNET session may have left network changes (routes or a tunnel adapter).\n\nRestart as administrator to clean them up now?"))
                    {
                        if (Elevation.RestartElevated("--elevated")) { ExitApplication(); return; }
                    }
                }
                if (TirexApp.AutoConnect) await ConnectSelectedAsync();
            }
            catch (Exception ex)
            {
                Log.Error("Startup task failed: " + ex.Message);
            }
        }

        private void OnSourceInitialized(object? sender, EventArgs e)
        {
            try
            {
                var hwnd = new WindowInteropHelper(this).Handle;
                var on = ThemeManager.IsDark ? 1 : 0;
                if (DwmSetWindowAttribute(hwnd, 20, ref on, sizeof(int)) != 0) DwmSetWindowAttribute(hwnd, 19, ref on, sizeof(int));
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                // Older Windows builds: keep the default title bar.
            }
        }

        private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
        {
            if (_exiting) return;
            e.Cancel = true;
            if (AppServices.Settings.Current.CloseToTray)
            {
                Hide();
                if (!_balloonShown)
                {
                    _balloonShown = true;
                    _tray?.ShowBalloonTip(2500, "TIREXNET", "TIREXNET keeps running in the system tray.", System.Windows.Forms.ToolTipIcon.Info);
                }
            }
            else
            {
                ExitApplication();
            }
        }

        private void OnStateChanged(object? sender, EventArgs e)
        {
            if (WindowState == WindowState.Minimized) Hide();
        }

        private void ExitApplication()
        {
            if (_exiting) return;
            _exiting = true;
            _timer.Stop();
            try { AppServices.Manager.ShutdownBlocking(); } catch (Exception ex) { Log.Error("Shutdown: " + ex.Message); }
            try { TheFeedService.Shared.Stop(); } catch (Exception ex) { Log.Error("Telegram shutdown: " + ex.Message); }
            if (_tray != null) { _tray.Visible = false; _tray.Dispose(); _tray = null; }
            System.Windows.Application.Current.Shutdown();
        }

        // ------------------------------------------------------------------ tray

        private void LoadIcon()
        {
            try
            {
                var exe = Environment.ProcessPath;
                if (exe == null) return;
                _icon = System.Drawing.Icon.ExtractAssociatedIcon(exe);
                if (_icon != null)
                    Icon = Imaging.CreateBitmapSourceFromHIcon(_icon.Handle, Int32Rect.Empty, System.Windows.Media.Imaging.BitmapSizeOptions.FromEmptyOptions());
            }
            catch (Exception ex)
            {
                Log.Warn("Could not load the application icon: " + ex.Message);
            }
        }

        private void CreateTray()
        {
            var menu = new System.Windows.Forms.ContextMenuStrip { Renderer = new TrayRenderer(), ShowImageMargin = false };
            menu.Font = new System.Drawing.Font("Segoe UI", 9.5f);
            _trayStatus = new System.Windows.Forms.ToolStripMenuItem("TIREXNET — Disconnected") { Enabled = false };
            menu.Items.Add(_trayStatus);
            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            menu.Items.Add("Open TIREXNET", null, (_, _) => ShowFromTray());
            _trayToggle = new System.Windows.Forms.ToolStripMenuItem("Connect");
            _trayToggle.Click += async (_, _) => await ToggleConnectionAsync();
            menu.Items.Add(_trayToggle);
            _traySetProxy = new System.Windows.Forms.ToolStripMenuItem("Set system proxy");
            _traySetProxy.Click += (_, _) => Dispatcher.BeginInvoke(new Action(() => OnSetSystemProxy(this, new RoutedEventArgs())));
            menu.Items.Add(_traySetProxy);
            menu.Items.Add("Clear system proxy", null, (_, _) => Dispatcher.BeginInvoke(new Action(() => OnClearSystemProxy(this, new RoutedEventArgs()))));
            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            menu.Items.Add("Exit", null, (_, _) => ExitApplication());
            _tray = new System.Windows.Forms.NotifyIcon
            {
                Icon = _icon ?? System.Drawing.SystemIcons.Application,
                Text = "TIREXNET",
                Visible = true,
                ContextMenuStrip = menu,
            };
            _tray.DoubleClick += (_, _) => ShowFromTray();
        }

        /// <summary>Called for a clicked tirexnet:// link, or (link == null) when a second launch just wants the window.</summary>
        public void HandleActivation(string? link)
        {
            ShowFromTray();
            if (link == null) return;
            Log.Info("Opening a tirexnet:// link from another application.");
            ImportText(link, null);
        }

        private void ShowFromTray()
        {
            Show();
            WindowState = WindowState.Normal;
            Activate();
        }

        // ------------------------------------------------------------------ navigation

        private void OnNavChecked(object sender, RoutedEventArgs e)
        {
            if (!_ready) return;
            var tag = (sender as RadioButton)?.Tag as string;
            PageDashboard.Visibility = tag == "Dashboard" ? Visibility.Visible : Visibility.Collapsed;
            PageProfiles.Visibility = tag == "Profiles" ? Visibility.Visible : Visibility.Collapsed;
            PageTelegram.Visibility = tag == "Telegram" ? Visibility.Visible : Visibility.Collapsed;
            PageAccount.Visibility = tag == "Account" ? Visibility.Visible : Visibility.Collapsed;
            PageSettings.Visibility = tag == "Settings" ? Visibility.Visible : Visibility.Collapsed;
            PageLogs.Visibility = tag == "Logs" ? Visibility.Visible : Visibility.Collapsed;
            var page = tag switch { "Dashboard" => (UIElement)PageDashboard, "Profiles" => PageProfiles, "Telegram" => PageTelegram, "Account" => PageAccount, "Settings" => PageSettings, _ => PageLogs };
            page.BeginAnimation(OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(220)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } });
            if (tag == "Settings") { RefreshEngineStatus(); RefreshTheFeedManagementUi(); }
            if (tag == "Telegram") OnTelegramPageOpened();
            if (tag == "Logs") LogBox.ScrollToEnd();
        }

        // ------------------------------------------------------------------ connection

        private async void OnConnectClick(object sender, RoutedEventArgs e) => await ToggleConnectionAsync();

        private async Task ToggleConnectionAsync()
        {
            var state = AppServices.Manager.State;
            if (state == ConnectionState.Connected || state == ConnectionState.Connecting)
                await AppServices.Manager.DisconnectAsync();
            else if (state != ConnectionState.Disconnecting)
                await ConnectSelectedAsync();
        }

        private async Task ConnectSelectedAsync()
        {
            var profile = AppServices.Profiles.Selected;
            if (profile == null)
            {
                Dialogs.Error(OwnerOrNull, "Add or select a profile first (see the Profiles page).");
                return;
            }
            var settings = AppServices.Settings.Current;
            var unavailable = EngineCatalog.UnavailableReason(profile, settings);
            if (unavailable != null)
            {
                Dialogs.Error(OwnerOrNull, unavailable);
                return;
            }
            var needsAdmin = EngineCatalog.NeedsAdmin(profile, settings);
            if (needsAdmin && !Elevation.IsAdministrator())
            {
                var why = profile.Engine is EngineKind.Xray or EngineKind.SlipNet
                    ? "VPN mode needs administrator rights to create the TIREXNET network adapter and change routes."
                    : $"{EngineCatalog.Get(profile.Engine).Name} needs administrator rights to create its network adapter and routes.";
                if (Dialogs.Confirm(OwnerOrNull, why + "\n\nThe adapter, service and routes exist only while you are connected and are removed when you disconnect.\n\nRestart TIREXNET as administrator now?"))
                    RestartAsAdmin(true);
                return;
            }
            AppServices.Settings.Current.LastProfileId = profile.Id;
            if (profile.Engine == EngineKind.TheFeed)
            {
                NavTelegram.IsChecked = true;   // opens the Telegram page (auto-start)
                await StartTelegramAsync(syncDefaultConfig: false, configUri: profile.Raw);
                return;
            }
            await AppServices.Manager.ConnectAsync(profile, settings);
        }

        private void RestartAsAdmin(bool autoConnect)
        {
            if (AppServices.Manager.State is ConnectionState.Connected or ConnectionState.Connecting) return;
            var args = "--elevated" + (autoConnect ? " --autoconnect" : "");
            if (Elevation.RestartElevated(args)) ExitApplication();
            else Dialogs.Info(OwnerOrNull, "Administrator permission was not granted, so TIREXNET stays in standard mode.");
        }

        private void OnRestartAdmin(object sender, RoutedEventArgs e) => RestartAsAdmin(true);

        private static System.Windows.Media.Color Rgb(byte r, byte g, byte b, byte a = 255) =>
            System.Windows.Media.Color.FromArgb(a, r, g, b);

        private System.Windows.Media.Color ResColor(string brushKey) => ((SolidColorBrush)FindResource(brushKey)).Color;

        private void UpdateConnectionUi()
        {
            var m = AppServices.Manager;
            var st = m.State;
            var selected = AppServices.Profiles.Selected;
            string headline, label, detail, chip, chipBrush;
            switch (st)
            {
                case ConnectionState.Connected:
                    headline = "Connection secured"; label = "DISCONNECT"; chip = "SECURE"; chipBrush = "MintBrush";
                    detail = string.IsNullOrWhiteSpace(m.Message) ? $"Connected through {selected?.Name ?? "your server"}." : m.Message;
                    break;
                case ConnectionState.Connecting:
                    headline = "Connecting…"; label = "CANCEL"; chip = "CONNECTING"; chipBrush = "CyanBrush";
                    detail = string.IsNullOrWhiteSpace(m.Message) ? "Establishing a secure tunnel…" : m.Message;
                    break;
                case ConnectionState.Disconnecting:
                    headline = "Closing connection…"; label = "PLEASE WAIT"; chip = "CLOSING"; chipBrush = "IceBrush";
                    detail = string.IsNullOrWhiteSpace(m.Message) ? "Restoring your network settings…" : m.Message;
                    break;
                case ConnectionState.Error:
                    headline = "Connection failed"; label = "RETRY"; chip = "ERROR"; chipBrush = "RedBrush";
                    detail = string.IsNullOrWhiteSpace(m.Message) ? "The connection could not be established." : m.Message;
                    break;
                default:
                    headline = "Start your connection"; label = "CONNECT"; chip = "OFFLINE"; chipBrush = "MutedBrush";
                    detail = selected == null ? "Add or select a server to begin." : $"Press the orb to connect through {selected.Name}.";
                    break;
            }
            StatusText.Text = headline;
            // Engine errors can be several lines long: keep the card readable, the full text stays in the tooltip and the log.
            StatusDetail.ToolTip = detail;
            StatusDetail.Text = detail.Length > 260 ? detail[..260].TrimEnd() + "…" : detail;
            ConnectLabel.Text = label;
            var chipColor = ResColor(chipBrush);
            StatusChipText.Text = chip;
            StatusChipText.Foreground = (Brush)FindResource(chipBrush);
            StatusChip.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(150, chipColor.R, chipColor.G, chipColor.B));
            StatusChip.Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(34, chipColor.R, chipColor.G, chipColor.B));
            SideDot.Fill = (Brush)FindResource(st == ConnectionState.Disconnected ? "DimBrush" : chipBrush);
            SideStatus.Text = st switch { ConnectionState.Connected => "Connected", ConnectionState.Connecting => "Connecting…", ConnectionState.Disconnecting => "Closing…", ConnectionState.Error => "Error", _ => "Offline" };
            ApplyOrb(st);
            ConnectButton.IsEnabled = st != ConnectionState.Disconnecting;
            AdminButton.Visibility = m.ElevationNeeded ? Visibility.Visible : Visibility.Collapsed;
            HeroTimer.Visibility = st == ConnectionState.Connected ? Visibility.Visible : Visibility.Collapsed;

            var idle = st is ConnectionState.Disconnected or ConnectionState.Error;
            RefreshSystemProxyUi();
            DashProfileList.IsEnabled = idle;

            if (_trayToggle != null) _trayToggle.Text = idle ? "Connect" : "Disconnect";
            var trayState = st == ConnectionState.Connected ? "Connected" : (idle ? "Disconnected" : "Working…");
            if (_trayStatus != null) _trayStatus.Text = "TIREXNET — " + trayState + (st == ConnectionState.Connected && selected != null ? " · " + selected.Name : "");
            if (_tray != null)
            {
                var tip = "TIREXNET — " + trayState;
                _tray.Text = tip.Length > 63 ? tip[..63] : tip; // NotifyIcon.Text throws above 63 characters
            }
            if (st == ConnectionState.Error && !IsVisible)
                _tray?.ShowBalloonTip(4000, "TIREXNET", string.IsNullOrWhiteSpace(m.Message) ? "Connection failed." : Redactor.Redact(m.Message), System.Windows.Forms.ToolTipIcon.Warning);
            UpdateLive();
            _lastUiState = st;
        }

        /// <summary>Flat dial disc per state (mirrors ConnectOrb.kt), tone outline, spinner and halo pulse while busy.</summary>
        private void ApplyOrb(ConnectionState st)
        {
            // "Signal dial" disc: flat surface + tone outline; solid citron when connected. No gradients.
            var (fill, rim, glyph, halo) = ThemeManager.Orb(st switch
            {
                ConnectionState.Connected => "connected",
                ConnectionState.Connecting => "connecting",
                ConnectionState.Disconnecting => "disconnecting",
                ConnectionState.Error => "error",
                _ => "idle",
            });
            OrbBody.Fill = new SolidColorBrush(fill);
            OrbRim.Stroke = new SolidColorBrush(rim);
            OrbRim.StrokeThickness = 2;
            var glyphBrush = new SolidColorBrush(glyph);
            OrbGlyph.Stroke = glyphBrush;
            ConnectLabel.Foreground = glyphBrush;
            OrbHalo.Fill = new SolidColorBrush(halo);

            var busy = st is ConnectionState.Connecting or ConnectionState.Disconnecting;
            if (busy)
            {
                OrbSpinner.Stroke = (Brush)FindResource(st == ConnectionState.Connecting ? "CyanBrush" : "IceBrush");
                OrbSpinner.Visibility = Visibility.Visible;
                SpinRot.BeginAnimation(RotateTransform.AngleProperty, new DoubleAnimation(0, 360, TimeSpan.FromSeconds(1.6)) { RepeatBehavior = RepeatBehavior.Forever });
                OrbHalo.BeginAnimation(OpacityProperty, new DoubleAnimation(0.45, 1, TimeSpan.FromSeconds(0.7)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever });
            }
            else
            {
                SpinRot.BeginAnimation(RotateTransform.AngleProperty, null);
                OrbHalo.BeginAnimation(OpacityProperty, null);
                OrbHalo.Opacity = 1;
                OrbSpinner.Visibility = Visibility.Collapsed;
            }
            if (_lastUiState != st)
                OrbBody.BeginAnimation(OpacityProperty, new DoubleAnimation(0.55, 1, TimeSpan.FromMilliseconds(320)));
        }

        private void AnimateOrbScale(double to, double ms)
        {
            var a = new DoubleAnimation(to, TimeSpan.FromMilliseconds(ms)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } };
            OrbHover.BeginAnimation(ScaleTransform.ScaleXProperty, a);
            OrbHover.BeginAnimation(ScaleTransform.ScaleYProperty, a);
        }

        private void OnOrbEnter(object sender, System.Windows.Input.MouseEventArgs e) => AnimateOrbScale(1.035, 160);
        private void OnOrbLeave(object sender, System.Windows.Input.MouseEventArgs e) => AnimateOrbScale(1.0, 200);
        private void OnOrbDown(object sender, MouseButtonEventArgs e) => AnimateOrbScale(0.96, 90);
        private void OnOrbUp(object sender, MouseButtonEventArgs e) => AnimateOrbScale(ConnectButton.IsMouseOver ? 1.035 : 1.0, 160);

        // ------------------------------------------------------------------ ambient stars (AmbientBackground.kt)

        private void OnWindowLoaded(object sender, RoutedEventArgs e)
        {
            if (_stars.Count > 0) return;
            var rnd = new Random(11);
            for (var i = 0; i < 22; i++)
            {
                var size = 1.5 + rnd.NextDouble() * 2.0;
                var star = new System.Windows.Shapes.Ellipse { Width = size, Height = size, Fill = (Brush)FindResource("IceBrush"), Opacity = 0.2 };
                StarsCanvas.Children.Add(star);
                _stars.Add((star, rnd.NextDouble(), rnd.NextDouble()));
                star.BeginAnimation(OpacityProperty, new DoubleAnimation(0.12, 0.85, TimeSpan.FromSeconds(2 + rnd.NextDouble() * 3))
                {
                    AutoReverse = true,
                    RepeatBehavior = RepeatBehavior.Forever,
                    BeginTime = TimeSpan.FromSeconds(rnd.NextDouble() * 3),
                });
            }
            PlaceStars();
        }

        private void PlaceStars()
        {
            var w = StarsCanvas.ActualWidth;
            var h = StarsCanvas.ActualHeight;
            if (w <= 0 || h <= 0) return;
            foreach (var (star, fx, fy) in _stars)
            {
                System.Windows.Controls.Canvas.SetLeft(star, fx * w);
                System.Windows.Controls.Canvas.SetTop(star, fy * h);
            }
        }

        private void UpdateLive()
        {
            var m = AppServices.Manager;
            if (m.State == ConnectionState.Connected && m.ConnectedSinceUtc.HasValue)
            {
                var d = DateTime.UtcNow - m.ConnectedSinceUtc.Value;
                DurationText.Text = $"{(int)d.TotalHours:00}:{d.Minutes:00}:{d.Seconds:00}";
                HeroTimer.Text = DurationText.Text;
                DownText.Text = DiagUtil.FormatBytes(m.Traffic.DownloadBytesPerSecond) + "/s";
                UpText.Text = DiagUtil.FormatBytes(m.Traffic.UploadBytesPerSecond) + "/s";
                TotalText.Text = $"{DiagUtil.FormatBytes(m.Traffic.DownloadBytes)} / {DiagUtil.FormatBytes(m.Traffic.UploadBytes)}";
            }
            else
            {
                DurationText.Text = "00:00:00";
                HeroTimer.Text = "00:00:00";
                DownText.Text = "0 B/s";
                UpText.Text = "0 B/s";
                TotalText.Text = "0 B / 0 B";
            }
        }

        // ------------------------------------------------------------------ system proxy (like v2rayN)

        private static bool EngineUsesSystemProxy(Profile? p) => p == null || p.Engine is EngineKind.Xray or EngineKind.Mhrv;

        /// <summary>True when Windows is currently pointed at our local HTTP proxy.</summary>
        private static bool SystemProxyIsOn() => SystemProxy.IsEnabledByUs;

        private void OnSetSystemProxy(object sender, RoutedEventArgs e)
        {
            var s = AppServices.Settings.Current;
            var wasHttp = s.EnableHttpProxy;
            s.SetSystemProxy = true;
            s.EnableHttpProxy = true;
            AppServices.Settings.Save();
            var m = AppServices.Manager;
            try
            {
                if (m.State == ConnectionState.Connected && EngineUsesSystemProxy(m.ActiveProfile))
                {
                    if (!wasHttp) { ModeHint.Text = "System proxy will be set on the next connection (the HTTP proxy was off)."; }
                    else { SystemProxy.Enable(s.HttpPort); ModeHint.Text = $"System proxy set to 127.0.0.1:{s.HttpPort}."; }
                }
                else
                {
                    ModeHint.Text = "System proxy will be set automatically as soon as you connect.";
                }
            }
            catch (Exception ex) when (ex is EngineException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                ModeHint.Text = "Could not set the system proxy: " + Redactor.Redact(ex.Message);
            }
            RefreshSystemProxyUi();
        }

        private void OnClearSystemProxy(object sender, RoutedEventArgs e)
        {
            var s = AppServices.Settings.Current;
            s.SetSystemProxy = false;
            AppServices.Settings.Save();
            SystemProxy.RestoreIfNeeded();
            ModeHint.Text = "System proxy cleared. Programs connect directly (or use their own proxy settings).";
            RefreshSystemProxyUi();
        }

        private void RefreshSystemProxyUi()
        {
            var s = AppServices.Settings.Current;
            var on = SystemProxyIsOn();
            SysProxyState.Text = on ? "ON · 127.0.0.1:" + s.HttpPort : (s.SetSystemProxy ? "AUTO (on connect)" : "OFF");
            SysProxyState.Foreground = (Brush)FindResource(on ? "MintBrush" : "DimBrush");
            if (_traySetProxy != null) _traySetProxy.Checked = on;
            if (SetSysProxy != null && SetSysProxy.IsChecked != s.SetSystemProxy) SetSysProxy.IsChecked = s.SetSystemProxy;
        }

        private void UpdateModeHint()
        {
            var p = AppServices.Profiles.Selected;
            if (p != null && !EngineCatalog.Get(p.Engine).SupportsVpn)
                ModeHint.Text = $"{EngineCatalog.Get(p.Engine).Name} profiles run as a local proxy only: SOCKS5 127.0.0.1:{AppServices.Settings.Current.SocksPort}. This is not a full-device VPN.";
            else if (p != null && !EngineUsesSystemProxy(p))
                ModeHint.Text = $"{EngineCatalog.Get(p.Engine).Name} profiles run as a full-device VPN with their own tunnel (administrator required). The system proxy is not used.";
            else
                ModeHint.Text = $"Local proxy: SOCKS5 127.0.0.1:{AppServices.Settings.Current.SocksPort}, HTTP 127.0.0.1:{AppServices.Settings.Current.HttpPort}.";
            RefreshSystemProxyUi();
        }

        // ------------------------------------------------------------------ theme

        private void OnThemeToggled(object sender, RoutedEventArgs e)
        {
            if (!_ready || _loading) return;
            var dark = SetDark.IsChecked == true;
            AppServices.Settings.Current.DarkTheme = dark;
            AppServices.Settings.Save();
            ApplyTheme(dark);
        }

        /// <summary>Switches every brush and the title bar; also redraws the colours the code sets by hand (dial, status chip).</summary>
        public void ApplyTheme(bool dark)
        {
            ThemeManager.Apply(dark);
            SetTitleBarDark(dark);
            if (_ready && !_loading) UpdateConnectionUi();
        }

        private void SetTitleBarDark(bool dark)
        {
            try
            {
                var hwnd = new WindowInteropHelper(this).EnsureHandle();
                var on = dark ? 1 : 0;
                if (DwmSetWindowAttribute(hwnd, 20, ref on, sizeof(int)) != 0) DwmSetWindowAttribute(hwnd, 19, ref on, sizeof(int));
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
            {
                // Older Windows builds: keep the default title bar.
            }
        }

        // ------------------------------------------------------------------ profiles

        private void RefreshProfiles()
        {
            _syncing = true;
            try
            {
                var all = AppServices.Profiles.All().ToList();
                if (AppServices.Settings.Current.SortByPing)
                    all = all.OrderBy(x => x.PingMs > 0 ? x.PingMs : int.MaxValue).ToList();
                var selected = AppServices.Profiles.Selected;
                DashProfileList.ItemsSource = all;
                ProfilesList.ItemsSource = all;
                var match = selected == null ? null : all.FirstOrDefault(p => p.Id == selected.Id);
                DashProfileList.SelectedItem = match;
                ProfilesList.SelectedItem = match;
                SelectedName.Text = selected?.Name ?? "No profile selected";
                SelectedBadgeText.Text = selected?.ProtocolCode ?? "—";
                DashEmptyHint.Visibility = all.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
                ProfilesEmptyHint.Visibility = all.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
                SelectedInfo.Text = selected == null ? "Add one on the Profiles page." : selected.Summary;
                ProfileDetail.Text = selected == null ? "" : FormatProfileDetail(selected);
                UpdateModeHint();
            }
            finally
            {
                _syncing = false;
            }
            if (_ready && !_loading) UpdateConnectionUi();
        }

        /// <summary>Android-style one-line summary: decoded fields instead of the raw link. Secrets (UUID, passwords, keys) are never shown here.</summary>
        private static string FormatProfileDetail(Profile p)
        {
            var sb = new System.Text.StringBuilder();
            sb.Append($"{p.Name} — {p.Badge}, {p.Protocol.ToUpperInvariant()} · Source: {p.SourceLabel}");
            if (p.Protected) return sb.Append(" · Protected profile: server details are hidden").ToString();
            if (p.Engine == EngineKind.Xray && ProfileParser.TryParseEndpoint(p.Raw, out var ep, out _) && ep != null)
            {
                sb.Append($" · Address: {ep.Host} · Port: {ep.Port}");
                if (!string.IsNullOrEmpty(ep.Network)) sb.Append($" · Network: {ep.Network}");
                sb.Append($" · Security: {(string.IsNullOrEmpty(ep.Security) ? "none" : ep.Security)}");
                if (!string.IsNullOrEmpty(ep.Sni)) sb.Append($" · SNI: {ep.Sni}");
            }
            else
            {
                sb.Append($" · Endpoint: {p.Endpoint}");
            }
            if (p.ReadOnly) sb.Append(" · Synced from your account (read-only)");
            return sb.ToString();
        }

        private void OnDashSelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_syncing) return;
            if (DashProfileList.SelectedItem is Profile p) AppServices.Profiles.SelectedId = p.Id;
        }

        private void OnProfilesSelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_syncing) return;
            if (ProfilesList.SelectedItem is Profile p) AppServices.Profiles.SelectedId = p.Id;
        }

        private Profile? PickedProfile()
        {
            if (ProfilesList.SelectedItem is Profile p) return p;
            Dialogs.Info(this, "Select a profile in the list first.");
            return null;
        }

        private void OnImportClipboard(object sender, RoutedEventArgs e)
        {
            string text;
            try { text = System.Windows.Clipboard.GetText(); }
            catch (Exception ex) when (ex is COMException or System.Runtime.InteropServices.ExternalException)
            {
                Dialogs.Error(this, "The clipboard could not be read. Try again.");
                return;
            }
            ImportText(text, null);
        }

        private void OnImportUri(object sender, RoutedEventArgs e)
        {
            var text = Dialogs.Prompt(this, "Add link", "Paste one or more configs (one per line): vless://, vmess://, trojan://, ss://, socks://, socks5://, http://, https:// (proxy), slipnet://, soar://, masterdns://, stormdns://, cottendns://, mhrv-rs://, snispoof://, dnschanger://, thefeed:// (Telegram / TheFeed), tirexnet://…#tirexnet (TIREXNET DNS), tirexnet://share/v1/…. Each line is a separate profile. Configs you import yourself stay fully editable; a protected share stays locked.", "", true);
            if (text != null) ImportText(text, null);
        }

        private void OnImportFile(object sender, RoutedEventArgs e)
        {
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "Import profile",
                Filter = "Profiles (*.conf;*.ovpn;*.json;*.txt)|*.conf;*.ovpn;*.json;*.txt|All files (*.*)|*.*",
            };
            if (dlg.ShowDialog(this) != true) return;
            try
            {
                var info = new FileInfo(dlg.FileName);
                if (info.Length > 2_000_000) { Dialogs.Error(this, "That file is too large to be a profile."); return; }
                ImportText(File.ReadAllText(dlg.FileName), dlg.FileName);
            }
            catch (IOException ex)
            {
                Dialogs.Error(this, "The file could not be read: " + ex.Message);
            }
        }

        private void ImportText(string? text, string? fileName)
        {
            var result = ProfileParser.ParseText(text, fileName);
            var good = new List<Profile>();
            var problems = new List<string>(result.Errors);
            foreach (var p in result.Profiles)
            {
                if (p.Engine == EngineKind.OpenVpn && OpenVpnConfig.NeedsCredentials(p.Raw))
                {
                    var cred = Dialogs.Credentials(this, p.Name);
                    if (cred == null) { problems.Add($"{p.Name}: username and password were not entered."); continue; }
                    p.Raw = OpenVpnConfig.WithCredentials(p.Raw, cred.Value.User, cred.Value.Pass);
                }
                var v = ConfigValidator.Validate(p);
                if (v.Count == 0) good.Add(p); else problems.Add($"{p.Name}: {v[0]}");
            }
            var added = AppServices.Profiles.Import(good);
            foreach (var p in good.Where(p => p.Engine == EngineKind.TheFeed))
                TheFeedManagementStore.Default.Update(state =>
                    TheFeedConfigManager.Install(state, p.Raw, enabled: true, out _));
            if (good.Any(p => p.Engine == EngineKind.TheFeed)) RefreshTheFeedManagementUi();
            var sb = new StringBuilder();
            if (added > 0) sb.AppendLine($"Imported {added} profile(s).");
            else if (good.Count > 0) sb.AppendLine("Those profiles are already in your list.");
            if (problems.Count > 0)
            {
                if (sb.Length > 0) sb.AppendLine();
                sb.AppendLine("Not imported:");
                foreach (var pr in problems.Take(8)) sb.AppendLine("• " + pr);
                if (problems.Count > 8) sb.AppendLine($"… and {problems.Count - 8} more.");
            }
            if (added > 0 && problems.Count == 0) Log.Info(sb.ToString().Trim());
            else if (problems.Count > 0 && added == 0 && good.Count == 0) Dialogs.Error(this, sb.ToString().Trim());
            else Dialogs.Info(this, sb.ToString().Trim());
        }

        private void OnRename(object sender, RoutedEventArgs e)
        {
            var p = PickedProfile();
            if (p == null) return;
            if (p.ReadOnly) { Dialogs.Info(this, "Profiles synced from your account are read-only."); return; }
            if (p.Protected) { Dialogs.Info(this, "This profile was shared as protected: it can be connected, disconnected and deleted, but not renamed."); return; }
            var name = Dialogs.Prompt(this, "Rename profile", "Profile name:", p.Name);
            if (!string.IsNullOrWhiteSpace(name)) AppServices.Profiles.Rename(p.Id, name!);
        }

        private bool _pinging;

        /// <summary>Measures every profile (TCP connect or ICMP, see PingService), refreshes the list and returns the best connectable one.</summary>
        private async Task<Profile?> RunPingAsync()
        {
            var all = AppServices.Profiles.All().ToList();
            if (all.Count == 0)
            {
                Dialogs.Info(this, "There are no profiles to test.");
                return null;
            }
            _pinging = true;
            PingAllButton.IsEnabled = false;
            SmartConnectButton.IsEnabled = false;
            ProfileDetail.Text = $"Testing {all.Count} profile(s)…";
            try
            {
                var results = await PingService.TestAllAsync(all);
                var best = PingService.Best(results, AppServices.Settings.Current);
                RefreshProfiles();
                var ok = results.Count(r => r.Result.Kind == PingKind.Ok);
                ProfileDetail.Text = $"Ping finished: {ok} of {results.Count} reachable." +
                    (best == null ? " No connectable profile responded." : $" Fastest: {best.Name} ({best.PingMs} ms). Measured by TCP connect or ICMP; this does not prove the proxy or tunnel works.");
                return best;
            }
            finally
            {
                _pinging = false;
                PingAllButton.IsEnabled = true;
                SmartConnectButton.IsEnabled = true;
            }
        }

        private async void OnPingAll(object sender, RoutedEventArgs e)
        {
            if (_pinging) return;
            await RunPingAsync();
        }

        private async void OnSmartConnect(object sender, RoutedEventArgs e)
        {
            if (_pinging) return;
            if (AppServices.Manager.State is ConnectionState.Connected or ConnectionState.Connecting)
            {
                Dialogs.Info(this, "Disconnect first, then use Smart connect to pick the fastest profile.");
                return;
            }
            var best = await RunPingAsync();
            if (best == null)
            {
                Dialogs.Error(this, "Smart connect found no reachable profile that this installation can run.");
                return;
            }
            AppServices.Profiles.SelectedId = best.Id;
            await ConnectSelectedAsync();
        }

        private void OnEdit(object sender, RoutedEventArgs e)
        {
            var p = PickedProfile();
            if (p == null) return;
            if (p.Protected) { ShowProtectedInfo(p); return; }
            // Every format opens in the structured decoder: each part is its own field and
            // unknown parts are preserved under "Advanced / Preserved fields".
            if (!StructuredDecoder.TryDecode(p.Raw, null, out var decoded, out var decodeError) || decoded == null)
            {
                Dialogs.Error(this, decodeError);
                return;
            }
            if (p.ReadOnly)
            {
                Dialogs.EditStructured(this, decoded, readOnly: true);   // synced from the account: secrets are masked
                return;
            }
            var result = Dialogs.EditStructured(this, decoded, readOnly: false);
            if (result == null || string.IsNullOrWhiteSpace(result.Raw) || result.Raw.Trim() == p.Raw.Trim()) return;
            var parsed = ProfileParser.ParseText(result.Raw,
                string.IsNullOrEmpty(result.FileName) ? null : result.FileName);
            if (parsed.Profiles.Count != 1)
            {
                if (result.Kind == "link")
                {
                    // Valid link this Windows runtime cannot run: keep the edit, say so plainly.
                    p.Raw = result.Raw.Trim();
                    AppServices.Profiles.Update(p);
                    Dialogs.Info(this, result.Note, "Profile updated");
                    return;
                }
                Dialogs.Error(this, parsed.Errors.FirstOrDefault() ?? "Could not apply the edited fields.");
                return;
            }
            var np = parsed.Profiles[0];
            var problems = ConfigValidator.Validate(np);
            if (problems.Count > 0) { Dialogs.Error(this, problems[0]); return; }
            p.Raw = np.Raw;
            p.Engine = np.Engine;
            p.Protocol = np.Protocol;
            p.Server = np.Server;
            p.Port = np.Port;
            p.Name = string.IsNullOrWhiteSpace(np.Name) ? p.Name : np.Name;
            AppServices.Profiles.Update(p);
            if (result.Kind == "link" && result.Note.Length > 0)
                Dialogs.Info(this, result.Note, "Profile updated");
        }

        private void OnScanQr(object sender, RoutedEventArgs e)
        {
            var text = Dialogs.ScanQr(this);
            if (string.IsNullOrWhiteSpace(text)) return;
            PreviewAndImport(text.Trim());
        }

        /// <summary>
        /// After a QR scan the full structured decoder is shown before anything is saved,
        /// so every part of the config can be checked and edited first.
        /// </summary>
        private void PreviewAndImport(string text)
        {
            // A protected share is never previewed/decoded: import it as-is.
            if (TirexShare.IsShare(text))
            {
                try
                {
                    if (TirexShare.Decode(text).Protected) { ImportText(text, null); return; }
                }
                catch (ShareException) { /* fall through to the normal error path */ }
            }
            if (StructuredDecoder.TryDecode(text, null, out var decoded, out var decodeError) && decoded != null)
            {
                var result = Dialogs.EditStructured(this, decoded, readOnly: false,
                    saveLabel: "Save profile", title: "Scanned config · " + decoded.Label);
                if (result == null || string.IsNullOrWhiteSpace(result.Raw)) return;
                if (result.Kind == "link")
                {
                    try { Clipboard.SetText(result.Raw); } catch (COMException) { /* clipboard busy */ }
                    Dialogs.Info(this, result.Note + "\n\nThe link was copied to the clipboard.", "Profile created");
                    return;
                }
                ImportText(result.Raw, string.IsNullOrEmpty(result.FileName) ? null : result.FileName);
                return;
            }
            var parsed = ProfileParser.ParseText(text, null);
            if (parsed.Profiles.Count > 1)
            {
                if (Dialogs.Confirm(this,
                        $"This QR code contains {parsed.Profiles.Count} profiles. Import all of them?",
                        "Scan QR code"))
                    ImportText(text, null);
                return;
            }
            Dialogs.Error(this, parsed.Errors.FirstOrDefault() ?? decodeError);
        }

        private void OnExport(object sender, RoutedEventArgs e)
        {
            var p = PickedProfile();
            if (p == null) return;
            var why = ShareExport.WhyNotShareable(p);
            if (why != null) { Dialogs.Info(this, why); return; }
            Dialogs.Share(this, p);
        }

        private void OnAddManual(object sender, RoutedEventArgs e)
        {
            var r = Dialogs.AddManual(this);
            if (r == null) return;
            if (r.Kind == "link")
            {
                try { Clipboard.SetText(r.Raw); } catch (System.Runtime.InteropServices.COMException) { /* clipboard busy */ }
                Dialogs.Info(this, r.Note + "\n\nThe link was copied to the clipboard.", "Profile created");
                return;
            }
            if (r.Kind == "dns")
            {
                if (!DnsTunnelProfile.TryCreate(r.Raw, out var dns, out var dnsError) || dns == null)
                {
                    Dialogs.Error(this, dnsError);
                    return;
                }
                if (r.Country.Length > 0) dns.Country = r.Country;
                if (AppServices.Profiles.Import(new[] { dns }) == 0)
                    Dialogs.Info(this, "That profile is already in your list.");
                return;
            }
            var parsed = ProfileParser.ParseText(r.Raw, string.IsNullOrEmpty(r.FileName) ? null : r.FileName);
            if (parsed.Profiles.Count == 0)
            {
                Dialogs.Error(this, parsed.Errors.FirstOrDefault() ?? "The profile could not be created.");
                return;
            }
            if (r.Country.Length > 0)
                foreach (var np in parsed.Profiles) np.Country = r.Country;
            foreach (var np in parsed.Profiles.Where(np => np.Engine == EngineKind.TheFeed))
                TheFeedManagementStore.Default.Update(state =>
                    TheFeedConfigManager.Install(state, np.Raw, enabled: true, out _));
            if (AppServices.Profiles.Import(parsed.Profiles) == 0)
                Dialogs.Info(this, "That profile is already in your list.");
            RefreshTheFeedManagementUi();
        }

        private void ShowProtectedInfo(Profile p)
        {
            Dialogs.Info(this,
                $"{p.Name}\n\nProtocol: {p.Badge} · {p.Protocol.ToUpperInvariant()}\nSource: Imported · Protected share\n\n" +
                "The sender shared this profile as protected: you can connect, disconnect and delete it, " +
                "but its configuration cannot be viewed, edited, copied or re-shared.",
                "Protected profile");
        }

        private void OnPrivacy(object sender, RoutedEventArgs e)
        {
            Dialogs.Info(this,
                "What TIREXNET stores on this PC:\n\n" +
                "• Your profiles and panel sign-in: encrypted for your Windows user (DPAPI).\n" +
                "• Settings: a small settings file in your data folder (ports, DNS, options; no passwords).\n" +
                "• Logs: connection activity with secrets removed.\n" +
                "• Server address cache: the last IP address of each server, stored under a hash of its name, so reconnecting is instant.\n\n" +
                "What it contacts: the server you connect to; public DNS (1.1.1.1, 8.8.8.8, 9.9.9.9) only to find that server's address; GitHub only to check for updates (switchable in Settings); your panel when you sign in.\n\n" +
                "Nothing is sent to the developers. Uninstalling removes the program; use \"Open data folder\" to delete saved data.",
                "Privacy");
        }

        private void OnOpenDataFolder(object sender, RoutedEventArgs e)
        {
            try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", "\"" + AppPaths.DataDir + "\"") { UseShellExecute = true }); }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { Dialogs.Error(this, ex.Message); }
        }

        private void OnClearDnsCache(object sender, RoutedEventArgs e)
        {
            ServerResolver.ClearCache();
            SettingsMessage.Text = "Saved server addresses were cleared. They are looked up again the next time you connect.";
            SettingsMessage.Foreground = (Brush)FindResource("MintBrush");
        }

        private void OnOpenLink(object sender, RoutedEventArgs e)
        {
            var url = (sender as Button)?.Tag as string;
            if (string.IsNullOrEmpty(url) || !url.StartsWith("https://", StringComparison.Ordinal)) return;
            try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { Dialogs.Error(this, ex.Message); }
        }

        private void OnDelete(object sender, RoutedEventArgs e)
        {
            var p = PickedProfile();
            if (p == null) return;
            if (p.ReadOnly) { Dialogs.Info(this, "Profiles synced from your account cannot be deleted. Sign out to remove them."); return; }
            if (AppServices.Manager.ActiveProfile?.Id == p.Id && AppServices.Manager.State is ConnectionState.Connected or ConnectionState.Connecting)
            {
                Dialogs.Info(this, "Disconnect before deleting the active profile.");
                return;
            }
            if (!Dialogs.Confirm(this, $"Delete \"{p.Name}\"?")) return;
            AppServices.Profiles.Remove(p.Id);
            if (p.Engine == EngineKind.TheFeed &&
                TheFeedProfile.TryDecode(p.Raw, out var feedCfg, out _) && feedCfg != null)
            {
                // Tombstone + remove from the running client, so the config
                // (and a same-domain built-in default) never returns.
                _ = TheFeedService.Shared.DeleteConfigAsync(
                    feedCfg.Domain, UserTheFeedConfigUris());
                RefreshTheFeedManagementUi();
            }
        }

        // ------------------------------------------------------------------ account

        private string PanelId => PanelAli.IsChecked == true ? ApiClient.PanelAliPanel : ApiClient.PanelPasarGuard;

        private void OnPanelChanged(object sender, RoutedEventArgs e)
        {
            if (!_ready) return;
            AccountMessage.Text = "";
            RefreshAccountView();
        }

        private void RefreshAccountView()
        {
            var s = AppServices.Sessions.Get(PanelId);
            PanelStatus.Text = s == null ? "Not signed in" : $"Signed in as {s.Username}";
            PanelStatus.Foreground = (Brush)FindResource(s == null ? "MutedBrush" : "MintBrush");
            LoginForm.Visibility = s == null ? Visibility.Visible : Visibility.Collapsed;
            AccountInfoPanel.Visibility = s == null ? Visibility.Collapsed : Visibility.Visible;
        }

        private void OnLoginKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter) OnSignIn(sender, e);
        }

        private async void OnSignIn(object sender, RoutedEventArgs e)
        {
            var user = LoginUser.Text.Trim();
            var pass = LoginPass.Password;
            if (user.Length == 0 || pass.Length == 0) { AccountMessage.Text = "Enter your username and password."; return; }
            SignInButton.IsEnabled = false;
            SignInButton.Content = "Signing in…";
            try
            {
                var panel = PanelId;
                var token = await AppServices.Api.LoginAsync(user, pass, panel);
                AppServices.Sessions.Set(panel, token, user);
                LoginPass.Clear();
                RefreshAccountView();
                await SyncAsync();
            }
            catch (ApiException ex) when (ex.StatusCode is 401 or 403)
            {
                AccountMessage.Text = "The username or password is not correct.";
            }
            catch (ApiException ex)
            {
                AccountMessage.Text = "The server could not sign you in (" + ex.StatusCode + "). Try again later.";
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                AccountMessage.Text = "Could not reach the server. Check your internet connection and try again.";
            }
            finally
            {
                SignInButton.IsEnabled = true;
                SignInButton.Content = "Sign in";
            }
        }

        private async void OnSync(object sender, RoutedEventArgs e) => await SyncAsync();

        private async Task SyncAsync()
        {
            var panel = PanelId;
            var session = AppServices.Sessions.Get(panel);
            if (session == null) return;
            AccountMessage.Text = "Syncing…";
            try
            {
                var info = await AppServices.Api.GetAccountAsync(session.Token);
                var limit = info.LimitBytes > 0 ? DiagUtil.FormatBytes(info.LimitBytes) : "unlimited";
                AccountText.Text =
                    $"Account: {info.Username}\nSubscription: {info.PanelUsername} · {info.Status}\n" +
                    $"Usage: {DiagUtil.FormatBytes(info.UsedBytes)} of {limit}\n" +
                    $"Expires: {(string.IsNullOrEmpty(info.Expire) ? "no expiry date" : info.Expire)}";

                var configs = await AppServices.Api.GetConfigsAsync(session.Token, panel);
                var skipped = new List<string>();
                var profiles = ApiClient.ToProfiles(configs, panel, skipped);
                var valid = new List<Profile>();
                foreach (var p in profiles)
                {
                    var v = ConfigValidator.Validate(p);
                    if (v.Count == 0) valid.Add(p); else skipped.Add($"{p.Name}: {v[0]}");
                }
                AppServices.Profiles.ReplaceSynced(panel, valid);
                var msg = $"{valid.Count} server(s) synced.";
                if (skipped.Count > 0) msg += $" {skipped.Count} entr{(skipped.Count == 1 ? "y was" : "ies were")} skipped: " + skipped[0];
                AccountMessage.Text = msg;
                foreach (var s in skipped) Log.Warn("Sync skipped: " + s);
            }
            catch (ApiException ex) when (ex.StatusCode == 401)
            {
                AppServices.Sessions.Remove(panel);
                RefreshAccountView();
                AccountMessage.Text = "Your session expired. Please sign in again.";
            }
            catch (ApiException ex)
            {
                AccountMessage.Text = "The server answered with an error (" + ex.StatusCode + "). Try again later.";
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                AccountMessage.Text = "Could not reach the server. Check your internet connection.";
            }
        }

        private async void OnSignOut(object sender, RoutedEventArgs e)
        {
            var panel = PanelId;
            var session = AppServices.Sessions.Get(panel);
            if (session == null) return;
            if (AppServices.Manager.ActiveProfile?.Source == panel && AppServices.Manager.State is ConnectionState.Connected or ConnectionState.Connecting)
            {
                Dialogs.Info(this, "Disconnect before signing out.");
                return;
            }
            try { await AppServices.Api.LogoutAsync(session.Token); }
            catch (Exception ex) when (ex is ApiException or HttpRequestException or TaskCanceledException) { /* local sign-out still proceeds */ }
            AppServices.Sessions.Remove(panel);
            AppServices.Profiles.RemoveBySource(panel);
            AccountText.Text = "";
            AccountMessage.Text = "Signed out.";
            RefreshAccountView();
        }

        // ------------------------------------------------------------------ settings

        private void LoadSettingsToUi()
        {
            var s = AppServices.Settings.Current;
            SetSocks.Text = s.SocksPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
            SetHttp.Text = s.HttpPort.ToString(System.Globalization.CultureInfo.InvariantCulture);
            SetEnableHttp.IsChecked = s.EnableHttpProxy;
            SetSysProxy.IsChecked = s.SetSystemProxy;
            SetDns.Text = s.Dns;
            SetMtu.Text = s.Mtu.ToString(System.Globalization.CultureInfo.InvariantCulture);
            SetBypass.Text = s.BypassNetworks;
            SetCloseToTray.IsChecked = s.CloseToTray;
            SetStartMin.IsChecked = s.StartMinimized;
            SetPingUrl.Text = s.PingTestUrl;
            SetSortPing.IsChecked = s.SortByPing;
            SetSlipMode.SelectedIndex = s.SlipResolverMode == "fast" ? 1 : s.SlipResolverMode == "reliable" ? 2 : 0;
            SetSlipTimeout.Text = s.SlipTimeoutSec.ToString(System.Globalization.CultureInfo.InvariantCulture);
            SetTheFeedConfig.Text = s.TheFeedServerConfig ?? "";
            SetTheFeedApiBase.Text = string.IsNullOrWhiteSpace(s.TheFeedApiBase) ? TheFeedProfile.DefaultApiBase : s.TheFeedApiBase;
            SetTheFeedAutoStart.IsChecked = s.TheFeedAutoStart;
            RefreshTheFeedManagementUi();
            LoadTirexDnsSettingsToUi(s);
            LoadUpdateSettings(s);
            // Xray / SlipNet now always run as a local proxy plus the Windows system proxy (VPN mode was removed from the UI).
            if (s.Mode != ConnectionMode.Proxy) { s.Mode = ConnectionMode.Proxy; AppServices.Settings.Save(); }
            SetDark.IsChecked = s.DarkTheme;
            UpdateModeHint();
            RefreshEngineStatus();
        }

        private void RefreshEngineStatus()
        {
            EngineStatus.Text = string.Join("\n", EngineCatalog.StatusLines());
        }

        private void OnDnsPreset(object sender, RoutedEventArgs e)
        {
            SetDns.Text = (sender as Button)?.Tag as string ?? "";
        }

        private async void OnTestPingUrl(object sender, RoutedEventArgs e)
        {
            var url = SetPingUrl.Text.Trim();
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttp && u.Scheme != Uri.UriSchemeHttps))
            {
                PingUrlResult.Text = "Invalid URL.";
                return;
            }
            PingUrlResult.Text = "Testing…";
            try
            {
                using var http = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromSeconds(8) };
                var sw = System.Diagnostics.Stopwatch.StartNew();
                using var resp = await http.GetAsync(u, System.Net.Http.HttpCompletionOption.ResponseHeadersRead);
                sw.Stop();
                PingUrlResult.Text = $"{(int)resp.StatusCode} · {sw.ElapsedMilliseconds} ms";
            }
            catch (Exception ex) when (ex is System.Net.Http.HttpRequestException or TaskCanceledException)
            {
                PingUrlResult.Text = "Failed: " + ex.Message;
            }
        }

        private static readonly string[] TirexQueryTypeChoices =
            { "TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A" };

        private void LoadTirexDnsSettingsToUi(AppSettings s)
        {
            var selected = (s.TirexDnsQueryTypes ?? "")
                .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(q => q.ToUpperInvariant()).ToList();
            SetTirexQueryTypes.Children.Clear();
            foreach (var choice in TirexQueryTypeChoices)
            {
                SetTirexQueryTypes.Children.Add(new System.Windows.Controls.Primitives.ToggleButton
                {
                    Content = choice,
                    Tag = choice,
                    IsChecked = selected.Contains(choice),
                    MinWidth = 64,
                    MinHeight = 38,
                    Margin = new Thickness(0, 0, 8, 8),
                    Padding = new Thickness(12, 6, 12, 6),
                });
            }
            SetTirexResolvers.Text = s.TirexDnsResolvers ?? "";
            SetTirexMtu.Text = s.TirexDnsMtu.ToString(System.Globalization.CultureInfo.InvariantCulture);
            SetTirexParallel.Text = s.TirexDnsParallel.ToString(System.Globalization.CultureInfo.InvariantCulture);
            SelectComboTag(SetTirexTcp, s.TirexDnsTcp);
            SelectComboTag(SetTirexMode, s.TirexDnsMode);
        }

        private static void SelectComboTag(ComboBox combo, string? tag)
        {
            foreach (var item in combo.Items.OfType<ComboBoxItem>())
                if ((item.Tag as string) == tag) { combo.SelectedItem = item; return; }
            combo.SelectedIndex = 0;
        }

        private string TirexQueryTypesFromUi() => string.Join(", ",
            SetTirexQueryTypes.Children
                .OfType<System.Windows.Controls.Primitives.ToggleButton>()
                .Where(b => b.IsChecked == true)
                .Select(b => b.Tag as string ?? ""));

        /// <summary>Writes the dedicated TIREXNET DNS settings into the selected profile (decoder rebuild).</summary>
        private void OnApplyTirexDnsSettings(object sender, RoutedEventArgs e)
        {
            var p = AppServices.Profiles.Selected;
            if (p == null || p.Engine != EngineKind.TirexNetDns)
            {
                Dialogs.Info(this, "Select a TIREXNET DNS profile first, then apply these settings to it.");
                return;
            }
            if (!StructuredDecoder.TryDecode(p.Raw, null, out var decoded, out var err) || decoded == null)
            {
                Dialogs.Error(this, err);
                return;
            }
            var values = new Dictionary<string, string>(decoded.Values);
            values["queryTypes"] = TirexQueryTypesFromUi();
            if (SetTirexResolvers.Text.Trim().Length > 0)
                values["resolvers"] = SetTirexResolvers.Text.Trim();
            values["mtu"] = SetTirexMtu.Text.Trim();
            values["dnsTcp"] = (SetTirexTcp.SelectedItem as ComboBoxItem)?.Tag as string ?? "auto";
            values["mode"] = (SetTirexMode.SelectedItem as ComboBoxItem)?.Tag as string ?? "nin";
            var result = decoded.Rebuild(values);
            if (!result.Ok || string.IsNullOrWhiteSpace(result.Raw))
            {
                Dialogs.Error(this, result.Error ?? "The settings could not be applied.");
                return;
            }
            p.Raw = result.Raw.Trim();
            AppServices.Profiles.Update(p);
            SettingsMessage.Text = $"TIREXNET DNS settings applied to \"{p.Name}\". Query types: {TirexQueryTypesFromUi()}.";
            SettingsMessage.Foreground = (Brush)FindResource("MintBrush");
            RefreshProfiles();
        }

        private void OnLoadTirexDnsSettings(object sender, RoutedEventArgs e)
        {
            var p = AppServices.Profiles.Selected;
            if (p == null || p.Engine != EngineKind.TirexNetDns ||
                !TirexNetDnsProfile.TryDecode(p.Raw, out var config, out _) || config == null)
            {
                Dialogs.Info(this, "Select a TIREXNET DNS profile first.");
                return;
            }
            var s = AppServices.Settings.Current;
            s.TirexDnsQueryTypes = string.Join(", ", config.QueryTypes);
            s.TirexDnsResolvers = string.Join("\n", config.Resolvers);
            s.TirexDnsMtu = config.Mtu;
            s.TirexDnsTcp = config.DnsTcp;
            s.TirexDnsMode = config.Mode;
            s.TirexDnsParallel = config.Parallel;
            LoadTirexDnsSettingsToUi(s);
        }

        private void OnSaveSettings(object sender, RoutedEventArgs e)
        {
            if (AppServices.Manager.State is ConnectionState.Connected or ConnectionState.Connecting)
            {
                SettingsMessage.Text = "Disconnect before changing settings.";
                SettingsMessage.Foreground = (Brush)FindResource("AmberBrush");
                return;
            }
            var cur = AppServices.Settings.Current;
            if (!int.TryParse(SetSocks.Text.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var socks) || !int.TryParse(SetHttp.Text.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var http) || !int.TryParse(SetMtu.Text.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var mtu))
            {
                SettingsMessage.Text = "Ports and MTU must be numbers.";
                SettingsMessage.Foreground = (Brush)FindResource("RedBrush");
                return;
            }
            var next = new AppSettings
            {
                Mode = ConnectionMode.Proxy,
                DarkTheme = cur.DarkTheme,
                SocksPort = socks,
                HttpPort = http,
                EnableHttpProxy = SetEnableHttp.IsChecked == true,
                SetSystemProxy = SetSysProxy.IsChecked == true,
                Dns = SetDns.Text.Trim(),
                Mtu = mtu,
                BypassNetworks = SetBypass.Text.Trim(),
                CloseToTray = SetCloseToTray.IsChecked == true,
                StartMinimized = SetStartMin.IsChecked == true,
                LastProfileId = cur.LastProfileId,
                PingTestUrl = SetPingUrl.Text.Trim(),
                SortByPing = SetSortPing.IsChecked == true,
                SlipResolverMode = SetSlipMode.SelectedIndex == 1 ? "fast" : SetSlipMode.SelectedIndex == 2 ? "reliable" : "default",
                SlipTimeoutSec = int.TryParse(SetSlipTimeout.Text.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var slipT) ? slipT : 0,
                TirexDnsQueryTypes = TirexQueryTypesFromUi(),
                TirexDnsResolvers = SetTirexResolvers.Text.Trim(),
                TirexDnsMtu = int.TryParse(SetTirexMtu.Text.Trim(), out var tirexMtu) ? tirexMtu : 0,
                TirexDnsTcp = (SetTirexTcp.SelectedItem as ComboBoxItem)?.Tag as string ?? "auto",
                TirexDnsMode = (SetTirexMode.SelectedItem as ComboBoxItem)?.Tag as string ?? "nin",
                TirexDnsParallel = int.TryParse(SetTirexParallel.Text.Trim(), out var tirexPar) ? tirexPar : 0,
                LastUpdateCheckUtc = cur.LastUpdateCheckUtc,
                TheFeedServerConfig = SetTheFeedConfig.Text.Trim(),
                TheFeedApiBase = SetTheFeedApiBase.Text.Trim(),
                TheFeedAutoStart = SetTheFeedAutoStart.IsChecked == true,
            };
            if (!ReadUpdateSettings(next, out var updateError))
            {
                SettingsMessage.Text = updateError;
                SettingsMessage.Foreground = (Brush)FindResource("RedBrush");
                return;
            }
            var errors = ConfigValidator.ValidateSettings(next);
            if (errors.Count > 0)
            {
                SettingsMessage.Text = string.Join("\n", errors);
                SettingsMessage.Foreground = (Brush)FindResource("RedBrush");
                return;
            }
            if (!string.Equals(cur.TheFeedServerConfig?.Trim(), next.TheFeedServerConfig,
                    StringComparison.Ordinal) &&
                TheFeedProfile.TryDecode(next.TheFeedServerConfig, out _, out _))
                TheFeedManagementStore.Default.Update(state =>
                    TheFeedConfigManager.Install(state, next.TheFeedServerConfig, enabled: true, out _));
            AppServices.Settings.Save(next);
            RefreshTheFeedManagementUi();
            SettingsMessage.Text = "Settings saved. They apply the next time you connect.";
            SettingsMessage.Foreground = (Brush)FindResource("MintBrush");
            UpdateModeHint();
        }

        // ------------------------------------------------------------------ logs

        private void OnLogLine(string line)
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                LogBox.AppendText(line + "\n");
                if (LogBox.Text.Length > 300_000) LogBox.Text = LogBox.Text[^150_000..];
                LogBox.ScrollToEnd();
            }));
        }

        private async void OnDiagnostics(object sender, RoutedEventArgs e)
        {
            // async void: nothing may escape, or an unexpected exception would reach the dispatcher.
            DiagButton.IsEnabled = false;
            DiagButton.Content = "Running…";
            try
            {
                var text = await DiagUtil.RunAsync();
                LogBox.AppendText("\n" + text + "\n");
                LogBox.ScrollToEnd();
            }
            catch (Exception ex)
            {
                Log.Error("Diagnostics display failed: " + ex);
                var msg = Redactor.Redact(ex.Message);
                LogBox.AppendText("\nDiagnostics could not be completed: " + msg + "\n");
                Dialogs.Error(this, "Diagnostics could not be completed.\n\n" + msg + "\n\nDetails were written to the log.");
            }
            finally
            {
                DiagButton.IsEnabled = true;
                DiagButton.Content = "Run diagnostics";
            }
        }

        private void OnCopyLogs(object sender, RoutedEventArgs e)
        {
            try { System.Windows.Clipboard.SetText(LogBox.Text); }
            catch (Exception ex) when (ex is COMException or System.Runtime.InteropServices.ExternalException) { /* clipboard busy */ }
        }

        private void OnClearLogs(object sender, RoutedEventArgs e)
        {
            Log.Clear();
            LogBox.Clear();
        }

        private void OnOpenLogFolder(object sender, RoutedEventArgs e)
        {
            try { Process.Start(new ProcessStartInfo("explorer.exe", AppPaths.LogDir) { UseShellExecute = true }); }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception) { Dialogs.Error(this, ex.Message); }
        }
    }
}
