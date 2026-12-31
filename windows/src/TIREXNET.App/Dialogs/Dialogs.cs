using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Media.Imaging;
using QRCoder;
using TIREXNET.Core;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;
using TIREXNET.Core.Services;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Effects;

namespace TIREXNET.UI
{
    /// <summary>
    /// Glass dialogs in the TIREXNET look (info, error, confirm and text prompt). They replace the native MessageBox so
    /// that every dialog uses the same palette, corner radii and animations as the main window.
    /// </summary>
    internal static partial class Dialogs
    {
        private enum Kind { Info, Error, Question }

        public static void Info(Window? owner, string message, string title = "TIREXNET") =>
            ShowMessage(owner, title, message, Kind.Info, false);

        public static void Error(Window? owner, string message, string title = "TIREXNET") =>
            ShowMessage(owner, title, message, Kind.Error, false);

        public static bool Confirm(Window? owner, string message, string title = "TIREXNET") =>
            ShowMessage(owner, title, message, Kind.Question, true);

        // ------------------------------------------------------------------ manual / decoded-profile form (shared renderer)

        /// <summary>One input per field, Android-style: labels, drop-downs for choices, fields that appear only when they apply, an "Advanced" section.</summary>
        private sealed class ManualForm
        {
            private readonly bool _readOnly;
            private Dictionary<string, string> _original = new Dictionary<string, string>(StringComparer.Ordinal);
            private readonly Dictionary<string, FieldSpec> _specs = new Dictionary<string, FieldSpec>(StringComparer.Ordinal);
            private readonly Dictionary<string, FrameworkElement> _rows = new Dictionary<string, FrameworkElement>(StringComparer.Ordinal);
            private readonly Dictionary<string, FrameworkElement> _inputs = new Dictionary<string, FrameworkElement>(StringComparer.Ordinal);
            private readonly StackPanel _main = new StackPanel();
            private readonly StackPanel _adv = new StackPanel();
            private readonly StackPanel _preserved = new StackPanel();
            private readonly Expander _expander;
            private readonly Expander _preservedExpander;
            private bool _loading;

            public UIElement Root { get; }

            public ManualForm(bool readOnly)
            {
                _readOnly = readOnly;
                _expander = new Expander { Header = "Advanced", Foreground = B("MutedBrush"), Margin = new Thickness(0, 6, 0, 0), Content = _adv };
                _preservedExpander = new Expander
                {
                    Header = "Advanced / Preserved fields",
                    Foreground = B("MutedBrush"),
                    Margin = new Thickness(0, 6, 0, 0),
                    Content = _preserved,
                };
                var root = new StackPanel();
                root.Children.Add(_main);
                root.Children.Add(_expander);
                root.Children.Add(_preservedExpander);
                Root = root;
            }

            public void Load(string protocol, Dictionary<string, string> values) =>
                Load(protocol, values, null);

            public void Load(string protocol, Dictionary<string, string> values, IReadOnlyList<FieldSpec>? fieldsOverride)
            {
                _loading = true;
                _original = new Dictionary<string, string>(values, StringComparer.Ordinal);
                _main.Children.Clear();
                _adv.Children.Clear();
                _preserved.Children.Clear();
                _rows.Clear();
                _inputs.Clear();
                _specs.Clear();
                var anyAdvanced = false;
                var anyPreserved = false;
                foreach (var spec in fieldsOverride ?? ManualProfile.Fields(protocol))
                {
                    _specs[spec.Key] = spec;
                    var value = values.TryGetValue(spec.Key, out var v) ? v ?? "" : spec.Default;
                    var panel = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
                    panel.Children.Add(new TextBlock
                    {
                        Text = spec.Label + (spec.Required ? " *" : ""),
                        Foreground = B("MutedBrush"),
                        FontSize = 12,
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(0, 0, 0, 4),
                    });
                    FrameworkElement input;
                    if (spec.Kind == FieldKind.ToggleSet)
                    {
                        // Toggle buttons: any subset, value keeps tap order.
                        var selected = value.Split(new[] { ',', ';', ' ' },
                            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                            .Select(x => x.ToUpperInvariant()).ToList();
                        var choices = spec.Choices.ToList();
                        foreach (var extra in selected)
                            if (!choices.Contains(extra)) choices.Add(extra);
                        var wrap = new WrapPanel();
                        var order = new List<string>(selected);
                        foreach (var choice in choices)
                        {
                            var toggle = new System.Windows.Controls.Primitives.ToggleButton
                            {
                                Content = choice,
                                IsChecked = selected.Contains(choice),
                                IsEnabled = !_readOnly,
                                MinWidth = 64,
                                MinHeight = 38,
                                Margin = new Thickness(0, 0, 8, 8),
                                Padding = new Thickness(12, 6, 12, 6),
                                FontSize = 13,
                                Tag = choice,
                            };
                            toggle.Checked += (_, _) =>
                            {
                                if (!order.Contains(choice)) order.Add(choice);
                                wrap.Tag = string.Join(", ", order);
                                OnChanged();
                            };
                            toggle.Unchecked += (_, _) =>
                            {
                                order.Remove(choice);
                                wrap.Tag = string.Join(", ", order);
                                OnChanged();
                            };
                            wrap.Children.Add(toggle);
                        }
                        wrap.Tag = string.Join(", ", order);
                        input = wrap;
                    }
                    else if (spec.Kind == FieldKind.Choice)
                    {
                        var items = spec.Choices.ToList();
                        if (!items.Contains(value)) items.Add(value);
                        var combo = new ComboBox { ItemsSource = items, SelectedItem = value, IsEnabled = !_readOnly, MinHeight = 38 };
                        combo.SelectionChanged += (_, _) => OnChanged();
                        input = combo;
                    }
                    else
                    {
                        // Secrets are masked by default with a Show/Hide reveal,
                        // in both edit and read-only mode.
                        var isSecret = spec.Kind == FieldKind.Secret && value.Length > 0;
                        var box = new TextBox
                        {
                            Text = isSecret ? "••••••••" : value,
                            Tag = isSecret ? value : null,
                            IsReadOnly = _readOnly || isSecret,
                            FontSize = 13,
                            MinHeight = 38,
                            TextWrapping = TextWrapping.Wrap,
                            VerticalContentAlignment = VerticalAlignment.Center,
                            FontFamily = new FontFamily("Segoe UI"),
                        };
                        if (spec.Kind == FieldKind.Multiline)
                        {
                            box.AcceptsReturn = true;
                            box.TextWrapping = TextWrapping.Wrap;
                            box.MinHeight = 72;
                            box.MaxHeight = 180;
                            box.VerticalContentAlignment = VerticalAlignment.Top;
                            box.VerticalScrollBarVisibility = ScrollBarVisibility.Auto;
                        }
                        if (!string.IsNullOrEmpty(spec.Hint)) box.ToolTip = spec.Hint;
                        box.TextChanged += (_, _) =>
                        {
                            if (box.Tag is string) box.Tag = box.Text;
                            OnChanged();
                        };
                        input = box;
                        if (isSecret)
                        {
                            var row = new Grid();
                            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                            Grid.SetColumn(box, 0);
                            row.Children.Add(box);
                            var reveal = new Button
                            {
                                Content = "Show",
                                Margin = new Thickness(8, 0, 0, 0),
                                MinWidth = 64,
                                Style = St("GhostButton"),
                            };
                            var shown = false;
                            reveal.Click += (_, _) =>
                            {
                                shown = !shown;
                                reveal.Content = shown ? "Hide" : "Show";
                                box.IsReadOnly = _readOnly || !shown;
                                box.Text = shown ? (box.Tag as string ?? "") : "••••••••";
                            };
                            Grid.SetColumn(reveal, 1);
                            row.Children.Add(reveal);
                            panel.Children.Add(row);
                            _rows[spec.Key] = panel;
                            _inputs[spec.Key] = input;
                            if (spec.Preserved) anyPreserved = true;
                            else if (spec.Advanced) anyAdvanced = true;
                            (spec.Preserved ? _preserved : spec.Advanced ? _adv : _main).Children.Add(panel);
                            continue;
                        }
                    }
                    panel.Children.Add(input);
                    if (!string.IsNullOrEmpty(spec.Hint) && spec.Kind != FieldKind.Choice && !_readOnly)
                        panel.Children.Add(new TextBlock { Text = spec.Hint, Foreground = B("DimBrush"), FontSize = 11, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 0) });
                    (spec.Preserved ? _preserved : spec.Advanced ? _adv : _main).Children.Add(panel);
                    _rows[spec.Key] = panel;
                    _inputs[spec.Key] = input;
                    if (spec.Preserved) anyPreserved = true;
                    else if (spec.Advanced) anyAdvanced = true;
                }
                _expander.Visibility = anyAdvanced ? Visibility.Visible : Visibility.Collapsed;
                _expander.IsExpanded = false;
                _preservedExpander.Visibility = anyPreserved ? Visibility.Visible : Visibility.Collapsed;
                _preservedExpander.IsExpanded = false;
                _loading = false;
                Refresh();
            }

            public Dictionary<string, string> Values()
            {
                var d = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (var kv in _inputs)
                {
                    if (_readOnly) { d[kv.Key] = _original.TryGetValue(kv.Key, out var o) ? o : ""; continue; }
                    d[kv.Key] = kv.Value is ComboBox c ? (c.SelectedItem as string ?? "")
                        : kv.Value is WrapPanel w ? (w.Tag as string ?? "")
                        : kv.Value is TextBox tb && tb.Tag is string secret && tb.Text == "••••••••" ? secret
                        : ((TextBox)kv.Value).Text;
                }
                return d;
            }

            private void OnChanged()
            {
                if (!_loading) Refresh();
            }

            private void Refresh()
            {
                var cur = Values();
                foreach (var kv in _rows)
                {
                    var spec = _specs[kv.Key];
                    kv.Value.Visibility = spec.ShowWhen == null || spec.ShowWhen(cur) ? Visibility.Visible : Visibility.Collapsed;
                }
            }

            public void ClearErrors()
            {
                foreach (var input in _inputs.Values)
                    if (input is Control c) c.ClearValue(Control.BorderBrushProperty);
            }

            public void MarkError(string? key)
            {
                if (key == null || !_inputs.TryGetValue(key, out var input)) return;
                if (input is Control control) control.BorderBrush = B("RedBrush");
                if (_specs[key].Preserved) _preservedExpander.IsExpanded = true;
                else if (_specs[key].Advanced) _expander.IsExpanded = true;
                input.Focus();
                input.BringIntoView();
            }
        }

        public sealed class ManualAddResult
        {
            public string Raw { get; set; } = "";
            /// <summary>File name for WireGuard / AmneziaWG text (the profile takes its name from it).</summary>
            public string FileName { get; set; } = "";
            public string Country { get; set; } = "";
            /// <summary>"" import as text, "dns" create a DNS-tunnel profile, "link" only show / copy the link (no Windows runtime).</summary>
            public string Kind { get; set; } = "";
            public string Note { get; set; } = "";
        }

        /// <summary>Android-style "Manual" entry: family chips, protocol chips, only the fields that protocol uses. Returns null when cancelled.</summary>
        public static ManualAddResult? AddManual(Window? owner)
        {
            var protocols = ManualProfile.Protocols;
            var groups = protocols.Select(x => x.Group).Distinct().ToList();
            var form = new ManualForm(false);
            var country = new TextBox { MaxLength = 2, Width = 70, HorizontalAlignment = HorizontalAlignment.Left, CharacterCasing = CharacterCasing.Upper };
            var error = new TextBlock { Foreground = B("RedBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0), Visibility = Visibility.Collapsed };
            var current = protocols[0].Id;
            var currentGroup = protocols[0].Group;
            var groupChips = new WrapPanel();
            var protoChips = new WrapPanel { Margin = new Thickness(0, 0, 0, 12) };

            Button Chip(string text, bool selected, RoutedEventHandler click)
            {
                var b = new Button
                {
                    Content = text,
                    Style = St(selected ? "NeonButton" : "GhostButton"),
                    Padding = new Thickness(14, 6, 14, 6),
                    Margin = new Thickness(0, 0, 8, 8),
                    FontSize = 12.5,
                };
                b.Click += click;
                return b;
            }

            void LoadProtocol(string next)
            {
                var old = form.Values();
                var fresh = ManualProfile.Defaults(next);
                foreach (var k in new[] { "name", "host" })
                    if (old.TryGetValue(k, out var ov) && ov.Length > 0 && fresh.ContainsKey(k)) fresh[k] = ov;
                current = next;
                form.Load(next, fresh);
                error.Visibility = Visibility.Collapsed;
            }

            void RebuildChips()
            {
                groupChips.Children.Clear();
                foreach (var g in groups)
                {
                    var group = g;
                    groupChips.Children.Add(Chip(group, group == currentGroup, (_, _) =>
                    {
                        currentGroup = group;
                        var first = protocols.First(x => x.Group == group).Id;
                        LoadProtocol(first);
                        RebuildChips();
                    }));
                }
                protoChips.Children.Clear();
                foreach (var pr in protocols.Where(x => x.Group == currentGroup))
                {
                    var id = pr.Id;
                    protoChips.Children.Add(Chip(pr.Label, id == current, (_, _) =>
                    {
                        LoadProtocol(id);
                        RebuildChips();
                    }));
                }
            }

            var stack = new StackPanel();
            stack.Children.Add(Caption("Family"));
            stack.Children.Add(groupChips);
            stack.Children.Add(Caption("Protocol"));
            stack.Children.Add(protoChips);
            stack.Children.Add(form.Root);
            var flag = Caption("Country code (optional, shows a flag)");
            flag.Margin = new Thickness(0, 6, 0, 4);
            stack.Children.Add(flag);
            stack.Children.Add(country);
            stack.Children.Add(error);
            var scroller = new ScrollViewer { Content = stack, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = Math.Min(560, Math.Max(240, SystemParameters.WorkArea.Height - 230)) };

            LoadProtocol(current);
            RebuildChips();

            ManualAddResult? result = null;
            var win = CreateShell(owner, "Add manually", 620, double.NaN, Kind.Info, scroller, out var buttons, out var closeWith);
            var cancel = new Button { Content = "Cancel", MinWidth = 96, Style = St("GhostButton"), IsCancel = true };
            var save = new Button { Content = "Save", MinWidth = 96, Style = St("NeonButton"), IsDefault = false };
            cancel.Click += (_, _) => closeWith(false);
            save.Click += (_, _) =>
            {
                form.ClearErrors();
                var r = ManualProfile.Build(current, form.Values());
                if (!r.Ok)
                {
                    error.Text = r.Error ?? "The values are not valid.";
                    error.Visibility = Visibility.Visible;
                    form.MarkError(r.ErrorKey);
                    return;
                }
                result = new ManualAddResult { Raw = r.Raw ?? "", FileName = r.FileName, Country = country.Text.Trim(), Kind = r.Kind, Note = r.Note };
                closeWith(true);
            };
            buttons.Children.Add(cancel);
            buttons.Children.Add(save);
            win.ShowDialog();
            return result;
        }

        /// <summary>
        /// Android-style field editor for a decoded Xray link: Address, Port, UUID, transport, TLS… Returns the updated link, or null if cancelled.
        /// In read-only mode secrets are masked.
        /// </summary>
        public static string? EditXrayFields(Window? owner, XrayEndpoint ep, bool readOnly)
        {
            var protocol = ManualProfile.IsXray(ep.Protocol ?? "") ? ep.Protocol! : "vless";
            var form = new ManualForm(readOnly);
            form.Load(protocol, ManualProfile.FromEndpoint(ep));
            var error = new TextBlock { Foreground = B("RedBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0), Visibility = Visibility.Collapsed };
            var stack = new StackPanel();
            stack.Children.Add(form.Root);
            stack.Children.Add(error);
            var scroller = new ScrollViewer { Content = stack, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = Math.Min(560, Math.Max(240, SystemParameters.WorkArea.Height - 230)) };

            string? result = null;
            var win = CreateShell(owner, readOnly ? "Profile details" : "Edit profile", 580, double.NaN, Kind.Info, scroller, out var buttons, out var closeWith);
            if (readOnly)
            {
                var ok = new Button { Content = "Close", MinWidth = 96, Style = St("NeonButton"), IsDefault = true, IsCancel = true };
                ok.Click += (_, _) => closeWith(true);
                buttons.Children.Add(ok);
            }
            else
            {
                var cancel = new Button { Content = "Cancel", MinWidth = 96, Style = St("GhostButton"), IsCancel = true };
                var save = new Button { Content = "Save", MinWidth = 96, Style = St("NeonButton") };
                cancel.Click += (_, _) => closeWith(false);
                save.Click += (_, _) =>
                {
                    form.ClearErrors();
                    var r = ManualProfile.Build(protocol, form.Values());
                    if (!r.Ok)
                    {
                        error.Text = r.Error ?? "The values are not valid.";
                        error.Visibility = Visibility.Visible;
                        form.MarkError(r.ErrorKey);
                        return;
                    }
                    result = r.Raw;
                    closeWith(true);
                };
                buttons.Children.Add(cancel);
                buttons.Children.Add(save);
            }
            win.ShowDialog();
            return result;
        }


        /// <summary>
        /// Structured decoder editor for every format: each part of the config is its own
        /// field, unknown parts live under "Advanced / Preserved fields" and are kept on save.
        /// Returns the rebuilt config, or null when cancelled.
        /// </summary>
        public static ManualResult? EditStructured(Window? owner, DecodedProfile decoded, bool readOnly,
            string saveLabel = "Save", string? title = null)
        {
            var form = new ManualForm(readOnly);
            form.Load(decoded.ProtocolId, new Dictionary<string, string>(decoded.Values), decoded.Fields);
            var error = new TextBlock { Foreground = B("RedBrush"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0), Visibility = Visibility.Collapsed };
            var stack = new StackPanel();
            var head = Caption(decoded.Label + " — every part of this config is shown below. " +
                "Unknown or extra parts are kept under \"Advanced / Preserved fields\".");
            head.Margin = new Thickness(0, 0, 0, 12);
            stack.Children.Add(head);
            if (!string.IsNullOrEmpty(decoded.Note))
            {
                var note = Caption(decoded.Note);
                note.Margin = new Thickness(0, 0, 0, 12);
                stack.Children.Add(note);
            }
            stack.Children.Add(form.Root);
            stack.Children.Add(error);
            var scroller = new ScrollViewer
            {
                Content = stack,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                MaxHeight = Math.Min(600, Math.Max(260, SystemParameters.WorkArea.Height - 230)),
            };

            ManualResult? result = null;
            var win = CreateShell(owner,
                title ?? (readOnly ? "Profile details · " + decoded.Label : "Edit profile · " + decoded.Label),
                640, double.NaN, Kind.Info, scroller, out var buttons, out var closeWith);
            if (readOnly)
            {
                var ok = new Button { Content = "Close", MinWidth = 96, Style = St("NeonButton"), IsDefault = true, IsCancel = true };
                ok.Click += (_, _) => closeWith(true);
                buttons.Children.Add(ok);
            }
            else
            {
                var cancel = new Button { Content = "Cancel", MinWidth = 96, Style = St("GhostButton"), IsCancel = true };
                var save = new Button { Content = saveLabel, MinWidth = 120, Style = St("NeonButton") };
                cancel.Click += (_, _) => closeWith(false);
                save.Click += (_, _) =>
                {
                    form.ClearErrors();
                    var r = decoded.Rebuild(form.Values());
                    if (!r.Ok)
                    {
                        error.Text = r.Error ?? "The values are not valid.";
                        error.Visibility = Visibility.Visible;
                        form.MarkError(r.ErrorKey);
                        return;
                    }
                    result = r;
                    closeWith(true);
                };
                buttons.Children.Add(cancel);
                buttons.Children.Add(save);
            }
            win.ShowDialog();
            return result;
        }

        // ------------------------------------------------------------------ share / export

        /// <summary>Share a profile: Normal share, Protected share (recipient cannot view/edit the config), or the plain config; copy, save or show a QR code. The chosen mode applies to the link, the saved file and the QR code alike.</summary>
        public static void Share(Window? owner, Profile p)
        {
            var rbNormal = new RadioButton { Content = "Normal share — the recipient can edit, duplicate and re-share", IsChecked = true, GroupName = "sharemode", Foreground = B("TextBrush"), Margin = new Thickness(0, 0, 0, 6) };
            var rbProtected = new RadioButton { Content = "Protected share — recipient cannot view or edit the config (only connect / disconnect / delete)", GroupName = "sharemode", Foreground = B("TextBrush"), Margin = new Thickness(0, 0, 0, 6) };
            var rbPlain = new RadioButton { Content = "Plain configuration — NOT encrypted, works in other clients", GroupName = "sharemode", Foreground = B("TextBrush"), Margin = new Thickness(0, 0, 0, 10) };
            var box = new TextBox
            {
                IsReadOnly = true,
                TextWrapping = TextWrapping.Wrap,
                Height = 96,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            };
            var note = Caption("");
            note.Margin = new Thickness(0, 8, 0, 8);
            note.FontSize = 11.5;
            var qrImage = new Image { Width = 260, Height = 260, Visibility = Visibility.Collapsed, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 8, 0, 0) };
            var qrHost = new Border { Background = Brushes.White, Padding = new Thickness(8), CornerRadius = new CornerRadius(8), Visibility = Visibility.Collapsed, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 10, 0, 0), Child = qrImage };

            void Refresh()
            {
                qrHost.Visibility = Visibility.Collapsed;
                qrImage.Visibility = Visibility.Collapsed;
                try
                {
                    if (rbPlain.IsChecked == true)
                    {
                        box.Text = p.Raw;
                        note.Text = "The configuration is shown and saved exactly as stored. Anyone who gets it can use your server. Keep it private.";
                    }
                    else
                    {
                        var prot = rbProtected.IsChecked == true;
                        box.Text = ShareExport.CreateLink(p, protectedShare: prot);
                        note.Text = prot
                            ? "PROTECTED share is ON: the recipient can only connect, disconnect and delete. Edit / view config, copy and re-share stay locked for them (app-level lock). The same protection applies to the QR code and the saved file."
                            : "Normal share (protection OFF): sensitive fields are encrypted, but the recipient can edit, copy and re-share this profile.";
                    }
                }
                catch (Exception ex) when (ex is ShareException or InvalidOperationException or ArgumentException)
                {
                    box.Text = "";
                    note.Text = ex.Message;
                }
            }
            rbNormal.Checked += (_, _) => Refresh();
            rbProtected.Checked += (_, _) => Refresh();
            rbPlain.Checked += (_, _) => Refresh();

            var actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 2) };
            var copy = new Button { Content = "Copy", Style = St("NeonButton"), MinWidth = 90 };
            var save = new Button { Content = "Save as file…", Style = St("GhostButton") };
            var qr = new Button { Content = "Show QR code", Style = St("GhostButton") };
            actions.Children.Add(copy);
            actions.Children.Add(save);
            actions.Children.Add(qr);

            Window? win = null;
            copy.Click += (_, _) =>
            {
                if (box.Text.Length == 0) return;
                try { Clipboard.SetText(box.Text); note.Text = "Copied to the clipboard."; }
                catch (System.Runtime.InteropServices.ExternalException) { Error(win, "The clipboard could not be written. Try again."); }
            };
            save.Click += (_, _) =>
            {
                if (box.Text.Length == 0) return;
                var plain = rbPlain.IsChecked == true;
                if (plain && !Confirm(win, "The saved file is NOT encrypted and contains your connection secrets. Keep it safe.\n\nContinue?")) return;
                var dlg = new Microsoft.Win32.SaveFileDialog
                {
                    Title = "Save profile",
                    FileName = plain ? ProfileStore.ExportFileName(p) : (ProfileStore.ExportFileName(p).Split('.')[0] + ".tirexnet.txt"),
                };
                if (dlg.ShowDialog(win) != true) return;
                try { File.WriteAllText(dlg.FileName, box.Text); }
                catch (IOException ex) { Error(win, "Could not write the file: " + ex.Message); }
                catch (UnauthorizedAccessException ex) { Error(win, "Could not write the file: " + ex.Message); }
            };
            qr.Click += (_, _) =>
            {
                if (box.Text.Length == 0) return;
                if (box.Text.Length > ShareExport.QrMaxChars)
                {
                    Info(win, "This profile is too large for a reliable QR code. Use Copy or Save as file instead.");
                    return;
                }
                try
                {
                    using var generator = new QRCodeGenerator();
                    using var data = generator.CreateQrCode(box.Text, QRCodeGenerator.ECCLevel.L);
                    var png = new PngByteQRCode(data).GetGraphic(8);
                    var bmp = new BitmapImage();
                    bmp.BeginInit();
                    bmp.CacheOption = BitmapCacheOption.OnLoad;
                    bmp.StreamSource = new MemoryStream(png);
                    bmp.EndInit();
                    bmp.Freeze();
                    qrImage.Source = bmp;
                    qrImage.Visibility = Visibility.Visible;
                    qrHost.Visibility = Visibility.Visible;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    Log.Warn("QR code failed: " + ex.GetType().Name);
                    Info(win, "The QR code could not be generated. Use Copy or Save as file instead.");
                }
            };

            var stack = new StackPanel();
            stack.Children.Add(Caption("How do you want to share \"" + p.Name + "\"?"));
            stack.Children.Add(new Border { Height = 8 });
            stack.Children.Add(rbNormal);
            stack.Children.Add(rbProtected);
            stack.Children.Add(rbPlain);
            stack.Children.Add(box);
            stack.Children.Add(note);
            stack.Children.Add(actions);
            stack.Children.Add(qrHost);
            var scroller = new ScrollViewer { Content = stack, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = Math.Min(560, Math.Max(240, SystemParameters.WorkArea.Height - 230)) };

            win = CreateShell(owner, "Share profile", 600, double.NaN, Kind.Info, scroller, out var buttons, out var closeWith);
            var close = new Button { Content = "Close", MinWidth = 96, Style = St("GhostButton"), IsCancel = true, IsDefault = true };
            close.Click += (_, _) => closeWith(true);
            buttons.Children.Add(close);
            Refresh();
            win.ShowDialog();
        }

        /// <summary>Field editor for plain SlipNet profiles (after slipnet-enc:// decrypt).</summary>
        public static string? EditSlipNetFields(Window? owner, SlipNetProfile sn, bool readOnly)
        {
            var fields = new (string Label, string Key, string Value)[]
            {
                ("Name", "Name", sn.Name ?? ""),
                ("Tunnel type", "TunnelType", sn.TunnelType ?? ""),
                ("Domain / zone", "Domain", sn.Domain ?? ""),
                ("Resolvers (host:port,...)", "Resolvers", sn.Resolvers ?? ""),
                ("SSH host", "SshHost", sn.SshHost ?? ""),
                ("DoH URL", "DohUrl", sn.DohUrl ?? ""),
                ("VLESS CDN IP", "VlessCdnIp", sn.VlessCdnIp ?? ""),
            };
            var boxes = new Dictionary<string, TextBox>(StringComparer.Ordinal);
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(170) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            for (var i = 0; i < fields.Length; i++)
            {
                grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var (label, key, value) = fields[i];
                var lab = new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 4, 10, 4), FontSize = 12.5 };
                try { lab.Foreground = B("MutedBrush"); } catch { }
                Grid.SetRow(lab, i); Grid.SetColumn(lab, 0); grid.Children.Add(lab);
                var box = new TextBox { Text = value, IsReadOnly = readOnly, Margin = new Thickness(0, 3, 0, 3), FontSize = 13 };
                Grid.SetRow(box, i); Grid.SetColumn(box, 1); grid.Children.Add(box);
                boxes[key] = box;
            }
            var scroller = new ScrollViewer { Content = grid, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = Math.Min(560, Math.Max(240, SystemParameters.WorkArea.Height - 230)) };
            string? result = null;
            var win = CreateShell(owner, readOnly ? "SlipNet details" : "Edit SlipNet fields", 560, double.NaN, Kind.Info, scroller, out var buttons, out var closeWith);
            if (readOnly)
            {
                var ok = new Button { Content = "Close", MinWidth = 96, Style = St("NeonButton"), IsDefault = true, IsCancel = true };
                ok.Click += (_, _) => closeWith(true);
                buttons.Children.Add(ok);
            }
            else
            {
                var cancel = new Button { Content = "Cancel", MinWidth = 96, Style = St("GhostButton"), IsCancel = true };
                var save = new Button { Content = "Save", MinWidth = 96, Style = St("NeonButton"), IsDefault = true };
                cancel.Click += (_, _) => closeWith(false);
                save.Click += (_, _) =>
                {
                    var name = boxes["Name"].Text.Trim();
                    var tunnel = boxes["TunnelType"].Text.Trim();
                    var domain = boxes["Domain"].Text.Trim();
                    var resolvers = boxes["Resolvers"].Text.Trim();
                    var ssh = boxes["SshHost"].Text.Trim();
                    var doh = boxes["DohUrl"].Text.Trim();
                    var cdn = boxes["VlessCdnIp"].Text.Trim();
                    var f = sn.Fields != null && sn.Fields.Length >= 12 ? (string[])sn.Fields.Clone() : new string[Math.Max(65, 12)];
                    for (var i = 0; i < f.Length; i++) if (f[i] == null) f[i] = "";
                    if (f.Length < 12) { var nf = new string[12]; for (var i = 0; i < 12; i++) nf[i] = i < f.Length ? f[i] ?? "" : ""; f = nf; }
                    f[0] = string.IsNullOrEmpty(sn.Version) ? "18" : sn.Version;
                    f[1] = tunnel;
                    f[2] = string.IsNullOrEmpty(name) ? "SlipNet" : name;
                    f[3] = domain;
                    f[4] = resolvers;
                    if (f.Length > 19) f[19] = ssh;
                    if (f.Length > 21) f[21] = doh;
                    if (f.Length > 64) f[64] = cdn;
                    var joined = string.Join("|", f);
                    result = "slipnet://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(joined)).TrimEnd('=');
                    closeWith(true);
                };
                buttons.Children.Add(cancel);
                buttons.Children.Add(save);
            }
            win.ShowDialog();
            return result;
        }

        /// <summary>Shows a text prompt (Add link / Edit profile / Rename). Returns null when cancelled.</summary>
        public static string? Prompt(Window? owner, string title, string message, string initial = "", bool multiline = false)
        {
            var box = new TextBox
            {
                Text = initial ?? "",
                AcceptsReturn = multiline,
                TextWrapping = multiline ? TextWrapping.NoWrap : TextWrapping.Wrap,
                VerticalScrollBarVisibility = multiline ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled,
                HorizontalScrollBarVisibility = multiline ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled,
                FontFamily = multiline ? new FontFamily("Consolas") : new FontFamily("Segoe UI"),
                FontSize = multiline ? 12.5 : 14,
                VerticalContentAlignment = multiline ? VerticalAlignment.Top : VerticalAlignment.Center,
            };
            var body = new Grid();
            body.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            body.RowDefinitions.Add(new RowDefinition { Height = multiline ? new GridLength(1, GridUnitType.Star) : GridLength.Auto });
            var text = Caption(message);
            text.Margin = new Thickness(0, 0, 0, 12);
            body.Children.Add(text);
            Grid.SetRow(box, 1);
            body.Children.Add(box);
            if (!multiline) box.MinHeight = 40;

            string? result = null;
            var win = CreateShell(owner, title, multiline ? 720 : 520, multiline ? 540 : double.NaN, Kind.Info, body, out var buttons, out var closeWith);
            var ok = (Button)new Button { Content = "OK", MinWidth = 96, Style = St("NeonButton"), IsDefault = !multiline };
            var cancel = new Button { Content = "Cancel", MinWidth = 96, Style = St("GhostButton"), IsCancel = true };
            ok.Click += (_, _) => { result = box.Text; closeWith(true); };
            cancel.Click += (_, _) => closeWith(false);
            buttons.Children.Add(cancel);
            buttons.Children.Add(ok);
            win.Loaded += (_, _) => { box.Focus(); box.SelectAll(); };
            win.ShowDialog();
            return result;
        }

        /// <summary>Username/password page shown when a secure-tunnel profile is added. Returns null when cancelled.</summary>
        public static (string User, string Pass)? Credentials(Window? owner, string profileName)
        {
            var user = new TextBox { MinHeight = 40, FontSize = 14, VerticalContentAlignment = VerticalAlignment.Center };
            var pass = new PasswordBox { MinHeight = 40, FontSize = 14, VerticalContentAlignment = VerticalAlignment.Center };
            var body = new StackPanel();
            var head = Caption("Sign in for \"" + profileName + "\"");
            head.Margin = new Thickness(0, 0, 0, 12);
            body.Children.Add(head);
            body.Children.Add(Caption("Username"));
            user.Margin = new Thickness(0, 4, 0, 10);
            body.Children.Add(user);
            body.Children.Add(Caption("Password"));
            pass.Margin = new Thickness(0, 4, 0, 0);
            body.Children.Add(pass);

            (string, string)? result = null;
            var win = CreateShell(owner, "TIREXNET · Account", 480, double.NaN, Kind.Info, body, out var buttons, out var closeWith);
            var ok = new Button { Content = "Save", MinWidth = 96, Style = St("NeonButton"), IsDefault = true };
            var cancel = new Button { Content = "Cancel", MinWidth = 96, Style = St("GhostButton"), IsCancel = true };
            ok.Click += (_, _) =>
            {
                if (string.IsNullOrWhiteSpace(user.Text) || pass.Password.Length == 0) return;
                result = (user.Text.Trim(), pass.Password);
                closeWith(true);
            };
            cancel.Click += (_, _) => closeWith(false);
            buttons.Children.Add(cancel);
            buttons.Children.Add(ok);
            win.Loaded += (_, _) => user.Focus();
            win.ShowDialog();
            return result;
        }

        // ------------------------------------------------------------------ internals

        private static bool ShowMessage(Window? owner, string title, string message, Kind kind, bool confirm)
        {
            var text = new TextBlock
            {
                Text = message,
                TextWrapping = TextWrapping.Wrap,
                Foreground = B("TextBrush"),
                FontSize = 13.5,
                LineHeight = 20,
            };
            var scroller = new ScrollViewer { Content = text, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = 340 };
            var win = CreateShell(owner, title, 480, double.NaN, kind, scroller, out var buttons, out var closeWith);
            var answer = false;
            if (confirm)
            {
                var no = new Button { Content = "No", MinWidth = 96, Style = St("GhostButton"), IsCancel = true };
                var yes = new Button { Content = "Yes", MinWidth = 96, Style = St("NeonButton"), IsDefault = true };
                no.Click += (_, _) => closeWith(false);
                yes.Click += (_, _) => { answer = true; closeWith(true); };
                buttons.Children.Add(no);
                buttons.Children.Add(yes);
            }
            else
            {
                var ok = new Button { Content = "OK", MinWidth = 96, Style = St("NeonButton"), IsDefault = true, IsCancel = true };
                ok.Click += (_, _) => closeWith(true);
                buttons.Children.Add(ok);
            }
            win.ShowDialog();
            return answer;
        }

        private static Window CreateShell(Window? owner, string title, double width, double height, Kind kind, UIElement content,
            out WrapPanel buttons, out Action<bool> closeWith)
        {
            var accent = kind switch { Kind.Error => "RedBrush", Kind.Question => "AmberBrush", _ => "CyanBrush" };
            var accentBrush = B(accent);
            var accentColor = ((SolidColorBrush)accentBrush).Color;

            var win = new Window
            {
                WindowStyle = WindowStyle.None,
                AllowsTransparency = true,
                Background = Brushes.Transparent,
                ShowInTaskbar = false,
                ResizeMode = ResizeMode.NoResize,
                Title = title,
                FontFamily = new FontFamily("Segoe UI"),
                Width = Math.Min(width + 36, SystemParameters.WorkArea.Width - 24),
                MaxHeight = SystemParameters.WorkArea.Height - 24,
                SizeToContent = double.IsNaN(height) ? SizeToContent.Height : SizeToContent.Manual,
                WindowStartupLocation = WindowStartupLocation.CenterScreen,
            };
            if (!double.IsNaN(height)) win.Height = height + 36;
            if (owner != null && owner.IsVisible)
            {
                win.Owner = owner;
                win.WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }

            var scale = new ScaleTransform(0.96, 0.96);
            var card = new Border
            {
                Margin = new Thickness(18),
                CornerRadius = new CornerRadius(20),
                Background = B("GlassStrongBrush"),
                BorderBrush = B("StrokeBrush"),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(22, 18, 22, 18),
                RenderTransformOrigin = new Point(0.5, 0.5),
                RenderTransform = scale,
            };
            // The glass gradient is translucent; give the dialog an opaque navy base so text stays readable over any window.
            var root = new Border
            {
                CornerRadius = new CornerRadius(20),
                Background = B("Bg1"),
                Margin = new Thickness(18),
                Effect = new DropShadowEffect { BlurRadius = 26, ShadowDepth = 6, Opacity = 0.55, Color = Colors.Black },
            };
            card.Margin = new Thickness(0);
            root.Child = card;

            var grid = new Grid();
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var header = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 14), Background = Brushes.Transparent };
            var glyph = new System.Windows.Shapes.Path
            {
                Stroke = accentBrush,
                StrokeThickness = 2,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round,
                Stretch = Stretch.None,
                Data = Geometry.Parse(kind switch
                {
                    Kind.Error => "M12,6.5 V13 M12,17 H12.01",
                    Kind.Question => "M9.3,9.2 A2.8,2.8 0 1 1 12,12.4 V13.6 M12,17.2 H12.01",
                    _ => "M12,10.5 V17 M12,7 H12.01",
                }),
            };
            var glyphHost = new Canvas { Width = 24, Height = 24 };
            glyphHost.Children.Add(glyph);
            var badge = new Grid { Width = 36, Height = 36 };
            badge.Children.Add(new System.Windows.Shapes.Ellipse
            {
                Fill = new SolidColorBrush(Color.FromArgb(40, accentColor.R, accentColor.G, accentColor.B)),
                Stroke = new SolidColorBrush(Color.FromArgb(150, accentColor.R, accentColor.G, accentColor.B)),
                StrokeThickness = 1.5,
            });
            glyphHost.HorizontalAlignment = HorizontalAlignment.Center;
            glyphHost.VerticalAlignment = VerticalAlignment.Center;
            badge.Children.Add(glyphHost);
            header.Children.Add(badge);
            header.Children.Add(new TextBlock
            {
                Text = title,
                TextWrapping = TextWrapping.Wrap,
                Foreground = B("TextBrush"),
                FontSize = 17,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(12, 0, 0, 0),
            });
            header.MouseLeftButtonDown += (_, e) =>
            {
                try { win.DragMove(); }
                catch (InvalidOperationException) { /* button released before the drag started */ }
            };
            grid.Children.Add(header);

            Grid.SetRow((FrameworkElement)content, 1);
            grid.Children.Add(content);

            buttons = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
            Grid.SetRow(buttons, 2);
            grid.Children.Add(buttons);
            card.Child = grid;

            win.Content = root;
            win.Opacity = 0;
            win.Loaded += (_, _) =>
            {
                win.BeginAnimation(UIElement.OpacityProperty, new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(150)));
                var a = new DoubleAnimation(0.96, 1, TimeSpan.FromMilliseconds(180)) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut } };
                scale.BeginAnimation(ScaleTransform.ScaleXProperty, a);
                scale.BeginAnimation(ScaleTransform.ScaleYProperty, a);
            };
            win.PreviewKeyDown += (_, e) =>
            {
                if (e.Key == Key.Escape) { win.DialogResult = false; e.Handled = true; }
            };
            closeWith = ok =>
            {
                try { win.DialogResult = ok; }
                catch (InvalidOperationException) { win.Close(); }
            };
            return win;
        }

        private static TextBlock Caption(string text) => new TextBlock
        {
            Text = text,
            TextWrapping = TextWrapping.Wrap,
            Foreground = B("MutedBrush"),
            FontSize = 13,
        };

        private static Brush B(string key) => (Brush)Application.Current.FindResource(key);

        private static Style St(string key) => (Style)Application.Current.FindResource(key);
    }
}
