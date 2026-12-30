using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using FlashCap;
using TIREXNET.Core.Parsing;

namespace TIREXNET.UI
{
    internal static partial class Dialogs
    {
        /// <summary>
        /// Add a profile by QR code: scan an image file, paste an image, or use the webcam.
        /// Returns the decoded text (a config link) or null when cancelled. The caller shows
        /// the structured decoder before saving, so nothing is stored sight-unseen.
        /// </summary>
        public static string? ScanQr(Window? owner)
        {
            var status = new TextBlock
            {
                Text = "Choose an image with a QR code, paste one, or start the webcam. " +
                       "VLESS, tirexnet:// and every other supported config can be scanned.",
                Foreground = B("MutedBrush"),
                TextWrapping = TextWrapping.Wrap,
                FontSize = 13,
                Margin = new Thickness(0, 0, 0, 12),
            };
            var preview = new System.Windows.Controls.Image
            {
                Height = 300,
                Stretch = System.Windows.Media.Stretch.Uniform,
                Visibility = Visibility.Collapsed,
            };
            var previewHost = new Border
            {
                Background = B("Bg1"),
                BorderBrush = B("StrokeBrush"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10),
                MinHeight = 180,
                Margin = new Thickness(0, 0, 0, 12),
                Child = preview,
            };
            var placeholder = new TextBlock
            {
                Text = "QR preview",
                Foreground = B("DimBrush"),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                FontSize = 14,
            };
            var previewGrid = new Grid();
            previewGrid.Children.Add(placeholder);
            previewGrid.Children.Add(preview);
            previewHost.Child = previewGrid;

            var actions = new WrapPanel();
            var fromImage = new Button { Content = "Scan from image…", Style = St("NeonButton"), MinWidth = 150 };
            var paste = new Button { Content = "Paste image", Style = St("GhostButton"), MinWidth = 120 };
            var webcam = new Button { Content = "Start webcam", Style = St("GhostButton"), MinWidth = 130 };
            actions.Children.Add(fromImage);
            actions.Children.Add(paste);
            actions.Children.Add(webcam);

            var stack = new StackPanel();
            stack.Children.Add(status);
            stack.Children.Add(previewHost);
            stack.Children.Add(actions);
            var scroller = new ScrollViewer
            {
                Content = stack,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                MaxHeight = Math.Min(640, Math.Max(300, SystemParameters.WorkArea.Height - 200)),
            };

            string? result = null;
            var win = CreateShell(owner, "Scan QR code", 620, double.NaN, Kind.Info, scroller,
                out var buttons, out var closeWith);
            var cancel = new Button { Content = "Cancel", MinWidth = 96, Style = St("GhostButton"), IsCancel = true };
            buttons.Children.Add(cancel);

            CaptureDevice? device = null;
            var stopping = false;
            var lastDecode = DateTime.MinValue;
            var decodeBusy = 0;

            void SetStatus(string text, bool error = false)
            {
                status.Text = text;
                status.Foreground = B(error ? "RedBrush" : "MutedBrush");
            }

            void ShowPreview(Bitmap bitmap)
            {
                try
                {
                    using var ms = new MemoryStream();
                    bitmap.Save(ms, System.Drawing.Imaging.ImageFormat.Png);
                    ms.Position = 0;
                    var image = new BitmapImage();
                    image.BeginInit();
                    image.CacheOption = BitmapCacheOption.OnLoad;
                    image.StreamSource = ms;
                    image.EndInit();
                    image.Freeze();
                    preview.Source = image;
                    preview.Visibility = Visibility.Visible;
                    placeholder.Visibility = Visibility.Collapsed;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Preview is best-effort; decoding already happened.
                }
            }

            bool AcceptText(string? text, string source)
            {
                if (string.IsNullOrWhiteSpace(text))
                {
                    SetStatus($"No QR code was found in {source}. Try a sharper, larger image with the whole code visible.", error: true);
                    return false;
                }
                var trimmed = text.Trim();
                var structured = StructuredDecoder.TryDecode(trimmed, null, out _, out var decodeError);
                var parsed = ProfileParser.ParseText(trimmed, null);
                if (!structured && parsed.Profiles.Count == 0)
                {
                    var why = parsed.Errors.FirstOrDefault() ?? decodeError;
                    SetStatus("The QR code was read, but it is not a supported config. " + why, error: true);
                    return false;
                }
                result = trimmed;
                closeWith(true);
                return true;
            }

            void DecodeBitmap(Bitmap bitmap, string source)
            {
                ShowPreview(bitmap);
                string? text;
                try { text = DecodeQr(bitmap); }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    SetStatus("That image could not be read: " + ex.Message, error: true);
                    return;
                }
                AcceptText(text, source);
            }

            fromImage.Click += (_, _) =>
            {
                var dlg = new Microsoft.Win32.OpenFileDialog
                {
                    Title = "Choose an image with a QR code",
                    Filter = "Images (*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.tif;*.tiff)|*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.tif;*.tiff|All files (*.*)|*.*",
                };
                if (dlg.ShowDialog(win) != true) return;
                try
                {
                    var info = new FileInfo(dlg.FileName);
                    if (info.Length > 25_000_000)
                    {
                        SetStatus("That image file is too large (over 25 MB).", error: true);
                        return;
                    }
                    using var bitmap = new Bitmap(dlg.FileName);
                    DecodeBitmap(bitmap, "that image");
                }
                catch (Exception ex) when (ex is IOException or ArgumentException or UnauthorizedAccessException)
                {
                    SetStatus("The image could not be opened: " + ex.Message, error: true);
                }
            };

            paste.Click += (_, _) =>
            {
                try
                {
                    if (!Clipboard.ContainsImage())
                    {
                        SetStatus("The clipboard has no image. Copy a QR image first, then paste it here.", error: true);
                        return;
                    }
                    var source = Clipboard.GetImage();
                    if (source == null)
                    {
                        SetStatus("The clipboard image could not be read.", error: true);
                        return;
                    }
                    using var ms = new MemoryStream();
                    var encoder = new PngBitmapEncoder();
                    encoder.Frames.Add(BitmapFrame.Create(source));
                    encoder.Save(ms);
                    ms.Position = 0;
                    using var bitmap = new Bitmap(ms);
                    DecodeBitmap(bitmap, "the pasted image");
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    SetStatus("The clipboard image could not be read: " + ex.Message, error: true);
                }
            };

            async Task StopWebcamAsync()
            {
                var current = device;
                device = null;
                if (current == null) return;
                try { await current.StopAsync(); } catch { /* already stopped */ }
                try { current.Dispose(); } catch { /* already disposed */ }
            }

            webcam.Click += async (_, _) =>
            {
                if (device != null)
                {
                    stopping = true;
                    webcam.IsEnabled = false;
                    await StopWebcamAsync();
                    webcam.Content = "Start webcam";
                    webcam.IsEnabled = true;
                    SetStatus("Webcam stopped. You can scan from an image instead.");
                    return;
                }
                webcam.IsEnabled = false;
                SetStatus("Looking for a webcam…");
                try
                {
                    var devices = new CaptureDevices();
                    var descriptors = devices.EnumerateDescriptors()
                        .Where(d => d.Characteristics.Length > 0)
                        .ToList();
                    if (descriptors.Count == 0)
                    {
                        SetStatus("No webcam was found on this PC. Scan from an image instead, " +
                                  "or connect a camera and try again.", error: true);
                        webcam.IsEnabled = true;
                        return;
                    }
                    var descriptor = descriptors[0];
                    var mode = descriptor.Characteristics
                        .Where(c => c.PixelFormat != PixelFormats.Unknown)
                        .OrderByDescending(c => Math.Min(c.Width, 1280))
                        .FirstOrDefault() ?? descriptor.Characteristics[0];
                    stopping = false;
                    device = await descriptor.OpenAsync(mode, bufferScope =>
                    {
                        if (stopping) return;
                        var now = DateTime.UtcNow;
                        if ((now - lastDecode).TotalMilliseconds < 300) return;
                        if (Interlocked.Exchange(ref decodeBusy, 1) == 1) return;
                        lastDecode = now;
                        try
                        {
                            var image = bufferScope.Buffer.CopyImage();
                            using var ms = new MemoryStream(image);
                            using var bitmap = new Bitmap(ms);
                            var text = DecodeQr(bitmap);
                            if (text != null)
                            {
                                var copy = (Bitmap)bitmap.Clone();
                                win.Dispatcher.BeginInvoke(new Action(() =>
                                {
                                    ShowPreview(copy);
                                    copy.Dispose();
                                    if (AcceptText(text, "the webcam view"))
                                        _ = StopWebcamAsync();
                                }));
                            }
                            else if ((now - lastDecode).TotalMilliseconds >= 0)
                            {
                                var copy = (Bitmap)bitmap.Clone();
                                win.Dispatcher.BeginInvoke(new Action(() =>
                                {
                                    ShowPreview(copy);
                                    copy.Dispose();
                                }));
                            }
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            // A single bad frame is normal; keep scanning.
                        }
                        finally { Interlocked.Exchange(ref decodeBusy, 0); }
                    });
                    await device.StartAsync();
                    webcam.Content = "Stop webcam";
                    webcam.IsEnabled = true;
                    SetStatus($"Webcam \"{descriptor.Name}\" is on. Hold the QR code in front of the camera.");
                }
                catch (UnauthorizedAccessException)
                {
                    device = null;
                    webcam.IsEnabled = true;
                    SetStatus("Camera access was denied. Allow camera access for TIREXNET in " +
                              "Windows Settings → Privacy & security → Camera, or scan from an image.", error: true);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    device = null;
                    webcam.IsEnabled = true;
                    SetStatus("The webcam could not be started (" + ex.Message + "). " +
                              "Check that no other app is using it, or scan from an image.", error: true);
                }
            };

            cancel.Click += (_, _) => closeWith(false);
            win.Closed += (_, _) =>
            {
                stopping = true;
                _ = StopWebcamAsync();
            };
            win.ShowDialog();
            return result;
        }

        /// <summary>Decodes the first QR code in a bitmap, or null when there is none.</summary>
        internal static string? DecodeQr(Bitmap bitmap)
        {
            var rect = new Rectangle(0, 0, bitmap.Width, bitmap.Height);
            var data = bitmap.LockBits(rect, System.Drawing.Imaging.ImageLockMode.ReadOnly,
                System.Drawing.Imaging.PixelFormat.Format32bppArgb);
            try
            {
                var stride = Math.Abs(data.Stride);
                var pixels = new byte[stride * bitmap.Height];
                System.Runtime.InteropServices.Marshal.Copy(data.Scan0, pixels, 0, pixels.Length);
                if (stride == bitmap.Width * 4)
                    return QrDecoder.DecodeRgb(pixels, bitmap.Width, bitmap.Height, 4, bgr: true);
                var packed = new byte[bitmap.Width * bitmap.Height * 4];
                for (var y = 0; y < bitmap.Height; y++)
                    Array.Copy(pixels, y * stride, packed, y * bitmap.Width * 4, bitmap.Width * 4);
                return QrDecoder.DecodeRgb(packed, bitmap.Width, bitmap.Height, 4, bgr: true);
            }
            finally { bitmap.UnlockBits(data); }
        }
    }
}
