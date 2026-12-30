using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using TIREXNET.Core.Models;
using TIREXNET.Core.Parsing;

namespace TIREXNET.Desktop.UI;

/// <summary>Modal dialogs in the same flat paper style.</summary>
public static class Dialogs
{
    private static Window Make(string title, Control body, double width = 460)
    {
        var w = new Window
        {
            Title = title,
            Width = width,
            SizeToContent = SizeToContent.Height,
            CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = Pal.B("bg0"),
            RequestedThemeVariant = Pal.Dark ? Avalonia.Styling.ThemeVariant.Dark : Avalonia.Styling.ThemeVariant.Light,
            Content = new Border { Padding = new Thickness(20), Child = body },
        };
        return w;
    }

    private static Control Row(Window w, params (string Text, BtnKind Kind, object? Result)[] buttons)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        foreach (var (text, kind, result) in buttons)
        {
            var r = result;
            row.Children.Add(Kit.Btn(text, () => w.Close(r), kind));
        }
        return row;
    }

    public static async Task Info(Window? owner, string message, string title = "TIREXNET")
    {
        var body = new StackPanel();
        body.Children.Add(Kit.Txt(message, 14, false, "text", true));
        var w = Make(title, body);
        body.Children.Add(Row(w, ("OK", BtnKind.Primary, null)));
        await Show(w, owner);
    }

    public static Task Error(Window? owner, string message) => Info(owner, message, "TIREXNET");

    public static async Task<bool> Confirm(Window? owner, string message, string yes = "Yes", string no = "Cancel")
    {
        var body = new StackPanel();
        body.Children.Add(Kit.Txt(message, 14, false, "text", true));
        var w = Make("TIREXNET", body);
        body.Children.Add(Row(w, (no, BtnKind.Ghost, false), (yes, BtnKind.Primary, true)));
        return await Show<bool>(w, owner);
    }

    public static async Task<string?> Prompt(Window? owner, string title, string label, string initial = "", bool multiline = false, bool password = false)
    {
        var body = new StackPanel();
        body.Children.Add(Kit.Txt(label, 13, false, "muted", true));
        var box = Kit.Field(initial, null, password);
        if (multiline) { box.AcceptsReturn = true; box.Height = 150; box.TextWrapping = TextWrapping.Wrap; }
        body.Children.Add(box);
        var w = Make(title, body, multiline ? 560 : 460);
        string? result = null;
        body.Children.Add(Row(w));
        var row = (StackPanel)body.Children[^1];
        row.Children.Add(Kit.Btn("Cancel", () => w.Close(), BtnKind.Ghost));
        row.Children.Add(Kit.Btn("OK", () => { result = box.Text; w.Close(); }, BtnKind.Primary));
        await Show(w, owner);
        return result;
    }

    /// <summary>Share link with QR code. A protected share locks edit, rename and re-share in the receiving app.</summary>
    public static async Task Share(Window? owner, Profile p, Func<string, Task> copy)
    {
        var protectedShare = false;
        var body = new StackPanel();
        body.Children.Add(Kit.Txt("Share profile", 18, true));
        var holder = new StackPanel { Margin = new Thickness(0, 10, 0, 0) };
        body.Children.Add(holder);
        var w = Make("Share profile", body, 520);

        void Render()
        {
            holder.Children.Clear();
            string link;
            try { link = ShareExport.CreateLink(p, protectedShare); }
            catch (Exception ex) { holder.Children.Add(Kit.Txt("Could not create the link: " + ex.Message, 13, false, "red", true)); return; }
            var box = Kit.Field(link);
            box.IsReadOnly = true;
            holder.Children.Add(box);
            if (link.Length <= ShareExport.QrMaxChars)
            {
                try
                {
                    var gen = new QRCoder.QRCodeGenerator();
                    var data = gen.CreateQrCode(link, QRCoder.QRCodeGenerator.ECCLevel.L);
                    var png = new QRCoder.PngByteQRCode(data).GetGraphic(6);
                    var img = new Image { Source = new Bitmap(new MemoryStream(png)), Width = 220, Height = 220, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 4, 0, 8) };
                    holder.Children.Add(new Border { Background = Brushes.White, Padding = new Thickness(10), HorizontalAlignment = HorizontalAlignment.Center, Child = img });
                }
                catch (Exception ex) { TIREXNET.Core.Log.Warn("QR code failed: " + ex.Message); }
            }
            else holder.Children.Add(Kit.Txt("The link is too long for a QR code. Copy it instead.", 12, false, "muted", true));
        }

        var prot = Kit.Check("Protected share (the receiver cannot edit, rename or re-share it)", false);
        prot.IsCheckedChanged += (_, _) => { protectedShare = prot.IsChecked == true; Render(); };
        body.Children.Add(prot);
        Render();
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        row.Children.Add(Kit.Btn("Copy link", async () =>
        {
            try { await copy(ShareExport.CreateLink(p, protectedShare)); } catch (Exception ex) { TIREXNET.Core.Log.Warn("Copy failed: " + ex.Message); }
        }, BtnKind.Primary));
        row.Children.Add(Kit.Btn("Close", () => w.Close(), BtnKind.Ghost));
        body.Children.Add(row);
        await Show(w, owner);
    }

    private static Task Show(Window w, Window? owner) => owner != null ? w.ShowDialog(owner) : ShowStandalone(w);

    private static async Task<T> Show<T>(Window w, Window? owner)
    {
        if (owner == null) { await ShowStandalone(w); return default!; }
        var r = await w.ShowDialog<object?>(owner);
        return r is T t ? t : default!;
    }

    private static Task ShowStandalone(Window w)
    {
        var tcs = new TaskCompletionSource();
        w.Closed += (_, _) => tcs.TrySetResult();
        w.Show();
        return tcs.Task;
    }
}
