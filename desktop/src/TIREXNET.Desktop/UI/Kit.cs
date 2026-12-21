using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using ShapePath = Avalonia.Controls.Shapes.Path;

namespace TIREXNET.Desktop.UI;

public enum BtnKind { Primary, Ghost, Danger }

/// <summary>Small widget kit: 2px ink outlines, 3–8px radii, monospace caps labels (the Paper &amp; Burgundy identity).</summary>
public static class Kit
{
    public static TextBlock Txt(string text, double size = 14, bool bold = false, string color = "text", bool wrap = false)
    {
        var t = new TextBlock
        {
            Text = text,
            FontSize = size,
            Foreground = Pal.B(color),
            FontWeight = bold ? FontWeight.Bold : FontWeight.Normal,
        };
        if (wrap) t.TextWrapping = TextWrapping.Wrap;
        return t;
    }

    /// <summary>Monospace caps label ("SELECTED SERVER").</summary>
    public static TextBlock Overline(string text, string color = "dim") => new()
    {
        Text = text.ToUpperInvariant(),
        FontFamily = Pal.Mono,
        FontSize = 11,
        FontWeight = FontWeight.Bold,
        Foreground = Pal.B(color),
    };

    public static TextBlock PageTitle(string text) => new()
    {
        Text = text,
        FontSize = 26,
        FontWeight = FontWeight.Bold,
        Foreground = Pal.B("text"),
    };

    public static Border Card(Control child, double pad = 18, string bg = "bg1")
    {
        return new Border
        {
            Background = Pal.B(bg),
            BorderBrush = Pal.B("stroke"),
            BorderThickness = new Thickness(2),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(pad),
            Child = child,
        };
    }

    public static Control Icon(string data, double size, string color, double stroke = 1.9)
    {
        var path = new ShapePath
        {
            Data = Geometry.Parse(data),
            Stroke = Pal.B(color),
            StrokeThickness = stroke,
            StrokeLineCap = PenLineCap.Round,
            StrokeJoin = PenLineJoin.Round,
        };
        var canvas = new Canvas { Width = 24, Height = 24 };
        canvas.Children.Add(path);
        return new Viewbox { Width = size, Height = size, Child = canvas, IsHitTestVisible = false };
    }

    /// <summary>A pressable Border: Button templates restyle on hover and would fight the flat look.</summary>
    public static Border Btn(string text, Action onClick, BtnKind kind = BtnKind.Ghost, bool compact = false)
    {
        var fg = kind switch { BtnKind.Primary => "onAccent", BtnKind.Danger => "red", _ => "text" };
        var label = new TextBlock
        {
            Text = text,
            Foreground = Pal.B(fg),
            FontWeight = FontWeight.SemiBold,
            FontSize = compact ? 12 : 13,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        var b = new Border
        {
            Child = label,
            CornerRadius = new CornerRadius(4),
            BorderThickness = new Thickness(2),
            BorderBrush = Pal.B(kind == BtnKind.Danger ? "red" : "stroke"),
            Background = kind switch { BtnKind.Primary => Pal.B("accent"), BtnKind.Danger => Pal.Tint("red", 0x26), _ => Pal.B("ghost") },
            Padding = compact ? new Thickness(10, 5) : new Thickness(16, 9),
            Margin = new Thickness(0, 0, 8, 8),
            Cursor = new Cursor(StandardCursorType.Hand),
            Focusable = true,
        };
        Wire(b, onClick);
        return b;
    }

    public static void Wire(Control c, Action onClick)
    {
        c.PointerEntered += (_, _) => c.Opacity = 0.86;
        c.PointerExited += (_, _) => c.Opacity = 1;
        c.PointerPressed += (_, e) =>
        {
            if (e.GetCurrentPoint(c).Properties.IsLeftButtonPressed) { e.Handled = true; Safe(onClick); }
        };
        c.KeyDown += (_, e) =>
        {
            if (e.Key is Key.Enter or Key.Space) { e.Handled = true; Safe(onClick); }
        };
    }

    private static void Safe(Action a)
    {
        try { a(); }
        catch (Exception ex) { TIREXNET.Core.Log.Error("UI action failed: " + ex.Message); }
    }

    public static Border Chip(string text, string tone)
    {
        var label = new TextBlock
        {
            Text = text,
            FontFamily = Pal.Mono,
            FontSize = 11,
            FontWeight = FontWeight.Bold,
            Foreground = Pal.B(tone),
        };
        return new Border
        {
            Child = label,
            Padding = new Thickness(10, 3),
            CornerRadius = new CornerRadius(4),
            BorderThickness = new Thickness(2),
            BorderBrush = Pal.Tint(tone, 0x96),
            Background = Pal.Tint(tone, 0x22),
            HorizontalAlignment = HorizontalAlignment.Left,
        };
    }

    public static TextBox Field(string value = "", string? hint = null, bool password = false, double width = double.NaN)
    {
        var t = new TextBox
        {
            Text = value,
            Background = Pal.B("field"),
            Foreground = Pal.B("text"),
            BorderBrush = Pal.B("stroke"),
            BorderThickness = new Thickness(2),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(10, 8),
            Margin = new Thickness(0, 5, 0, 12),
            Width = width,
            HorizontalAlignment = double.IsNaN(width) ? HorizontalAlignment.Stretch : HorizontalAlignment.Left,
        };
        if (hint != null) t.Watermark = hint;
        if (password) t.PasswordChar = '•';
        return t;
    }

    public static CheckBox Check(string label, bool value)
    {
        return new CheckBox
        {
            Content = new TextBlock { Text = label, Foreground = Pal.B("text"), TextWrapping = TextWrapping.Wrap },
            IsChecked = value,
            Margin = new Thickness(0, 4, 0, 4),
        };
    }

    public static Border Divider() => new() { Height = 2, Background = Pal.B("stroke"), Margin = new Thickness(0, 10), Opacity = 0.25 };

    public static StackPanel Stack(params Control[] children)
    {
        var s = new StackPanel();
        foreach (var c in children) s.Children.Add(c);
        return s;
    }

    public static WrapPanel Wrap(params Control[] children)
    {
        var w = new WrapPanel();
        foreach (var c in children) w.Children.Add(c);
        return w;
    }

    public static Control Labeled(string label, Control field)
    {
        var s = new StackPanel();
        s.Children.Add(Txt(label, 12, false, "muted"));
        s.Children.Add(field);
        return s;
    }
}
