using Avalonia.Media;

namespace TIREXNET.Desktop.UI;

/// <summary>Light "Paper &amp; Burgundy" and dark "Terminal" palettes — the same tokens as Android Palette.kt and the Windows ThemeManager.</summary>
public static class Pal
{
    public static bool Dark { get; private set; }

    private static readonly Dictionary<string, (string Light, string Dark)> Tokens = new()
    {
        ["bg0"] = ("#CBCCC6", "#1E1F1C"),
        ["bg1"] = ("#DEDED9", "#2A2B27"),
        ["bg2"] = ("#BDBEB8", "#363733"),
        ["accent"] = ("#8E2554", "#D8568C"),
        ["accentDeep"] = ("#6F1840", "#B03E70"),
        ["olive"] = ("#A9AF7C", "#56661F"),
        ["mint"] = ("#2F7D32", "#6CC070"),
        ["amber"] = ("#A66A00", "#E0A030"),
        ["red"] = ("#B3261E", "#FF6B5E"),
        ["text"] = ("#1A1A1A", "#ECECE6"),
        ["muted"] = ("#404139", "#B9BAB2"),
        ["dim"] = ("#62635E", "#8E8F88"),
        ["onAccent"] = ("#FFFFFF", "#1A1A1A"),
        ["stroke"] = ("#2E2F2C", "#6E6F67"),
        ["field"] = ("#A7A9A4", "#3A3B36"),
        ["ghost"] = ("#14000000", "#18FFFFFF"),
    };

    private static readonly Dictionary<string, SolidColorBrush> Cache = new();

    public static void Apply(bool dark)
    {
        Dark = dark;
        Cache.Clear();
    }

    public static Color Col(string token, byte? alpha = null)
    {
        var t = Tokens[token];
        var c = Color.Parse(Dark ? t.Dark : t.Light);
        return alpha.HasValue ? Color.FromArgb(alpha.Value, c.R, c.G, c.B) : c;
    }

    public static SolidColorBrush B(string token)
    {
        if (!Cache.TryGetValue(token, out var b))
        {
            b = new SolidColorBrush(Col(token));
            Cache[token] = b;
        }
        return b;
    }

    public static SolidColorBrush Tint(string token, byte alpha) => new(Col(token, alpha));

    public static readonly FontFamily Mono = new("Menlo, Consolas, DejaVu Sans Mono, Liberation Mono, Courier New, monospace");
}
