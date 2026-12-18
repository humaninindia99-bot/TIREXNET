using System.Collections.Generic;
using System.Windows;
using System.Windows.Media;

namespace TIREXNET.UI
{
    /// <summary>
    /// Light "Paper &amp; Burgundy" and dark "Terminal" palettes (same tokens as Android Palette.kt).
    /// Every brush used by the UI is a DynamicResource, so replacing the entries in Application.Resources restyles the whole app live.
    /// </summary>
    public static class ThemeManager
    {
        public static bool IsDark { get; private set; }

        private static Color C(string hex) => (Color)ColorConverter.ConvertFromString(hex);

        private static readonly Dictionary<string, (string Light, string Dark)> Palette = new()
        {
            ["Bg0"] = ("#CBCCC6", "#1E1F1C"),
            ["Bg1"] = ("#DEDED9", "#2A2B27"),
            ["Bg2"] = ("#BDBEB8", "#363733"),
            ["CyanBrush"] = ("#8E2554", "#D8568C"),
            ["BlueBrush"] = ("#6F1840", "#B03E70"),
            ["IceBrush"] = ("#2A2B28", "#E6E6DF"),
            ["VioletBrush"] = ("#56661F", "#B7C46E"),
            ["MintBrush"] = ("#2F7D32", "#6CC070"),
            ["AmberBrush"] = ("#A66A00", "#E0A030"),
            ["RedBrush"] = ("#B3261E", "#FF6B5E"),
            ["TextBrush"] = ("#1A1A1A", "#ECECE6"),
            ["MutedBrush"] = ("#404139", "#B9BAB2"),
            ["DimBrush"] = ("#62635E", "#8E8F88"),
            ["OnPrimaryBrush"] = ("#FFFFFF", "#1A1A1A"),
            ["OrbInkBrush"] = ("#FFFFFF", "#1A1A1A"),
            ["StrokeBrush"] = ("#FF2E2F2C", "#FF6E6F67"),
            ["StrokeActiveBrush"] = ("#FF8E2554", "#FFD8568C"),
            ["FieldBrush"] = ("#FFA7A9A4", "#FF3A3B36"),
            ["GhostFillBrush"] = ("#14000000", "#18FFFFFF"),
            ["DangerFillBrush"] = ("#26B3261E", "#26FF6B5E"),
            ["DangerStrokeBrush"] = ("#80B3261E", "#80FF6B5E"),
            ["SidebarBrush"] = ("#FFDEDED9", "#FF2A2B27"),
            ["ThumbBrush"] = ("#552A2B28", "#55E6E6DF"),
            ["GlassBrush"] = ("#FFDEDED9", "#FF2A2B27"),
            ["GlassStrongBrush"] = ("#FFDEDED9", "#FF2A2B27"),
            ["PrimaryGradient"] = ("#8E2554", "#D8568C"),
            ["BadgeRingBrush"] = ("#2A3F3A", "#6E6F67"),
        };

        public static void Apply(bool dark)
        {
            IsDark = dark;
            var res = System.Windows.Application.Current?.Resources;
            if (res == null) return;
            foreach (var kv in Palette)
            {
                var brush = new SolidColorBrush(C(dark ? kv.Value.Dark : kv.Value.Light));
                brush.Freeze();
                res[kv.Key] = brush;
            }
        }

        /// <summary>Colours for the round connect dial: (fill, rim, glyph, halo) per state.</summary>
        public static (Color Fill, Color Rim, Color Glyph, Color Halo) Orb(string state)
        {
            Color Surface() => C(IsDark ? "#2A2B27" : "#DEDED9");
            Color Ink() => C(IsDark ? "#ECECE6" : "#1A1A1A");
            Color Edge() => C(IsDark ? "#6E6F67" : "#2E2F2C");
            Color Tone(string light, string dark, byte a = 255) { var c = C(IsDark ? dark : light); return Color.FromArgb(a, c.R, c.G, c.B); }
            return state switch
            {
                "connected" => (C(IsDark ? "#D8568C" : "#8E2554"), Edge(), C(IsDark ? "#1A1A1A" : "#FFFFFF"), Tone("#8E2554", "#D8568C", 40)),
                "connecting" => (Surface(), Tone("#A66A00", "#E0A030"), Tone("#A66A00", "#E0A030"), Tone("#A66A00", "#E0A030", 30)),
                "disconnecting" => (Surface(), Tone("#62635E", "#8E8F88"), Tone("#62635E", "#8E8F88"), Tone("#62635E", "#8E8F88", 24)),
                "error" => (Surface(), Tone("#B3261E", "#FF6B5E"), Tone("#B3261E", "#FF6B5E"), Tone("#B3261E", "#FF6B5E", 30)),
                _ => (Surface(), Edge(), Ink(), Color.FromArgb(0, 0, 0, 0)),
            };
        }
    }
}
