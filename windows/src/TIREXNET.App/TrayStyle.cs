using System.Drawing;
using System.Windows.Forms;

namespace TIREXNET.UI
{
    /// <summary>Paper & Burgundy TIREXNET colours for the tray context menu (matches Palette.kt bg/text/stroke).</summary>
    internal sealed class TrayColorTable : ProfessionalColorTable
    {
        private static readonly Color Bg = Color.FromArgb(222, 222, 217);
        private static readonly Color Hot = Color.FromArgb(142, 37, 84);
        private static readonly Color Stroke = Color.FromArgb(46, 47, 44);

        public override Color ToolStripDropDownBackground => Bg;
        public override Color ImageMarginGradientBegin => Bg;
        public override Color ImageMarginGradientMiddle => Bg;
        public override Color ImageMarginGradientEnd => Bg;
        public override Color MenuBorder => Stroke;
        public override Color MenuItemBorder => Hot;
        public override Color MenuItemSelected => Color.FromArgb(189, 190, 184);
        public override Color MenuItemSelectedGradientBegin => Color.FromArgb(189, 190, 184);
        public override Color MenuItemSelectedGradientEnd => Color.FromArgb(189, 190, 184);
        public override Color SeparatorDark => Stroke;
        public override Color SeparatorLight => Stroke;
    }

    internal sealed class TrayRenderer : ToolStripProfessionalRenderer
    {
        public TrayRenderer() : base(new TrayColorTable()) { RoundedEdges = false; }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = e.Item.Enabled ? Color.FromArgb(26, 26, 26) : Color.FromArgb(98, 99, 94);
            base.OnRenderItemText(e);
        }
    }
}
