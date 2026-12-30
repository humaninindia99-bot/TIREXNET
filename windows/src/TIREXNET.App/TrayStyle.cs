using System.Drawing;
using System.Windows.Forms;

namespace TIREXNET.UI
{
    /// <summary>Dark TIREXNET colours for the tray context menu (Android burgundy/olive theme).</summary>
    internal sealed class TrayColorTable : ProfessionalColorTable
    {
        private static readonly Color Bg = Color.FromArgb(28, 30, 25);
        private static readonly Color Hot = Color.FromArgb(142, 31, 71);
        private static readonly Color Stroke = Color.FromArgb(58, 62, 51);

        public override Color ToolStripDropDownBackground => Bg;
        public override Color ImageMarginGradientBegin => Bg;
        public override Color ImageMarginGradientMiddle => Bg;
        public override Color ImageMarginGradientEnd => Bg;
        public override Color MenuBorder => Stroke;
        public override Color MenuItemBorder => Hot;
        public override Color MenuItemSelected => Color.FromArgb(94, 18, 46);
        public override Color MenuItemSelectedGradientBegin => Color.FromArgb(94, 18, 46);
        public override Color MenuItemSelectedGradientEnd => Color.FromArgb(94, 18, 46);
        public override Color SeparatorDark => Stroke;
        public override Color SeparatorLight => Stroke;
    }

    internal sealed class TrayRenderer : ToolStripProfessionalRenderer
    {
        public TrayRenderer() : base(new TrayColorTable()) { RoundedEdges = false; }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = e.Item.Enabled ? Color.FromArgb(242, 240, 233) : Color.FromArgb(138, 143, 126);
            base.OnRenderItemText(e);
        }
    }
}
