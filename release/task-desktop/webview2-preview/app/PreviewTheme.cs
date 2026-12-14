using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace Titanyung.WebView2Preview;

internal static class PreviewTheme
{
    public const string AppName = "任务管理系统";
    private const int UseImmersiveDarkMode = 20;
    private static readonly Lazy<Icon> TaskIcon = new(() =>
    {
        using var stream = typeof(PreviewTheme).Assembly.GetManifestResourceStream("Titanyung.WebView2Preview.Task.ico")
            ?? throw new InvalidOperationException("The application icon resource is missing.");
        using var icon = new Icon(stream);
        return (Icon)icon.Clone();
    });

    public static bool IsHighContrast => SystemInformation.HighContrast;

    public static Color Window => Tone(0x191E26, SystemColors.Control);
    public static Color Surface => Tone(0x242C37, SystemColors.Control);
    public static Color SurfaceHover => Tone(0x303A48, SystemColors.Highlight);
    public static Color SurfacePressed => Tone(0x384656, SystemColors.Highlight);
    public static Color SelectedTab => Tone(0x2C3A4B, SystemColors.Control);
    public static Color ChromeDivider => Tone(0x36404E, SystemColors.WindowText);
    public static Color Input => Tone(0x131820, SystemColors.Window);
    public static Color Text => Tone(0xF1F5F9, SystemColors.ControlText);
    public static Color MutedText => Tone(0xB1BDCC, SystemColors.ControlText);
    public static Color DisabledText => Tone(0x798597, SystemColors.GrayText);
    public static Color Border => Tone(0x5B6B82, SystemColors.WindowText);
    public static Color Accent => Tone(0x65D8C5, SystemColors.Highlight);
    public static Color AccentHover => Tone(0x81E4D4, SystemColors.Highlight);
    public static Color AccentPressed => Tone(0x52BFAF, SystemColors.Highlight);
    public static Color AccentText => Tone(0x102627, SystemColors.HighlightText);
    public static Color Focus => Tone(0x81E4D4, SystemColors.Highlight);

    private static Color Tone(int rgb, Color highContrastColor) =>
        IsHighContrast ? highContrastColor : Color.FromArgb(unchecked((int)0xFF000000) | rgb);

    public static Font CreateFont(float sizeInPoints, FontStyle style = FontStyle.Regular) =>
        new("Segoe UI", sizeInPoints, style, GraphicsUnit.Point);

    public static ContextMenuStrip CreateTabMenu(string name) => new()
    {
        Name = name,
        Renderer = new TabMenuRenderer()
    };

    private sealed class TabMenuRenderer() : ToolStripProfessionalRenderer(new TabMenuColors());

    private sealed class TabMenuColors : ProfessionalColorTable
    {
        public override Color ToolStripDropDownBackground => Surface;
        public override Color ImageMarginGradientBegin => Surface;
        public override Color ImageMarginGradientMiddle => Surface;
        public override Color ImageMarginGradientEnd => Surface;
        public override Color MenuItemSelected => SurfacePressed;
        public override Color MenuBorder => ChromeDivider;
        public override Color MenuItemBorder => ChromeDivider;
    }

    public static GraphicsPath RoundedPath(Rectangle bounds, int radius)
    {
        var path = new GraphicsPath();
        var diameter = Math.Min(radius * 2, Math.Min(bounds.Width, bounds.Height));
        if (diameter <= 0)
        {
            path.AddRectangle(bounds);
            return path;
        }
        path.AddArc(bounds.X, bounds.Y, diameter, diameter, 180, 90);
        path.AddArc(bounds.Right - diameter, bounds.Y, diameter, diameter, 270, 90);
        path.AddArc(bounds.Right - diameter, bounds.Bottom - diameter, diameter, diameter, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - diameter, diameter, diameter, 90, 90);
        path.CloseFigure();
        return path;
    }

    public static Icon WindowIcon => TaskIcon.Value;

    public static void ApplyTitleBar(Form form)
    {
        // This documented DWM attribute is supported starting with Windows 11.
        if (!form.IsHandleCreated || !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
            return;

        var enabled = IsHighContrast ? 0 : 1;
        _ = DwmSetWindowAttribute(form.Handle, UseImmersiveDarkMode, ref enabled, sizeof(int));
    }

    [DllImport("dwmapi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);
}
