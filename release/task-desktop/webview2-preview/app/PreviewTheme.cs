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
