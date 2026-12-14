namespace Titanyung.WebView2Preview;

internal sealed class BrowserSession : ApplicationContext
{
    private readonly SmokeTest? _smoke;
    private readonly string _mainProfile;
    private readonly HashSet<PreviewWindow> _windows = [];

    public BrowserSession(SmokeTest? smoke = null)
    {
        _smoke = smoke;
        _mainProfile = smoke?.ProfilePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Titanyung Task WebView2 Preview", "WebView2Profile");
    }

    public int Count => _windows.Count;

    public PreviewWindow OpenWindow(PreviewWindow? opener = null)
    {
        var isolated = opener is not null;
        var profilePath = isolated
            ? Path.Combine(Path.GetDirectoryName(_mainProfile)!, "IsolatedWindows", Guid.NewGuid().ToString("N"))
            : _mainProfile;
        var window = new PreviewWindow(this, _smoke, profilePath, isolated);
        if (opener is not null)
        {
            var area = Screen.FromControl(opener).WorkingArea;
            window.StartPosition = FormStartPosition.Manual;
            window.ClientSize = new Size(
                Math.Min(window.ClientSize.Width, Math.Max(600, area.Width - 70)),
                Math.Min(window.ClientSize.Height, Math.Max(420, area.Height - 95)));
            window.Location = new Point(
                Math.Max(area.Left, Math.Min(opener.Left + 26, area.Right - window.Width)),
                Math.Max(area.Top, Math.Min(opener.Top + 26, area.Bottom - window.Height)));
        }

        _windows.Add(window);
        window.FormClosed += (_, _) =>
        {
            _windows.Remove(window);
            if (_windows.Count == 0)
                ExitThread();
        };
        try
        {
            window.Show();
            return window;
        }
        catch
        {
            _windows.Remove(window);
            window.Dispose();
            throw;
        }
    }

    public void CloseWindows()
    {
        foreach (var window in _windows.ToArray())
            window.Close();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            foreach (var window in _windows)
                window.Dispose();
            _windows.Clear();
        }
        base.Dispose(disposing);
    }
}
