using Microsoft.Web.WebView2.WinForms;

namespace Titanyung.WebView2Preview;

internal sealed class BrowserPaneHost : Panel
{
    public const int MaxPanes = 4;
    private WebView2[] _panes = [];
    private WebView2? _activePane;

    public BrowserPaneHost()
    {
        Name = "WebContent";
        BackColor = PreviewTheme.Window;
        Dock = DockStyle.Fill;
        SetStyle(ControlStyles.ResizeRedraw | ControlStyles.OptimizedDoubleBuffer, true);
    }

    public void ShowPanes(WebView2[] panes, WebView2 active)
    {
        _panes = panes;
        _activePane = active;

        SuspendLayout();
        try
        {
            LayoutPanes();
            foreach (WebView2 view in Controls)
                view.Visible = panes.Contains(view);
        }
        finally
        {
            ResumeLayout(performLayout: false);
        }
        Invalidate();
    }

    public void Highlight(WebView2 pane)
    {
        _activePane = pane;
        Invalidate();
    }

    protected override void OnLayout(LayoutEventArgs e)
    {
        base.OnLayout(e);
        SuspendLayout();
        try
        {
            LayoutPanes();
        }
        finally
        {
            ResumeLayout(performLayout: false);
        }
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        PerformLayout();
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        if (_panes.Length < 2 || _activePane is not { Visible: true } active)
            return;

        var outline = Rectangle.Inflate(active.Bounds, Pixels(1), Pixels(1));
        using var pen = new Pen(PreviewTheme.Focus, Pixels(1));
        e.Graphics.DrawRectangle(pen, outline.X, outline.Y, outline.Width - 1, outline.Height - 1);
    }

    private void LayoutPanes()
    {
        if (_panes.Length == 0)
            return;
        if (_panes.Length == 1)
        {
            _panes[0].Bounds = ClientRectangle;
            return;
        }

        var gap = Pixels(4);
        var border = Pixels(2);
        var width = Math.Max(0, ClientSize.Width - gap * (_panes.Length - 1));
        var columnWidth = Math.DivRem(width, _panes.Length, out var extraPixels);
        var height = Math.Max(0, ClientSize.Height - 2 * border);
        var left = 0;

        for (var index = 0; index < _panes.Length; index++)
        {
            var slotWidth = columnWidth + (index < extraPixels ? 1 : 0);
            _panes[index].SetBounds(left + border, border, Math.Max(0, slotWidth - 2 * border), height);
            left += slotWidth + gap;
        }
    }

    private int Pixels(int value) => (value * DeviceDpi + 48) / 96;
}
