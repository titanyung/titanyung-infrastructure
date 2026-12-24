using System.Drawing.Drawing2D;

namespace Titanyung.WebView2Preview;

internal sealed class NavigationChrome : Panel
{
    private const int RowHeight = 52;
    private const int SplitToolbarHeight = 40;
    private const int SplitTabsHeight = 44;
    private const int NoticeHeight = 28;

    private readonly ToolbarButton _back = new("BackButton", "返回", ToolbarIcon.Back);
    private readonly ToolbarButton _forward = new("ForwardButton", "前进", ToolbarIcon.Forward);
    private readonly ToolbarButton _reload = new("ReloadButton", "刷新", ToolbarIcon.Reload);
    private readonly ToolbarButton _bwh = new("BwhWorkbenchButton", "BWH 链接", ToolbarIcon.None)
    {
        Text = "BWH 链接",
        Filled = true,
        Enabled = false
    };
    private readonly ToolbarButton _split = new("SplitViewButton", "分栏", ToolbarIcon.SplitView)
    {
        Text = "分栏",
        Filled = true,
        Enabled = false
    };
    private readonly ToolbarButton _isolated = new("NewIsolatedWindow", "新建独立窗口", ToolbarIcon.Isolated)
    {
        Text = "新建独立窗口",
        Filled = true,
        Enabled = false
    };
    private readonly ToolbarButton _guest = new("JadeGuestRetry", "用访客模式重试", ToolbarIcon.None)
    {
        Text = "用访客模式重试",
        Visible = false
    };
    private readonly Label _notice = new()
    {
        Name = "NavigationNotice",
        TextAlign = ContentAlignment.MiddleLeft,
        UseMnemonic = false,
        AutoEllipsis = true,
        Visible = false
    };
    private readonly Font _font = PreviewTheme.CreateFont(9);
    private readonly ToolTip _toolTip = new();
    private readonly List<PageTabs> _strips = [new PageTabs()];
    private readonly TabDrag _drag;
    private int ToolbarHeight => _strips.Count == 1 ? RowHeight : SplitToolbarHeight;
    private int HeaderHeight => _strips.Count == 1 ? RowHeight : SplitToolbarHeight + SplitTabsHeight;

    public NavigationChrome(Action<PageTabs.PageTabButton, int, int> moveTab, Action back, Action forward, Action reload,
        Func<Task> toggleWorkbench, Func<Task> retryJadeInGuest, Action openIsolatedWindow)
    {
        _drag = new TabDrag(_strips, moveTab);
        Name = "NavigationChrome";
        AccessibleName = "网页导航";
        AccessibleRole = AccessibleRole.ToolBar;
        Dock = DockStyle.Top;
        Height = Pixels(RowHeight);
        SetStyle(ControlStyles.ResizeRedraw | ControlStyles.OptimizedDoubleBuffer, true);

        _back.Click += (_, _) => back();
        _forward.Click += (_, _) => forward();
        _reload.Click += (_, _) => reload();
        _split.ContextMenuStrip = SplitMenu;
        _split.Click += (_, _) =>
            SplitMenu.Show(_split, new Point(_split.Width, _split.Height), ToolStripDropDownDirection.BelowLeft);
        _isolated.Click += (_, _) => openIsolatedWindow();
        _bwh.Click += async (_, _) => await toggleWorkbench();
        _guest.Click += async (_, _) =>
        {
            _guest.Enabled = false;
            try { await retryJadeInGuest(); }
            finally
            {
                if (!_guest.IsDisposed)
                    _guest.Enabled = true;
            }
        };
        _notice.Font = _font;
        _isolated.Font = _font;
        _bwh.Font = _font;
        _guest.Font = _font;
        _split.Font = _font;
        Controls.AddRange([_back, _forward, _reload, _strips[0], _guest, _bwh, _split, _isolated, _notice]);
        _toolTip.SetToolTip(_back, "返回（Alt + ←）");
        _toolTip.SetToolTip(_forward, "前进（Alt + →）");
        _toolTip.SetToolTip(_reload, "刷新（F5）");
        _toolTip.SetToolTip(_guest, "在新标签用访客模式打开翡翠台");
        _toolTip.SetToolTip(_bwh, "在当前标签页经 BWH 中转连接工作台");
        _toolTip.SetToolTip(_split, "同时查看最多四个标签页");
        _toolTip.SetToolTip(_isolated, "新建独立窗口，使用单独的登录状态和缓存（Ctrl + Shift + N）");
        ApplyPalette();
    }

    public PageTabs.PageTabButton CreateTab(Action select, Action close, bool pinned)
    {
        var tab = _strips[0].CreateTab(select, close, pinned);
        _drag.Bind(tab);
        return tab;
    }

    public void SetIdentity(PageTabs.PageTabButton tab, string title, string origin, string detail) =>
        _strips[0].SetIdentity(tab, title, origin, detail);

    public void RemoveTab(PageTabs.PageTabButton tab) => _strips[0].RemoveTab(tab);

    public bool CancelTabDrag() => _drag.Cancel();

    public void ShowTabs((PageTabs.PageTabButton[] Tabs, PageTabs.PageTabButton Selected)[] columns,
        PageTabs.PageTabButton active)
    {
        CancelTabDrag();
        SuspendLayout();
        try
        {
            while (_strips.Count < columns.Length)
            {
                var strip = new PageTabs();
                _strips.Add(strip);
                Controls.Add(strip);
            }
            // Reparent every surviving button before disposing any empty strip.
            for (var i = 0; i < columns.Length; i++)
            {
                var (tabs, selected) = columns[i];
                _strips[i].AccessibleName = columns.Length > 1 ? $"第 {i + 1} 栏标签" : "网页标签";
                _strips[i].ShowTabs(tabs, selected, selected == active);
            }
            while (_strips.Count > columns.Length)
            {
                var obsolete = _strips[^1];
                _strips.RemoveAt(_strips.Count - 1);
                obsolete.Dispose();
            }
            UpdateHeight();
        }
        finally
        {
            ResumeLayout(performLayout: true);
        }
        PerformLayout();
        Invalidate();
    }

    public int NavigationButtonCount => Controls.OfType<Button>().Count(button => button.Visible);
    public ContextMenuStrip SplitMenu { get; } = PreviewTheme.CreateTabMenu("SplitViewMenu");

    public void EnableIsolatedWindow()
    {
        _isolated.Enabled = true;
    }

    public void SetWorkbenchRoute(bool available, bool viaBwh, bool changing)
    {
        _bwh.Enabled = available && !changing;
        var caption = viaBwh ? "DMIT链路" : "BWH 链接";
        if (_bwh.Text == caption)
            return;
        _bwh.Text = caption;
        _bwh.AccessibleName = caption;
        _toolTip.SetToolTip(_bwh, viaBwh ? "在当前标签页切回 DMIT 链路" : "在当前标签页经 BWH 中转连接工作台");
        PerformLayout();
    }

    public void SetSplitState(int panes, bool canSplit)
    {
        _split.Enabled = canSplit;
        var caption = panes > 1 ? $"分栏 {panes}" : "分栏";
        if (_split.Text == caption)
            return;
        _split.Text = caption;
        PerformLayout();
    }

    public void SetJadeGuestRetryVisible(bool visible)
    {
        _guest.Visible = visible;
        PerformLayout();
    }

    public void SetState(bool back, bool forward, bool reload)
    {
        _back.Enabled = back;
        _forward.Enabled = forward;
        _reload.Enabled = reload;
    }

    public void SetNotice(string text)
    {
        if (_notice.Text == text)
            return;

        _notice.Text = text;
        _notice.Visible = text.Length > 0;
        _toolTip.SetToolTip(_notice, text);
        UpdateHeight();
    }

    public void ApplyPalette()
    {
        BackColor = PreviewTheme.Window;
        _notice.BackColor = PreviewTheme.Surface;
        _notice.ForeColor = PreviewTheme.Text;
        foreach (var button in Controls.OfType<ToolbarButton>())
            button.BackColor = PreviewTheme.Window;
        foreach (var strip in _strips)
            strip.ApplyPalette();
        Invalidate(invalidateChildren: true);
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        UpdateHeight();
        PerformLayout();
        Invalidate(invalidateChildren: true);
    }

    private void UpdateHeight() => Height = Pixels(HeaderHeight + (_notice.Text.Length == 0 ? 0 : NoticeHeight));

    protected override void OnLayout(LayoutEventArgs e)
    {
        base.OnLayout(e);
        if (_strips is null || _strips.Count == 0)
            return;

        var rowHeight = Pixels(ToolbarHeight);
        var inset = Pixels(9);
        var size = Pixels(30);
        var y = (rowHeight - size) / 2;
        var x = inset;
        foreach (var button in new[] { _back, _forward, _reload })
        {
            button.SetBounds(x, y, size, size);
            x += size + Pixels(2);
        }

        var right = Width - inset;
        foreach (var button in new[] { _isolated, _split, _bwh, _guest })
        {
            if (button == _guest && !button.Visible)
                continue;
            var labelWidth = TextRenderer.MeasureText(button.Text, button.Font).Width;
            var width = labelWidth + Pixels(button == _guest || button == _bwh ? 16 : 38);
            button.SetBounds(right - width, y, width, size);
            right -= width + Pixels(5);
        }

        var tabsLeft = x + Pixels(8);
        if (_strips.Count == 1)
        {
            _strips[0].SetBounds(tabsLeft, Pixels(4), Math.Max(0, right - tabsLeft), rowHeight - Pixels(8));
        }
        else
        {
            for (var i = 0; i < _strips.Count; i++)
            {
                var column = BrowserPaneHost.ColumnBounds(ClientSize, DeviceDpi, _strips.Count, i);
                _strips[i].SetBounds(column.Left, rowHeight, column.Width, Pixels(HeaderHeight) - rowHeight);
            }
        }
        _notice.Padding = new Padding(Pixels(12), 0, Pixels(12), 0);
        _notice.SetBounds(0, Pixels(HeaderHeight), Width, Pixels(NoticeHeight));
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var divider = new Pen(PreviewTheme.ChromeDivider);
        for (var i = 1; i < _strips.Count; i++)
        {
            var x = (_strips[i - 1].Right + _strips[i].Left) / 2;
            e.Graphics.DrawLine(divider, x, Pixels(ToolbarHeight + 4), x, Pixels(HeaderHeight - 4));
        }
        e.Graphics.DrawLine(divider, 0, Height - 1, Width, Height - 1);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            _drag.Dispose();
        base.Dispose(disposing);
        if (disposing)
        {
            _toolTip.Dispose();
            _font.Dispose();
            SplitMenu.Dispose();
        }
    }

    private int Pixels(int value) => (value * DeviceDpi + 48) / 96;
}

internal enum ToolbarIcon { None, Back, Forward, Reload, SplitView, Isolated, Close, Overflow }

internal sealed class ToolbarButton : Button
{
    private readonly ToolbarIcon _icon;
    private bool _hover;
    private bool _pressed;
    public bool Filled { get; init; }

    public ToolbarButton(string name, string accessibleName, ToolbarIcon icon)
    {
        _icon = icon;
        Name = name;
        AccessibleName = accessibleName;
        AccessibleRole = AccessibleRole.PushButton;
        UseMnemonic = false;
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
            ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Opaque, true);
        BackColor = PreviewTheme.Window;
    }

    protected override void OnMouseEnter(EventArgs e)
    {
        base.OnMouseEnter(e);
        _hover = true;
        Invalidate();
    }

    protected override void OnMouseLeave(EventArgs e)
    {
        base.OnMouseLeave(e);
        _hover = _pressed = false;
        Invalidate();
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button == MouseButtons.Left)
        {
            _pressed = true;
            Invalidate();
        }
    }

    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        _pressed = false;
        Invalidate();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var graphics = e.Graphics;
        graphics.Clear(BackColor);
        if (Width < 4 || Height < 4)
            return;

        graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using var shape = PreviewTheme.RoundedPath(new Rectangle(1, 1, Width - 3, Height - 3), Pixels(8));
        if (Focused || (_hover && Enabled) || Filled)
        {
            using var brush = new SolidBrush(_pressed ? PreviewTheme.SurfacePressed :
                _hover && Enabled ? PreviewTheme.SurfaceHover : PreviewTheme.Surface);
            graphics.FillPath(brush, shape);
        }
        if (Focused && ShowFocusCues)
        {
            using var outline = new Pen(PreviewTheme.Focus, Math.Max(1, Pixels(2)));
            graphics.DrawPath(outline, shape);
        }
        var foreground = Enabled
            ? PreviewTheme.IsHighContrast && _hover ? PreviewTheme.AccentText : PreviewTheme.Text
            : PreviewTheme.DisabledText;

        var iconSize = Pixels(_icon == ToolbarIcon.Close ? 12 : 16);
        if (_icon != ToolbarIcon.None)
        {
            var iconX = Text.Length == 0 ? (Width - iconSize) / 2 : Pixels(9);
            DrawIcon(graphics, new Rectangle(iconX, (Height - iconSize) / 2, iconSize, iconSize), foreground);
        }
        if (Text.Length > 0)
        {
            var textLeft = _icon == ToolbarIcon.None ? Pixels(2) : Pixels(29);
            var textRect = new Rectangle(textLeft, 0, Math.Max(0, Width - textLeft - Pixels(5)), Height);
            var align = _icon == ToolbarIcon.None ? TextFormatFlags.HorizontalCenter : TextFormatFlags.Left;
            TextRenderer.DrawText(graphics, Text, Font, textRect, foreground, align |
                TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    private void DrawIcon(Graphics graphics, Rectangle bounds, Color foreground)
    {
        using var pen = new Pen(foreground, Math.Max(1.3f, DeviceDpi / 96f * 1.5f))
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round
        };
        PointF At(float x, float y) => new(bounds.X + bounds.Width * x / 16, bounds.Y + bounds.Height * y / 16);
        void Stroke(params PointF[] points) => graphics.DrawLines(pen, points);
        switch (_icon)
        {
            case ToolbarIcon.Back:
                Stroke(At(8, 3), At(3, 8), At(8, 13));
                Stroke(At(3, 8), At(14, 8));
                break;
            case ToolbarIcon.Forward:
                Stroke(At(8, 3), At(13, 8), At(8, 13));
                Stroke(At(2, 8), At(13, 8));
                break;
            case ToolbarIcon.Reload:
                var arc = new RectangleF(At(2, 2), new SizeF(bounds.Width * .75f, bounds.Height * .75f));
                graphics.DrawArc(pen, arc, 45, 275);
                Stroke(At(14, 2), At(14, 6), At(10, 6));
                break;
            case ToolbarIcon.Isolated:
                Stroke(At(7, 6), At(7, 2), At(14, 2), At(14, 10), At(10, 10));
                Stroke(At(2, 6), At(10, 6), At(10, 14), At(2, 14), At(2, 6));
                break;
            case ToolbarIcon.SplitView:
                Stroke(At(2, 3), At(14, 3), At(14, 13), At(2, 13), At(2, 3));
                Stroke(At(8, 3), At(8, 13));
                break;
            case ToolbarIcon.Close:
                Stroke(At(4, 4), At(12, 12));
                Stroke(At(4, 12), At(12, 4));
                break;
            case ToolbarIcon.Overflow:
                using (var dot = new SolidBrush(foreground))
                    foreach (var x in new[] { 3f, 8f, 13f })
                    {
                        var center = At(x, 8);
                        var diameter = bounds.Width * .15f;
                        graphics.FillEllipse(dot, center.X - diameter / 2, center.Y - diameter / 2, diameter, diameter);
                    }
                break;
        }
    }

    private int Pixels(int value) => (value * DeviceDpi + 48) / 96;
}
