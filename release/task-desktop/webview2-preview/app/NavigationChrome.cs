using System.Drawing.Drawing2D;

namespace Titanyung.WebView2Preview;

internal sealed class NavigationChrome : Panel
{
    private readonly ChromeButton _back = new("BackButton", "返回", ChromeGlyph.Back);
    private readonly ChromeButton _forward = new("ForwardButton", "前进", ChromeGlyph.Forward);
    private readonly ChromeButton _reload = new("ReloadButton", "刷新", ChromeGlyph.Reload);
    private readonly Button _jadeGuestRetry = new()
    {
        Name = "JadeGuestRetry",
        Text = "用访客模式重试",
        FlatStyle = FlatStyle.Flat,
        Visible = false
    };
    private readonly Button _isolatedWindow = new()
    {
        Name = "NewIsolatedWindow",
        Text = "新建独立窗口",
        FlatStyle = FlatStyle.Flat,
        Enabled = false
    };
    private readonly Label _title = new()
    {
        Name = "PageTitle",
        AutoEllipsis = true,
        UseMnemonic = false,
        TextAlign = ContentAlignment.MiddleLeft
    };
    private readonly Label _details = new()
    {
        Name = "SiteAndStatus",
        AutoEllipsis = true,
        UseMnemonic = false,
        TextAlign = ContentAlignment.MiddleLeft
    };
    private readonly Font _titleFont = PreviewTheme.CreateFont(10.25f, FontStyle.Bold);
    private readonly Font _detailsFont = PreviewTheme.CreateFont(8.5f);
    private readonly ToolTip _toolTip = new();

    public NavigationChrome(Action back, Action forward, Action reload, Func<Task> retryJadeInGuest,
        Action openIsolatedWindow)
    {
        Name = "NavigationChrome";
        AccessibleName = "网页导航";
        AccessibleRole = AccessibleRole.ToolBar;
        Dock = DockStyle.Top;
        Height = Pixels(54);
        SetStyle(ControlStyles.ResizeRedraw | ControlStyles.OptimizedDoubleBuffer, true);

        _back.Click += (_, _) => back();
        _forward.Click += (_, _) => forward();
        _reload.Click += (_, _) => reload();
        _isolatedWindow.Click += (_, _) => openIsolatedWindow();
        _jadeGuestRetry.Click += async (_, _) =>
        {
            _jadeGuestRetry.Enabled = false;
            try { await retryJadeInGuest(); }
            finally
            {
                if (!_jadeGuestRetry.IsDisposed)
                    _jadeGuestRetry.Enabled = true;
            }
        };
        _title.Font = _titleFont;
        _details.Font = _detailsFont;

        _toolTip.SetToolTip(_back, "返回（Alt + ←）");
        _toolTip.SetToolTip(_forward, "前进（Alt + →）");
        _toolTip.SetToolTip(_reload, "刷新（F5）");
        _toolTip.SetToolTip(_jadeGuestRetry, "在新标签用访客模式打开翡翠台");
        _toolTip.SetToolTip(_isolatedWindow, "新建独立窗口，使用单独的登录状态和缓存（Ctrl + Shift + N）");
        Controls.AddRange([_back, _forward, _reload, _title, _details, _jadeGuestRetry, _isolatedWindow]);
        ApplyPalette();
    }

    public int NavigationButtonCount => Controls.OfType<Button>().Count(button => button.Visible);

    public void EnableIsolatedWindow() => _isolatedWindow.Enabled = true;

    public void SetJadeGuestRetryVisible(bool visible)
    {
        _jadeGuestRetry.Visible = visible;
        PerformLayout();
    }

    public void SetState(bool back, bool forward, bool reload)
    {
        _back.Enabled = back;
        _forward.Enabled = forward;
        _reload.Enabled = reload;
    }

    public void SetPage(string title, string origin, string status)
    {
        _title.Text = title;
        _details.Text = string.IsNullOrEmpty(origin) ? status :
            string.IsNullOrEmpty(status) ? origin : origin + "  ·  " + status;
        _toolTip.SetToolTip(_title, title);
        _toolTip.SetToolTip(_details, _details.Text);
        PerformLayout();
    }

    public void ApplyPalette()
    {
        BackColor = PreviewTheme.Window;
        _title.ForeColor = PreviewTheme.Text;
        _details.ForeColor = PreviewTheme.MutedText;
        foreach (var button in new[] { _jadeGuestRetry, _isolatedWindow })
        {
            button.BackColor = PreviewTheme.Surface;
            button.ForeColor = PreviewTheme.Text;
            button.FlatAppearance.BorderColor = PreviewTheme.Border;
            button.FlatAppearance.MouseOverBackColor = PreviewTheme.SurfaceHover;
            button.FlatAppearance.MouseDownBackColor = PreviewTheme.SurfacePressed;
        }
        Invalidate(invalidateChildren: true);
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        Height = Pixels(54);
        PerformLayout();
        Invalidate(invalidateChildren: true);
    }

    protected override void OnLayout(LayoutEventArgs eventArgs)
    {
        base.OnLayout(eventArgs);
        var padding = Pixels(12);
        var gap = Pixels(4);
        var buttonHeight = Pixels(34);
        var top = (Height - buttonHeight) / 2;
        var left = padding;
        foreach (var button in new[] { _back, _forward, _reload })
        {
            button.SetBounds(left, top, buttonHeight, buttonHeight);
            left += buttonHeight + gap;
        }

        var identityLeft = left + Pixels(12);
        var right = ClientSize.Width - padding;
        foreach (var button in new[] { _isolatedWindow, _jadeGuestRetry })
        {
            if (!button.Visible)
                continue;
            var width = TextRenderer.MeasureText(button.Text, button.Font).Width + Pixels(20);
            button.SetBounds(right - width, top, width, buttonHeight);
            right -= width + padding;
        }
        var identityWidth = Math.Max(0, right - identityLeft);
        var showDetails = _details.Text.Length != 0;
        _title.SetBounds(identityLeft, showDetails ? Pixels(8) : 0, identityWidth,
            showDetails ? Pixels(21) : Height);
        _details.SetBounds(identityLeft, Pixels(29), identityWidth, Pixels(17));
        _details.Visible = showDetails;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        using var border = new Pen(PreviewTheme.Border);
        var separator = _reload.Right + Pixels(10);
        e.Graphics.DrawLine(border, separator, Pixels(15), separator, Height - Pixels(15));
        e.Graphics.DrawLine(border, 0, Height - 1, Width, Height - 1);
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (!disposing)
            return;
        _toolTip.Dispose();
        _titleFont.Dispose();
        _detailsFont.Dispose();
    }

    private int Pixels(int logical) => (logical * DeviceDpi + 48) / 96;

    private enum ChromeGlyph { Back, Forward, Reload }

    private sealed class ChromeButton : Button
    {
        private readonly ChromeGlyph _glyph;
        private bool _hover;
        private bool _pressed;

        public ChromeButton(string name, string accessibleName, ChromeGlyph glyph)
        {
            Name = name;
            AccessibleName = accessibleName;
            AccessibleRole = AccessibleRole.PushButton;
            _glyph = glyph;
            UseMnemonic = false;
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            TabStop = true;
            SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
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
            _hover = false;
            _pressed = false;
            Invalidate();
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button != MouseButtons.Left)
                return;
            _pressed = true;
            Invalidate();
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
            graphics.Clear(PreviewTheme.Window);
            graphics.SmoothingMode = SmoothingMode.AntiAlias;

            var background = ButtonBackground();
            var inset = new Rectangle(1, 1, Width - 3, Height - 3);
            if (inset.Width <= 0 || inset.Height <= 0)
                return;

            using var path = RoundedRectangle(inset, Pixels(8));
            using var fill = new SolidBrush(background);
            graphics.FillPath(fill, path);
            var highlighted = PreviewTheme.IsHighContrast && (_hover || _pressed);
            var foreground = Enabled
                ? (highlighted ? PreviewTheme.AccentText : PreviewTheme.Text)
                : PreviewTheme.DisabledText;
            if (Focused && ShowFocusCues)
            {
                using var focus = new Pen(highlighted ? foreground : PreviewTheme.Focus, Math.Max(1, Pixels(2)));
                graphics.DrawPath(focus, path);
            }

            var iconSize = Pixels(16);
            var iconOffset = (Width - iconSize) / 2;
            DrawGlyph(graphics, new Rectangle(iconOffset, (Height - iconSize) / 2, iconSize, iconSize), foreground);
        }

        private Color ButtonBackground()
        {
            if (!Enabled)
                return PreviewTheme.Window;
            if (_pressed)
                return PreviewTheme.SurfacePressed;
            if (_hover)
                return PreviewTheme.SurfaceHover;
            return PreviewTheme.Window;
        }

        private void DrawGlyph(Graphics graphics, Rectangle bounds, Color foreground)
        {
            using var pen = new Pen(foreground, Math.Max(1.4f, DeviceDpi / 96f * 1.7f))
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round,
                LineJoin = LineJoin.Round
            };
            PointF At(float x, float y) => new(bounds.X + bounds.Width * x / 16, bounds.Y + bounds.Height * y / 16);
            void Stroke(params PointF[] points) => graphics.DrawLines(pen, points);
            switch (_glyph)
            {
                case ChromeGlyph.Back:
                    Stroke(At(9, 3), At(4, 8), At(9, 13));
                    Stroke(At(4, 8), At(14, 8));
                    break;
                case ChromeGlyph.Forward:
                    Stroke(At(7, 3), At(12, 8), At(7, 13));
                    Stroke(At(2, 8), At(12, 8));
                    break;
                case ChromeGlyph.Reload:
                    var arc = new RectangleF(At(2, 2), new SizeF(bounds.Width * .75f, bounds.Height * .75f));
                    graphics.DrawArc(pen, arc, 45, 275);
                    Stroke(At(14, 2), At(14, 6), At(10, 6));
                    break;
            }
        }

        private static GraphicsPath RoundedRectangle(Rectangle bounds, int radius)
        {
            var path = new GraphicsPath();
            var diameter = Math.Min(2 * radius, Math.Min(bounds.Width, bounds.Height));
            path.AddArc(bounds.X, bounds.Y, diameter, diameter, 180, 90);
            path.AddArc(bounds.Right - diameter, bounds.Y, diameter, diameter, 270, 90);
            path.AddArc(bounds.Right - diameter, bounds.Bottom - diameter, diameter, diameter, 0, 90);
            path.AddArc(bounds.X, bounds.Bottom - diameter, diameter, diameter, 90, 90);
            path.CloseFigure();
            return path;
        }

        private int Pixels(int logical) => (logical * DeviceDpi + 48) / 96;
    }
}
