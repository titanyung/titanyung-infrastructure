using System.Drawing.Drawing2D;

namespace Titanyung.WebView2Preview;

internal sealed class NavigationChrome : Panel
{
    private readonly ChromeButton _back = new("BackButton", "返回", ChromeGlyph.Back);
    private readonly ChromeButton _forward = new("ForwardButton", "前进", ChromeGlyph.Forward);
    private readonly ChromeButton _reload = new("ReloadButton", "刷新", ChromeGlyph.Reload);
    private readonly ChromeButton _workbench = new("WorkbenchButton", "任务工作台", ChromeGlyph.Workbench, "工作台");
    private readonly ChromeButton _television = new("TelevisionButton", "打开 TVB 翡翠台", ChromeGlyph.Television, "TVB 翡翠台", primary: true);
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
    private readonly Font _buttonFont = PreviewTheme.CreateFont(9.5f, FontStyle.Bold);
    private readonly Font _titleFont = PreviewTheme.CreateFont(10.25f, FontStyle.Bold);
    private readonly Font _detailsFont = PreviewTheme.CreateFont(8.5f);
    private readonly ToolTip _toolTip = new();

    public NavigationChrome(Action back, Action forward, Action reload, Action workbench, Func<Task> television)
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
        _workbench.Click += (_, _) => workbench();
        _television.Click += async (_, _) => await television();
        _title.Font = _titleFont;
        _details.Font = _detailsFont;
        foreach (var button in new[] { _back, _forward, _reload, _workbench, _television })
            button.Font = _buttonFont;

        _toolTip.SetToolTip(_back, "返回（Alt + ←）");
        _toolTip.SetToolTip(_forward, "前进（Alt + →）");
        _toolTip.SetToolTip(_reload, "刷新（F5）");
        _toolTip.SetToolTip(_workbench, "切换到任务工作台（Alt + Home）");
        _toolTip.SetToolTip(_television, "在独立窗口打开或切换到 TVB 翡翠台");
        Controls.AddRange([_back, _forward, _reload, _title, _details, _workbench, _television]);
        ApplyPalette();
    }

    public void SetState(bool back, bool forward, bool reload, bool workbench, bool television)
    {
        _back.Enabled = back;
        _forward.Enabled = forward;
        _reload.Enabled = reload;
        _workbench.Enabled = workbench;
        _television.Enabled = television;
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

        var televisionWidth = ActionWidth(_television, 118);
        var workbenchWidth = ActionWidth(_workbench, 88);
        var right = ClientSize.Width - padding;
        _television.SetBounds(right - televisionWidth, top, televisionWidth, buttonHeight);
        right = _television.Left - Pixels(8);
        _workbench.SetBounds(right - workbenchWidth, top, workbenchWidth, buttonHeight);

        var identityLeft = left + Pixels(12);
        var identityWidth = Math.Max(0, _workbench.Left - Pixels(14) - identityLeft);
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
        _buttonFont.Dispose();
        _titleFont.Dispose();
        _detailsFont.Dispose();
    }

    private int ActionWidth(ChromeButton button, int minimum) =>
        Math.Max(Pixels(minimum), TextRenderer.MeasureText(button.Text, button.Font).Width + Pixels(42));

    private int Pixels(int logical) => (logical * DeviceDpi + 48) / 96;

    private enum ChromeGlyph { Back, Forward, Reload, Workbench, Television }

    private sealed class ChromeButton : Button
    {
        private readonly ChromeGlyph _glyph;
        private readonly bool _primary;
        private bool _hover;
        private bool _pressed;

        public ChromeButton(string name, string accessibleName, ChromeGlyph glyph, string label = "", bool primary = false)
        {
            Name = name;
            AccessibleName = accessibleName;
            AccessibleRole = AccessibleRole.PushButton;
            Text = label;
            _glyph = glyph;
            _primary = primary;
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
            if (Text.Length != 0 && Enabled && !_primary)
            {
                using var border = new Pen(PreviewTheme.Border);
                graphics.DrawPath(border, path);
            }
            var highlighted = _primary || (PreviewTheme.IsHighContrast && (_hover || _pressed));
            var foreground = Enabled
                ? (highlighted ? PreviewTheme.AccentText : PreviewTheme.Text)
                : PreviewTheme.DisabledText;
            if (Focused && ShowFocusCues)
            {
                using var focus = new Pen(highlighted ? foreground : PreviewTheme.Focus, Math.Max(1, Pixels(2)));
                graphics.DrawPath(focus, path);
            }

            var iconSize = Pixels(16);
            var iconOffset = Text.Length == 0 ? (Width - iconSize) / 2 : Pixels(11);
            DrawGlyph(graphics, new Rectangle(iconOffset, (Height - iconSize) / 2, iconSize, iconSize), foreground);
            if (Text.Length != 0)
            {
                var textLeft = iconOffset + iconSize + Pixels(7);
                TextRenderer.DrawText(graphics, Text, Font, new Rectangle(textLeft, 0, Width - textLeft - Pixels(8), Height),
                    foreground, TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix |
                    TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding | TextFormatFlags.SingleLine);
            }
        }

        private Color ButtonBackground()
        {
            if (!Enabled)
                return PreviewTheme.Window;
            if (_primary)
                return _pressed ? PreviewTheme.AccentPressed : _hover ? PreviewTheme.AccentHover : PreviewTheme.Accent;
            if (_pressed)
                return PreviewTheme.SurfacePressed;
            if (_hover)
                return PreviewTheme.SurfaceHover;
            return Text.Length == 0 ? PreviewTheme.Window : PreviewTheme.Surface;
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
                case ChromeGlyph.Workbench:
                    Stroke(At(1.5f, 7), At(8, 2), At(14.5f, 7));
                    Stroke(At(3.5f, 7), At(3.5f, 14), At(12.5f, 14), At(12.5f, 7));
                    break;
                case ChromeGlyph.Television:
                    var monitor = new RectangleF(At(1.5f, 3.5f), new SizeF(bounds.Width * .8125f, bounds.Height * .625f));
                    graphics.DrawRectangle(pen, monitor.X, monitor.Y, monitor.Width, monitor.Height);
                    Stroke(At(6.5f, 6), At(10.5f, 8.5f), At(6.5f, 11), At(6.5f, 6));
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
