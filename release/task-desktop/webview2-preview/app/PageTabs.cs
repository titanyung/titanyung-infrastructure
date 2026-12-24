using System.Drawing.Drawing2D;

namespace Titanyung.WebView2Preview;

internal sealed class PageTabs : Panel
{
    private PageTabButton[] _tabs = [];
    private readonly Panel _marker = new() { Visible = false, Enabled = false };
    private bool _dragScroll;
    private int _slots;
    private readonly ToolbarButton _overflow = new("TabsOverflowButton", "全部标签", ToolbarIcon.Overflow)
    {
        Visible = false
    };
    private readonly ContextMenuStrip _menu = PreviewTheme.CreateTabMenu("TabsOverflowMenu");
    private readonly ToolTip _tip = new();
    private readonly Font _titleFont = PreviewTheme.CreateFont(9);
    private readonly Font _originFont = PreviewTheme.CreateFont(8);
    private PageTabButton? _active;
    private int _firstVisible;

    public PageTabs()
    {
        Name = "PageTabs";
        AccessibleName = "网页标签";
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        _overflow.ContextMenuStrip = _menu;
        _overflow.Click += (_, _) =>
            _menu.Show(_overflow, new Point(_overflow.Width, _overflow.Height), ToolStripDropDownDirection.BelowLeft);
        _menu.Opening += (_, e) =>
        {
            PopulateTabList();
            e.Cancel = _menu.Items.Count == 0;
        };
        _tip.SetToolTip(_overflow, "全部标签");
        Controls.AddRange([_overflow, _marker]);
        ApplyPalette();
    }

    public PageTabButton CreateTab(Action select, Action close, bool pinned)
    {
        var tab = new PageTabButton(select, close, pinned, _titleFont, _originFont);
        tab.ApplyPalette();
        return tab;
    }

    public void ShowTabs(PageTabButton[] tabs, PageTabButton selected, bool focused)
    {
        SuspendLayout();
        try
        {
            _tabs = tabs;
            _active = selected;
            for (var index = 0; index < tabs.Length; index++)
            {
                var tab = tabs[index];
                if (tab.Parent != this)
                    Controls.Add(tab);
                tab.TabIndex = index;
                tab.SetSelected(tab == selected);
                tab.SetInPane(tab == selected && focused);
            }
            _overflow.TabIndex = tabs.Length;
        }
        finally
        {
            ResumeLayout(performLayout: false);
        }
        PerformLayout();
    }

    public void SetIdentity(PageTabButton tab, string title, string origin, string detail)
    {
        if (tab.Title != title || tab.SelectButton.AccessibleDescription != origin)
            _tip.SetToolTip(tab.SelectButton, origin.Length == 0 ? title : $"{title}\n{origin}");
        tab.SetIdentity(title, origin, detail);
    }

    public int PreviewDrop(int x, bool append = false)
    {
        var end = _firstVisible + _slots;
        var slot = append ? end : _firstVisible;
        while (slot < end && x >= _tabs[slot].Left + _tabs[slot].Width / 2)
            slot++;
        var edge = slot == end ? _tabs[end - 1].Right : _tabs[slot].Left;
        var width = Pixels(3);
        _marker.SetBounds(Math.Clamp(edge - width / 2, 0, Math.Max(0, Width - width)),
            Pixels(4), width, Height - Pixels(8));
        _marker.Visible = true;
        _marker.BringToFront();
        return append ? _tabs.Length : slot;
    }

    public void ScrollAtEdge(int x)
    {
        var left = x < Pixels(17);
        var right = x >= (_overflow.Visible ? _overflow.Left : Width) - Pixels(17);
        if (!left && !right)
            return;
        var next = Math.Clamp(_firstVisible + (left ? -1 : 1), 0, _tabs.Length - _slots);
        if (next == _firstVisible)
            return;
        _firstVisible = next;
        _dragScroll = true;
        PerformLayout();
    }

    public void ClearDrop()
    {
        _marker.Visible = false;
        if (_dragScroll)
        {
            _dragScroll = false;
            PerformLayout();
        }
    }

    public void RemoveTab(PageTabButton tab)
    {
        _tip.SetToolTip(tab.SelectButton, null);
        tab.Dispose();
        PerformLayout();
    }

    public void ApplyPalette()
    {
        BackColor = PreviewTheme.Window;
        _overflow.BackColor = PreviewTheme.Window;
        _marker.BackColor = PreviewTheme.Focus;
        foreach (var tab in _tabs)
            tab.ApplyPalette();
        Invalidate(invalidateChildren: true);
    }

    private void PopulateTabList()
    {
        while (_menu.Items.Count > 0)
            _menu.Items[0].Dispose();

        _menu.ForeColor = PreviewTheme.Text;
        foreach (var tab in _tabs)
        {
            var item = new ToolStripMenuItem(tab.Title.Replace("&", "&&"))
            {
                Checked = tab == _active,
                ForeColor = PreviewTheme.Text,
                ToolTipText = tab.SelectButton.AccessibleDescription
            };
            item.Click += (_, _) => tab.ActivateTab();
            _menu.Items.Add(item);
        }
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        PerformLayout();
        Invalidate(invalidateChildren: true);
    }

    protected override void OnLayout(LayoutEventArgs e)
    {
        base.OnLayout(e);
        if (_tabs.Length == 0)
            return;
        var gap = Pixels(4);
        var minWidth = Pixels(123);
        var maxWidth = Pixels(208);
        var overflowWidth = Pixels(32);
        var y = Pixels(2);
        var height = Math.Max(0, Height - 2 * y);
        var needsOverflow = _tabs.Length * (minWidth + gap) - gap > Width;
        _overflow.Visible = needsOverflow;
        if (needsOverflow)
            _overflow.SetBounds(Width - overflowWidth, (Height - overflowWidth) / 2, overflowWidth, overflowWidth);

        var tabSpace = Math.Max(0, Width - (needsOverflow ? overflowWidth + gap : 0));
        var slots = Math.Max(1, Math.Min(_tabs.Length, (tabSpace + gap) / (minWidth + gap)));
        var selected = _active is null ? 0 : Math.Max(0, Array.IndexOf(_tabs, _active));
        _firstVisible = Math.Clamp(_firstVisible, 0, Math.Max(0, _tabs.Length - slots));
        _slots = slots;
        if (!_dragScroll)
            _firstVisible = Math.Clamp(_firstVisible, Math.Max(0, selected - slots + 1), selected);
        var width = Math.Min(maxWidth, Math.Max(0, (tabSpace + gap) / slots - gap));

        for (var index = 0; index < _tabs.Length; index++)
        {
            var tab = _tabs[index];
            var slot = index - _firstVisible;
            var visible = slot >= 0 && slot < slots;
            // Hiding the source HWND would cancel capture during edge scrolling.
            if (!visible && tab.Dragging)
            {
                tab.Left = -tab.Width;
                continue;
            }
            tab.Visible = visible;
            if (visible)
                tab.SetBounds(slot * (width + gap), y, width, height);
        }
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            _menu.Dispose();
            _tip.Dispose();
            _titleFont.Dispose();
            _originFont.Dispose();
        }
    }

    private int Pixels(int value) => (value * DeviceDpi + 48) / 96;

    internal sealed class PageTabButton : Panel
    {
        private readonly Action _select;
        private readonly TabSelector _selector;
        private readonly ToolbarButton? _close;
        private bool _selected;
        private bool _hover;
        private bool _inPane;
        public bool Dragging { get; set; }
        public Button SelectButton => _selector;
        public string Title => _selector.Text;

        public PageTabButton(Action select, Action close, bool pinned, Font titleFont, Font originFont)
        {
            _select = select;
            _selector = new TabSelector(titleFont, originFont);
            _selector.Click += (_, _) => { if (!Dragging) ActivateTab(); };
            _selector.MouseEnter += (_, _) => SetHover(true);
            _selector.MouseLeave += (_, _) => SetHover(false);
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);

            Controls.Add(_selector);
            if (!pinned)
            {
                _close = new ToolbarButton("PageTabClose", "关闭标签", ToolbarIcon.Close);
                _close.Click += (_, _) => close();
                _close.MouseEnter += (_, _) => SetHover(true);
                _close.MouseLeave += (_, _) => SetHover(false);
                Controls.Add(_close);
                _selector.MouseUp += (_, e) =>
                {
                    if (e.Button == MouseButtons.Middle)
                        close();
                };
            }
        }

        public void SetIdentity(string title, string origin, string detail)
        {
            _selector.Text = title;
            _selector.AccessibleName = title;
            _selector.AccessibleDescription = origin;
            _selector.Detail = detail;
            if (_close is not null)
                _close.AccessibleName = $"关闭标签 {title}";
            _selector.Invalidate();
        }

        public void ActivateTab() => _select();

        public void SetSelected(bool selected)
        {
            if (_selected == selected)
                return;
            _selected = selected;
            _selector.SelectedTab = selected;
            ApplyPalette();
        }

        public void SetInPane(bool displayed)
        {
            if (_inPane == displayed)
                return;
            _inPane = displayed;
            ApplyPalette();
        }

        private Color TabSurface => _selected ? PreviewTheme.SelectedTab :
            _hover || _inPane ? PreviewTheme.Surface : PreviewTheme.Window;

        public void ApplyPalette()
        {
            var surface = TabSurface;
            _selector.BackColor = surface;
            if (_close is not null)
                _close.BackColor = surface;
            Invalidate(invalidateChildren: true);
        }

        private void SetHover(bool hover)
        {
            if (_hover == hover)
                return;
            _hover = hover;
            ApplyPalette();
        }

        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e);
            if (_selector is null)
                return;
            var closeWidth = _close is null ? 0 : Pixels(26);
            var left = Pixels(9);
            var top = Pixels(3);
            _selector.SetBounds(left, top, Math.Max(0, Width - closeWidth - left - Pixels(4)),
                Math.Max(0, Height - 2 * top));
            _close?.SetBounds(Width - closeWidth - Pixels(4), (Height - closeWidth) / 2, closeWidth, closeWidth);
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            using var background = new SolidBrush(PreviewTheme.Window);
            e.Graphics.FillRectangle(background, e.ClipRectangle);
            if ((!_selected && !_hover && !_inPane) || Width < 4 || Height < 4)
                return;

            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using var shape = PreviewTheme.RoundedPath(new Rectangle(0, 0, Width - 1, Height - 1), Pixels(10));
            using var color = new SolidBrush(TabSurface);
            e.Graphics.FillPath(color, shape);
            if (_selected && _inPane)
            {
                using var accent = new Pen(PreviewTheme.Focus, Pixels(2)) { StartCap = LineCap.Round, EndCap = LineCap.Round };
                e.Graphics.DrawLine(accent, Pixels(6), Height / 2 - Pixels(7), Pixels(6), Height / 2 + Pixels(7));
            }
        }

        private int Pixels(int value) => (value * DeviceDpi + 48) / 96;
    }

    private sealed class TabSelector : Button
    {
        private readonly Font _originFont;
        public string Detail { get; set; } = "";
        public bool SelectedTab { get; set; }

        public TabSelector(Font titleFont, Font originFont)
        {
            _originFont = originFont;
            Font = titleFont;
            Name = "PageTabSelect";
            AccessibleRole = AccessibleRole.PageTab;
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            UseMnemonic = false;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Opaque, true);
            BackColor = PreviewTheme.Window;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.Clear(BackColor);
            var dpiScale = DeviceDpi / 96.0;
            var inset = (int)Math.Round(7 * dpiScale);
            var bounds = new Rectangle(inset, 0, Math.Max(0, Width - inset), Height);
            const TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding;
            if (SelectedTab && Detail.Length > 0)
            {
                var titleHeight = (int)Math.Round(17 * dpiScale);
                var originHeight = (int)Math.Round(14 * dpiScale);
                var y = Math.Max(0, (Height - titleHeight - originHeight) / 2);
                TextRenderer.DrawText(e.Graphics, Text, Font, new Rectangle(bounds.X, y, bounds.Width,
                    titleHeight), PreviewTheme.Text, flags);
                TextRenderer.DrawText(e.Graphics, Detail, _originFont,
                    new Rectangle(bounds.X, y + titleHeight, bounds.Width, originHeight), PreviewTheme.MutedText, flags);
            }
            else
            {
                TextRenderer.DrawText(e.Graphics, Text, Font, bounds, SelectedTab ? PreviewTheme.Text : PreviewTheme.MutedText, flags);
            }
            if (Focused && ShowFocusCues && Width > 8 && Height > 8)
            {
                using var pen = new Pen(PreviewTheme.Focus);
                using var shape = PreviewTheme.RoundedPath(new Rectangle(2, 2, Width - 5, Height - 5), inset / 2);
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                e.Graphics.DrawPath(pen, shape);
            }
        }
    }
}
