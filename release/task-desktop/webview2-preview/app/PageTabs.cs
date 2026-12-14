namespace Titanyung.WebView2Preview;

internal sealed class PageTabs : Panel
{
    private readonly List<PageTabButton> _tabs = [];
    private readonly Button _list = new() { FlatStyle = FlatStyle.Flat, Text = "全部标签 ▾" };
    private readonly ContextMenuStrip _menu = new() { Renderer = new TabMenuRenderer() };
    private readonly ToolTip _tip = new();
    private PageTabButton? _active;
    private int _firstVisible;

    public PageTabs()
    {
        Name = "PageTabs";
        AccessibleName = "网页标签";
        Dock = DockStyle.Top;
        Height = Pixels(38);
        SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        _list.Click += (_, _) => ShowTabList();
        Controls.Add(_list);
        ApplyPalette();
    }

    public PageTabButton AddTab(Action select, Action close, bool pinned)
    {
        var tab = new PageTabButton(select, close, pinned);
        _tabs.Add(tab);
        Controls.Add(tab);
        tab.ApplyPalette();
        return tab;
    }

    public void Rename(PageTabButton tab, string title)
    {
        if (tab.Title == title)
            return;

        tab.Title = title;
        _tip.SetToolTip(tab.SelectButton, title);
    }

    public void SelectTab(PageTabButton tab)
    {
        _active?.SetSelected(false);
        _active = tab;
        tab.SetSelected(true);
        PerformLayout();
    }

    public void RemoveTab(PageTabButton tab)
    {
        _tabs.Remove(tab);
        _tip.SetToolTip(tab.SelectButton, null);
        tab.Dispose();
        PerformLayout();
    }

    public void ApplyPalette()
    {
        BackColor = PreviewTheme.Input;
        StyleButton(_list, PreviewTheme.Surface);
        foreach (var tab in _tabs)
            tab.ApplyPalette();
        Invalidate();
    }

    private void ShowTabList()
    {
        while (_menu.Items.Count > 0)
            _menu.Items[0].Dispose();

        _menu.ForeColor = PreviewTheme.Text;
        foreach (var tab in _tabs)
        {
            var item = new ToolStripMenuItem(tab.Title.Replace("&", "&&"))
            {
                Checked = tab == _active,
                ForeColor = PreviewTheme.Text
            };
            item.Click += (_, _) => tab.ActivateTab();
            _menu.Items.Add(item);
        }
        _menu.Show(_list, new Point(_list.Width, _list.Height), ToolStripDropDownDirection.BelowLeft);
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        Height = Pixels(38);
        PerformLayout();
    }

    protected override void OnLayout(LayoutEventArgs e)
    {
        base.OnLayout(e);
        var padding = Pixels(8);
        var gap = Pixels(4);
        var height = Height - 2 * gap;
        var listWidth = Pixels(102);
        var listLeft = ClientSize.Width - listWidth - padding;
        _list.SetBounds(listLeft, gap, listWidth, height);
        _list.Enabled = _tabs.Count > 1;
        var width = Math.Max(1, listLeft - padding - gap);
        var slots = Math.Max(1, Math.Min(_tabs.Count, width / Pixels(136)));
        var activeIndex = _active is null ? 0 : Math.Max(0, _tabs.IndexOf(_active));
        _firstVisible = Math.Clamp(_firstVisible, 0, Math.Max(0, _tabs.Count - slots));
        _firstVisible = Math.Clamp(_firstVisible, Math.Max(0, activeIndex - slots + 1), activeIndex);
        var tabWidth = Math.Min(Pixels(206), Math.Max(1, (width + gap) / slots - gap));

        for (var index = 0; index < _tabs.Count; index++)
        {
            var tab = _tabs[index];
            var slot = index - _firstVisible;
            tab.Visible = slot >= 0 && slot < slots;
            if (slot >= 0 && slot < slots)
                tab.SetBounds(padding + slot * (tabWidth + gap), gap, tabWidth, height);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _menu.Dispose();
            _tip.Dispose();
        }
        base.Dispose(disposing);
    }

    private int Pixels(int value) => (value * DeviceDpi + 48) / 96;

    private static void StyleButton(Button button, Color background)
    {
        button.BackColor = background;
        button.ForeColor = PreviewTheme.Text;
        button.FlatAppearance.BorderColor = PreviewTheme.Border;
        button.FlatAppearance.MouseOverBackColor = PreviewTheme.SurfaceHover;
        button.FlatAppearance.MouseDownBackColor = PreviewTheme.SurfacePressed;
    }

    private sealed class TabMenuRenderer() : ToolStripProfessionalRenderer(new TabMenuColors());

    private sealed class TabMenuColors : ProfessionalColorTable
    {
        public override Color ToolStripDropDownBackground => PreviewTheme.Surface;
        public override Color ImageMarginGradientBegin => PreviewTheme.Surface;
        public override Color ImageMarginGradientMiddle => PreviewTheme.Surface;
        public override Color ImageMarginGradientEnd => PreviewTheme.Surface;
        public override Color MenuItemSelected => PreviewTheme.SurfaceHover;
        public override Color MenuBorder => PreviewTheme.Border;
        public override Color MenuItemBorder => PreviewTheme.Border;
    }

    internal sealed class PageTabButton : Panel
    {
        private readonly Action _select;
        private readonly Button _close = new()
        {
            FlatStyle = FlatStyle.Flat,
            Dock = DockStyle.Right,
            Text = "×",
            AccessibleName = "关闭标签"
        };
        private bool _selected;

        public Button SelectButton { get; } = new()
        {
            FlatStyle = FlatStyle.Flat,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            UseMnemonic = false,
            AutoEllipsis = true
        };

        public PageTabButton(Action select, Action close, bool pinned)
        {
            _select = select;
            SelectButton.Click += (_, _) => ActivateTab();
            _close.Click += (_, _) => close();
            Controls.Add(SelectButton);
            if (!pinned)
            {
                Controls.Add(_close);
                SelectButton.MouseUp += (_, e) =>
                {
                    if (e.Button == MouseButtons.Middle)
                        close();
                };
            }
            _close.Width = Pixels(28);
            Padding = new Padding(1, 1, 1, Pixels(2));
            SelectButton.FlatAppearance.BorderSize = 0;
            _close.FlatAppearance.BorderSize = 0;
        }

        public string Title { get => SelectButton.Text; set => SelectButton.Text = value; }

        public void ActivateTab() => _select();

        public void SetSelected(bool selected)
        {
            _selected = selected;
            ApplyPalette();
        }

        public void ApplyPalette()
        {
            BackColor = _selected ? PreviewTheme.Accent : PreviewTheme.Border;
            var body = _selected ? PreviewTheme.Surface : PreviewTheme.Window;
            StyleButton(SelectButton, body);
            StyleButton(_close, body);
        }

        protected override void OnDpiChangedAfterParent(EventArgs e)
        {
            base.OnDpiChangedAfterParent(e);
            _close.Width = Pixels(28);
            Padding = new Padding(1, 1, 1, Pixels(2));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _close.Parent is null)
                _close.Dispose();
            base.Dispose(disposing);
        }

        private int Pixels(int value) => (value * DeviceDpi + 48) / 96;
    }
}
