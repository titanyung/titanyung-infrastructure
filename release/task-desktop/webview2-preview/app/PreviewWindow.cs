using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Titanyung.WebView2Preview;

internal sealed class PreviewWindow : Form
{
    private const string Workbench = "https://task.titanyung.top/";
    private const string Television = "https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill };
    private readonly ToolStripLabel _site = new();
    private readonly ToolStripStatusLabel _status = new() { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
    private readonly ToolStripButton _back;
    private readonly ToolStripButton _forward;
    private readonly ToolStripButton _reload;
    private readonly ToolStripButton _home;
    private readonly ToolStripButton _television;
    private readonly ToolStripButton _close;
    private readonly SmokeTest? _smoke;
    private CoreWebView2Environment? _environment;
    private BrowserTab? _workbenchTab;
    private BrowserTab? _televisionTab;
    private bool _closing;
    private bool _openingTelevision;

    public PreviewWindow(SmokeTest? smoke = null)
    {
        _smoke = smoke;
        Text = "Titanyung Task · WebView2 预览";
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1260, 820);
        MinimumSize = new Size(620, 450);
        ShowInTaskbar = smoke is null;

        _back = MakeButton("返回", (_, _) => GoBack());
        _forward = MakeButton("前进", (_, _) => GoForward());
        _reload = MakeButton("刷新", (_, _) => Reload());
        _home = MakeButton("任务工作台", (_, _) => OpenWorkbench());
        _television = MakeButton("TVB 翡翠台", async (_, _) => await OpenTelevisionAsync());
        _close = MakeButton("关闭标签页", (_, _) => CloseActiveTab());
        var toolbar = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Dock = DockStyle.Fill };
        toolbar.Items.AddRange([_back, _forward, _reload, new ToolStripSeparator(), _home, _television,
            new ToolStripSeparator(), _close, new ToolStripSeparator(), _site]);
        var statusBar = new StatusStrip { Dock = DockStyle.Fill, SizingGrip = false };
        statusBar.Items.Add(_status);

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(toolbar, 0, 0);
        layout.Controls.Add(_tabs, 0, 1);
        layout.Controls.Add(statusBar, 0, 2);
        Controls.Add(layout);

        _tabs.SelectedIndexChanged += (_, _) => UpdateToolbar();
        Shown += async (_, _) => await StartAsync();
        FormClosing += (_, _) => _closing = true;
        UpdateToolbar();
    }

    private static ToolStripButton MakeButton(string label, EventHandler click)
    {
        var button = new ToolStripButton(label) { DisplayStyle = ToolStripItemDisplayStyle.Text };
        button.Click += click;
        return button;
    }

    private BrowserTab? ActiveTab => _tabs.SelectedTab?.Tag as BrowserTab;
    private CoreWebView2? ActiveCore => ActiveTab?.View.CoreWebView2;
    internal CoreWebView2? CurrentCore => ActiveCore;
    internal int BrowserTabCount => _tabs.TabCount;

    private async Task StartAsync()
    {
        _status.Text = "正在初始化 WebView2…";
        try
        {
            var profile = _smoke?.ProfilePath ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Titanyung Task WebView2 Preview",
                "WebView2Profile");
            Directory.CreateDirectory(profile);
            var options = new CoreWebView2EnvironmentOptions { ReleaseChannels = CoreWebView2ReleaseChannels.Stable };
            _environment = await CoreWebView2Environment.CreateAsync(null, profile, options);
            if (_closing)
                return;

            _workbenchTab = await CreateTabAsync("任务工作台");
            if (_closing)
                return;
            SelectTab(_workbenchTab);
            _workbenchTab.Core.Navigate(_smoke?.WorkbenchAddress ?? Workbench);
            if (_smoke is not null)
            {
                await _smoke.RunAsync(this, _environment.BrowserVersionString);
                Close();
            }
        }
        catch (Exception exception)
        {
            if (_closing || IsDisposed)
                return;
            if (_smoke is not null)
            {
                _smoke.Report.Error = SmokeReport.ErrorName(exception);
                Close();
                return;
            }

            _status.Text = exception is WebView2RuntimeNotFoundException
                ? "找不到 Microsoft Edge WebView2 Runtime。请安装 Evergreen Runtime 后重新启动。"
                : "无法启动 WebView2。请重新打开预览版。";
            UpdateToolbar();
        }
    }

    private async Task<BrowserTab> CreateTabAsync(string title)
    {
        var page = new TabPage(title);
        var view = new WebView2 { Dock = DockStyle.Fill };
        var tab = new BrowserTab(page, view, title);
        page.Tag = tab;
        page.Controls.Add(view);
        _tabs.TabPages.Add(page);
        try
        {
            await view.EnsureCoreWebView2Async(_environment);
            if (_closing || view.IsDisposed)
                throw new OperationCanceledException();
            ConfigureTab(tab);
            return tab;
        }
        catch
        {
            CloseTab(tab, allowWorkbench: true);
            throw;
        }
    }

    private void ConfigureTab(BrowserTab tab)
    {
        var core = tab.Core;
        core.Settings.IsWebMessageEnabled = false;
        core.Settings.AreHostObjectsAllowed = false;
        core.NavigationStarting += (_, args) =>
        {
            if (!IsAllowedNavigation(args.Uri))
            {
                args.Cancel = true;
                return;
            }
            SetTabStatus(tab, "正在加载…");
        };
        core.FrameNavigationStarting += (_, args) =>
        {
            if (!IsAllowedNavigation(args.Uri) && args.Uri != "about:srcdoc")
                args.Cancel = true;
        };
        core.LaunchingExternalUriScheme += (_, args) => args.Cancel = true;
        core.SourceChanged += (_, _) => { if (ActiveTab == tab) UpdateToolbar(); };
        core.HistoryChanged += (_, _) => { if (ActiveTab == tab) UpdateToolbar(); };
        core.NavigationCompleted += (_, args) =>
        {
            if (args.IsSuccess)
                SetTabStatus(tab, "");
            else if (args.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled)
                SetTabStatus(tab, "网页加载失败，可刷新重试。");
            if (ActiveTab == tab)
                UpdateToolbar();
        };
        core.DocumentTitleChanged += (_, _) =>
        {
            var title = new string(core.DocumentTitle.Where(character => !char.IsControl(character)).Take(42).ToArray());
            tab.Page.Text = string.IsNullOrWhiteSpace(title) ? tab.DefaultTitle : title;
        };
        core.NewWindowRequested += (_, args) => OpenPopupAsync(tab, args);
        core.WindowCloseRequested += (_, _) => CloseTab(tab);
        core.BasicAuthenticationRequested += (_, args) => AuthenticateAsync(tab, args);
        _smoke?.ConfigureFixtureControl(core);
    }

    private static bool TryWebAddress(string address, out Uri? uri) =>
        Uri.TryCreate(address, UriKind.Absolute, out uri) &&
        (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp) &&
        uri.UserInfo.Length == 0 && !string.IsNullOrEmpty(uri.Host);

    internal static string DisplayHost(Uri uri)
    {
        var host = uri.HostNameType == UriHostNameType.IPv6 ? $"[{uri.IdnHost}]" : uri.IdnHost;
        return uri.IsDefaultPort ? host : $"{host}:{uri.Port}";
    }

    private bool IsAllowedNavigation(string address) =>
        address == "about:blank" ||
        (TryWebAddress(address, out var uri) && (_smoke is null || _smoke.IsFixtureUri(uri!)));

    private async void OpenPopupAsync(BrowserTab opener, CoreWebView2NewWindowRequestedEventArgs args)
    {
        args.Handled = true;
        if (_closing || opener.View.IsDisposed || !IsAllowedNavigation(args.Uri))
            return;

        var deferral = args.GetDeferral();
        BrowserTab? popup = null;
        try
        {
            popup = await CreateTabAsync("网页");
            if (_closing || opener.View.IsDisposed || popup.View.IsDisposed)
                return;
            args.NewWindow = popup.Core;
            SelectTab(popup);
            popup = null;
        }
        catch (Exception)
        {
            if (!_closing)
                SetTabStatus(opener, "无法打开此网页。");
        }
        finally
        {
            if (popup is not null)
                CloseTab(popup);
            deferral.Complete();
        }
    }

    private async void AuthenticateAsync(BrowserTab tab, CoreWebView2BasicAuthenticationRequestedEventArgs args)
    {
        args.Cancel = true;
        if (_closing || !TryWebAddress(args.Uri, out var uri) || uri!.Scheme != Uri.UriSchemeHttps)
            return;

        var deferral = args.GetDeferral();
        try
        {
            // WebView2 callbacks must return before WinForms enters a modal message loop.
            await Task.Yield();
            if (_closing || tab.View.IsDisposed)
                return;

            if (_smoke is not null)
            {
                _smoke.RespondToFixtureAuthentication(uri!, args);
                return;
            }

            SelectTab(tab);
            using var dialog = new AuthenticationDialog(uri!);
            if (dialog.ShowDialog(this) == DialogResult.OK)
            {
                args.Response.UserName = dialog.Username;
                args.Response.Password = dialog.Password;
                args.Cancel = false;
            }
        }
        catch (Exception)
        {
            if (!_closing)
                SetTabStatus(tab, "网页验证无法完成。");
        }
        finally
        {
            deferral.Complete();
        }
    }

    internal void OpenWorkbench()
    {
        if (_workbenchTab is null || _closing)
            return;
        SelectTab(_workbenchTab);
        _workbenchTab.Core.Navigate(_smoke?.WorkbenchAddress ?? Workbench);
    }

    internal async Task OpenTelevisionAsync()
    {
        if (_environment is null || _closing || _openingTelevision)
            return;
        _openingTelevision = true;
        _television.Enabled = false;
        try
        {
            if (_televisionTab is null)
                _televisionTab = await CreateTabAsync("TVB 翡翠台");
            if (!_closing)
            {
                SelectTab(_televisionTab);
                _televisionTab.Core.Navigate(_smoke?.TelevisionAddress ?? Television);
            }
        }
        catch
        {
            if (_smoke is not null)
                throw;
            if (ActiveTab is { } tab && !_closing)
                SetTabStatus(tab, "无法打开 TVB 直播网页。");
        }
        finally
        {
            _openingTelevision = false;
            if (!_closing)
                UpdateToolbar();
        }
    }

    private void SelectTab(BrowserTab tab)
    {
        _tabs.SelectedTab = tab.Page;
        UpdateToolbar();
    }

    private void CloseActiveTab()
    {
        if (ActiveTab is { } tab)
            CloseTab(tab);
    }

    private void CloseTab(BrowserTab tab, bool allowWorkbench = false)
    {
        if ((!allowWorkbench && tab == _workbenchTab) || tab.Page.IsDisposed)
            return;
        if (tab == _televisionTab)
            _televisionTab = null;
        _tabs.TabPages.Remove(tab.Page);
        tab.Page.Dispose();
        if (!_closing)
            UpdateToolbar();
    }

    internal void GoBack()
    {
        if (ActiveCore is { CanGoBack: true } core)
            core.GoBack();
    }

    private void GoForward()
    {
        if (ActiveCore is { CanGoForward: true } core)
            core.GoForward();
    }

    internal void Reload() => ActiveCore?.Reload();

    private void UpdateToolbar()
    {
        var tab = ActiveTab;
        var core = ActiveCore;
        _back.Enabled = core?.CanGoBack == true;
        _forward.Enabled = core?.CanGoForward == true;
        _reload.Enabled = core is not null;
        _home.Enabled = _workbenchTab is not null;
        _television.Enabled = _workbenchTab is not null && !_openingTelevision;
        _close.Enabled = tab is not null && tab != _workbenchTab;
        _site.Text = core is not null && TryWebAddress(core.Source, out var uri) ? DisplayHost(uri!) : "";
        if (tab is not null)
            _status.Text = tab.StatusText;
    }

    private void SetTabStatus(BrowserTab tab, string message)
    {
        tab.StatusText = message;
        if (ActiveTab == tab)
            _status.Text = message;
    }

    private sealed record BrowserTab(TabPage Page, WebView2 View, string DefaultTitle)
    {
        public CoreWebView2 Core => View.CoreWebView2;
        public string StatusText { get; set; } = "";
    }
}
