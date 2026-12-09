using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Titanyung.WebView2Preview;

internal sealed class PreviewWindow : Form
{
    private const string Workbench = "https://task.titanyung.top/";
    private const string Television = "https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";
    private readonly PreviewWindow _workspace;
    private readonly SmokeTest? _smoke;
    private readonly string _defaultPageTitle;
    private readonly WebView2 _view;
    private readonly Panel _contentHost;
    private readonly NavigationChrome _chrome;
    private readonly List<PreviewWindow> _secondaryWindows = [];
    private CoreWebView2Environment? _environment;
    private PreviewWindow? _televisionWindow;
    private PreviewWindow? _lastOpenedWindow;
    private string _status = "正在初始化 WebView2…";
    private ulong _navigationId;
    private bool _ready;
    private bool _closing;
    private bool _openingTelevision;
    private bool _endSession;

    public PreviewWindow(SmokeTest? smoke = null) : this(null, smoke, "任务工作台")
    {
        Shown += async (_, _) => await StartAsync();
    }

    private PreviewWindow(PreviewWindow? workspace, SmokeTest? smoke, string pageTitle)
    {
        _workspace = workspace ?? this;
        _smoke = smoke;
        _defaultPageTitle = pageTitle;
        Text = pageTitle + " · Titanyung Task";
        Name = IsWorkspace ? "TaskWorkbenchWindow" : "TaskBrowserWindow";
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1160, 736);
        MinimumSize = new Size(620, 450);
        ShowInTaskbar = smoke is null;

        _view = new WebView2
        {
            Name = "EmbeddedWebView",
            Dock = DockStyle.Fill,
            DefaultBackgroundColor = PreviewTheme.Window
        };
        _contentHost = new Panel
        {
            Name = "WebContent",
            Dock = DockStyle.Fill,
            BackColor = PreviewTheme.Window
        };
        _contentHost.Controls.Add(_view);
        _chrome = new NavigationChrome(GoBack, GoForward, Reload, OpenWorkbench, OpenTelevisionAsync);
        Controls.Add(_contentHost);
        Controls.Add(_chrome);
        UpdateChrome();
    }

    private bool IsWorkspace => _workspace == this;
    internal CoreWebView2? CurrentCore => _view.CoreWebView2;
    internal PreviewWindow? LastOpenedWindow => _lastOpenedWindow;
    internal PreviewWindow? TelevisionWindow => _workspace._televisionWindow;
    internal int BrowserWindowCount => 1 + _workspace._secondaryWindows.Count;
    internal int NavigationChromeHeight => _chrome.Height;
    internal Rectangle ActiveContentBounds => _contentHost.Bounds;

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        PreviewTheme.ApplyTitleBar(this);
    }

    protected override void OnSystemColorsChanged(EventArgs e)
    {
        base.OnSystemColorsChanged(e);
        PreviewTheme.ApplyTitleBar(this);
        if (_chrome is null)
            return;
        _chrome.ApplyPalette();
        _contentHost.BackColor = PreviewTheme.Window;
        _view.DefaultBackgroundColor = PreviewTheme.Window;
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        base.OnFormClosing(e);
        if (e.Cancel)
            return;

        if (IsWorkspace && !_endSession && e.CloseReason == CloseReason.UserClosing &&
            _secondaryWindows.Count > 0)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        _closing = true;
        if (IsWorkspace)
        {
            foreach (var window in _secondaryWindows.ToArray())
                window.Close();
        }
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        switch (keyData)
        {
            case Keys.Alt | Keys.Left:
                GoBack();
                return true;
            case Keys.Alt | Keys.Right:
                GoForward();
                return true;
            case Keys.F5:
            case Keys.Control | Keys.R:
                Reload();
                return true;
            case Keys.Alt | Keys.Home:
                OpenWorkbench();
                return true;
            case Keys.Control | Keys.W when !IsWorkspace:
                Close();
                return true;
            default:
                return base.ProcessCmdKey(ref msg, keyData);
        }
    }

    private async Task StartAsync()
    {
        try
        {
            var profile = _smoke?.ProfilePath ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Titanyung Task WebView2 Preview",
                "WebView2Profile");
            Directory.CreateDirectory(profile);
            var options = new CoreWebView2EnvironmentOptions { ReleaseChannels = CoreWebView2ReleaseChannels.Stable };
            var environment = await CoreWebView2Environment.CreateAsync(null, profile, options);
            if (_closing)
                return;

            var core = await InitializeBrowserAsync(environment);
            core.Navigate(_smoke?.WorkbenchAddress ?? Workbench);
            if (_smoke is not null)
            {
                await _smoke.RunAsync(this, environment.BrowserVersionString);
                EndSession();
            }
        }
        catch (Exception exception)
        {
            if (_closing || IsDisposed)
                return;
            if (_smoke is not null)
            {
                _smoke.Report.Error = SmokeReport.ErrorName(exception);
                EndSession();
                return;
            }

            SetStatus(exception is WebView2RuntimeNotFoundException
                ? "找不到 WebView2 Runtime。请安装 Evergreen Runtime 后重新启动。"
                : "无法启动 WebView2。请重新打开预览版。");
        }
    }

    private async Task<CoreWebView2> InitializeBrowserAsync(CoreWebView2Environment environment)
    {
        _environment = environment;
        await _view.EnsureCoreWebView2Async(environment);
        if (_closing || IsDisposed)
            throw new OperationCanceledException();

        var core = CurrentCore!;
        ConfigureBrowser(core);
        _ready = true;
        UpdateChrome();
        return core;
    }

    private void ConfigureBrowser(CoreWebView2 core)
    {
        core.Settings.IsWebMessageEnabled = false;
        core.Settings.AreHostObjectsAllowed = false;
        core.NavigationStarting += (_, args) =>
        {
            if (!IsAllowedNavigation(args.Uri))
            {
                args.Cancel = true;
                return;
            }
            _navigationId = args.NavigationId;
            SetStatus("正在加载…");
        };
        core.FrameNavigationStarting += (_, args) =>
        {
            if (!IsAllowedNavigation(args.Uri) && args.Uri != "about:srcdoc")
                args.Cancel = true;
        };
        core.LaunchingExternalUriScheme += (_, args) => args.Cancel = true;
        core.SourceChanged += (_, _) => UpdateChrome();
        core.HistoryChanged += (_, _) => UpdateChrome();
        core.NavigationCompleted += (_, args) =>
        {
            if (args.NavigationId != _navigationId)
                return;
            SetStatus(args.IsSuccess || args.WebErrorStatus == CoreWebView2WebErrorStatus.OperationCanceled
                ? ""
                : "网页加载失败，可刷新重试。");
        };
        core.DocumentTitleChanged += (_, _) => UpdateChrome();
        core.NewWindowRequested += (_, args) => OpenPopupAsync(args);
        core.WindowCloseRequested += (_, _) => { if (!IsWorkspace) Close(); };
        core.BasicAuthenticationRequested += (_, args) => AuthenticateAsync(args);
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

    private async void OpenPopupAsync(CoreWebView2NewWindowRequestedEventArgs args)
    {
        args.Handled = true;
        var environment = _environment;
        if (environment is null || _closing || _workspace._closing || !IsAllowedNavigation(args.Uri))
            return;

        var deferral = args.GetDeferral();
        PreviewWindow? popup = null;
        try
        {
            popup = ShowSecondaryWindow("网页");
            var core = await popup.InitializeBrowserAsync(environment);
            if (_closing || _workspace._closing)
                return;

            args.NewWindow = core;
            _lastOpenedWindow = popup;
            popup.BringForward();
            popup = null;
        }
        catch (Exception)
        {
            if (!_closing)
                SetStatus("无法打开此网页。");
        }
        finally
        {
            if (popup is not null && !popup.IsDisposed)
                popup.Close();
            deferral.Complete();
        }
    }

    private async void AuthenticateAsync(CoreWebView2BasicAuthenticationRequestedEventArgs args)
    {
        args.Cancel = true;
        if (_closing || !TryWebAddress(args.Uri, out var uri) || uri!.Scheme != Uri.UriSchemeHttps)
            return;

        var deferral = args.GetDeferral();
        try
        {
            // WebView2 callbacks must return before WinForms enters a modal message loop.
            await Task.Yield();
            if (_closing || IsDisposed)
                return;

            if (_smoke is not null)
            {
                _smoke.RespondToFixtureAuthentication(uri!, args);
                return;
            }

            BringForward();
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
                SetStatus("网页验证无法完成。");
        }
        finally
        {
            deferral.Complete();
        }
    }

    internal void OpenWorkbench()
    {
        if (!_workspace._closing)
            _workspace.BringForward();
    }

    internal async Task OpenTelevisionAsync()
    {
        var workspace = _workspace;
        var environment = workspace._environment;
        if (environment is null || _closing || workspace._closing || workspace._openingTelevision)
            return;
        if (workspace._televisionWindow is { IsDisposed: false } existing)
        {
            existing.BringForward();
            return;
        }

        workspace._openingTelevision = true;
        workspace.UpdateWindowActions();
        PreviewWindow? television = null;
        try
        {
            television = ShowSecondaryWindow("TVB 翡翠台");
            var core = await television.InitializeBrowserAsync(environment);
            if (workspace._closing)
                return;
            core.Navigate(_smoke?.TelevisionAddress ?? Television);
            workspace._televisionWindow = television;
            _lastOpenedWindow = television;
            television.BringForward();
            television = null;
        }
        catch
        {
            if (_smoke is not null)
                throw;
            if (!_closing)
                SetStatus("无法打开 TVB 直播网页。");
        }
        finally
        {
            if (television is not null && !television.IsDisposed)
                television.Close();
            workspace._openingTelevision = false;
            if (!workspace._closing)
                workspace.UpdateWindowActions();
        }
    }

    private PreviewWindow ShowSecondaryWindow(string title)
    {
        var window = new PreviewWindow(_workspace, _smoke, title);
        var area = Screen.FromControl(this).WorkingArea;
        // Offset the new native window so the opener remains easy to select.
        window.StartPosition = FormStartPosition.Manual;
        window.ClientSize = new Size(
            Math.Min(window.ClientSize.Width, Math.Max(600, area.Width - 70)),
            Math.Min(window.ClientSize.Height, Math.Max(420, area.Height - 95)));
        window.Location = new Point(
            Math.Max(area.Left, Math.Min(Left + 26, area.Right - window.Width)),
            Math.Max(area.Top, Math.Min(Top + 26, area.Bottom - window.Height)));

        _workspace._secondaryWindows.Add(window);
        window.FormClosed += (_, _) =>
        {
            _workspace._secondaryWindows.Remove(window);
            if (_workspace._televisionWindow == window)
                _workspace._televisionWindow = null;
            if (_lastOpenedWindow == window)
                _lastOpenedWindow = null;
            _workspace.EndHiddenSessionWhenIdle();
        };
        try
        {
            window.Show();
            return window;
        }
        catch
        {
            _workspace._secondaryWindows.Remove(window);
            window.Dispose();
            throw;
        }
    }

    private void BringForward()
    {
        if (IsDisposed || _closing)
            return;
        if (!Visible)
            Show();
        if (WindowState == FormWindowState.Minimized)
            WindowState = FormWindowState.Normal;
        Activate();
    }

    private void EndHiddenSessionWhenIdle()
    {
        if (_closing || Visible || _secondaryWindows.Count != 0)
            return;

        BeginInvoke(() =>
        {
            if (!_closing && !Visible && _secondaryWindows.Count == 0)
                EndSession();
        });
    }

    private void EndSession()
    {
        _endSession = true;
        Close();
    }

    internal void GoBack()
    {
        if (CurrentCore is { CanGoBack: true } core)
            core.GoBack();
    }

    private void GoForward()
    {
        if (CurrentCore is { CanGoForward: true } core)
            core.GoForward();
    }

    internal void Reload() => CurrentCore?.Reload();

    private void UpdateWindowActions()
    {
        UpdateChrome();
        foreach (var window in _secondaryWindows)
            window.UpdateChrome();
    }

    private void UpdateChrome()
    {
        if (_closing || IsDisposed)
            return;
        var core = CurrentCore;
        _chrome.SetState(core?.CanGoBack == true, core?.CanGoForward == true, _ready,
            _workspace._ready, _workspace._ready && !_workspace._openingTelevision);
        var title = core is null ? "" : new string(core.DocumentTitle
            .Where(character => !char.IsControl(character)).Take(72).ToArray());
        if (string.IsNullOrWhiteSpace(title))
            title = _defaultPageTitle;
        var origin = core is not null && TryWebAddress(core.Source, out var uri)
            ? $"{uri!.Scheme}://{DisplayHost(uri)}"
            : "";
        _chrome.SetPage(title, origin, _status);
        Text = title + " · Titanyung Task";
    }

    private void SetStatus(string message)
    {
        _status = message;
        UpdateChrome();
    }
}
