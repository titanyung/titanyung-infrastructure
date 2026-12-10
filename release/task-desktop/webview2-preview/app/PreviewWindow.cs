using System.Runtime.InteropServices;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Titanyung.WebView2Preview;

internal sealed class PreviewWindow : Form
{
    private const string Workbench = "https://task.titanyung.top/";
    private const string JadeLive = "https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";
    private const string MyTvProfile = "MyTvSuper";
    private readonly PreviewWindow _workspace;
    private readonly SmokeTest? _smoke;
    private readonly string _defaultPageTitle;
    private readonly BrowserProfile _profile;
    private readonly WebView2 _view;
    private readonly Panel _contentHost;
    private readonly NavigationChrome _chrome;
    private readonly List<PreviewWindow> _secondaryWindows = [];
    private CoreWebView2Environment? _environment;
    private PreviewWindow? _lastOpenedWindow;
    private CancellationTokenSource? _jadePlaybackWatch;
    private string _status = "正在初始化 WebView2…";
    private ulong _navigationId;
    private bool _ready;
    private bool _closing;
    private bool _endSession;

    public PreviewWindow(SmokeTest? smoke = null) : this(null, smoke, PreviewTheme.AppName)
    {
        Shown += async (_, _) => await StartAsync();
    }

    private enum BrowserProfile { Default, MyTv, MyTvGuest }

    private PreviewWindow(PreviewWindow? workspace, SmokeTest? smoke, string pageTitle, BrowserProfile profile = BrowserProfile.Default)
    {
        _workspace = workspace ?? this;
        _smoke = smoke;
        _defaultPageTitle = pageTitle;
        _profile = profile;
        Text = IsWorkspace ? PreviewTheme.AppName : $"{pageTitle} · {PreviewTheme.AppName}";
        Icon = PreviewTheme.WindowIcon;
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
        _chrome = new NavigationChrome(GoBack, GoForward, Reload, OpenJadeGuestAsync);
        Controls.Add(_contentHost);
        Controls.Add(_chrome);
        UpdateChrome();
    }

    private bool IsWorkspace => _workspace == this;
    internal CoreWebView2? CurrentCore => _view.CoreWebView2;
    internal PreviewWindow? LastOpenedWindow => _lastOpenedWindow;
    internal int BrowserWindowCount => 1 + _workspace._secondaryWindows.Count;
    internal int NavigationChromeHeight => _chrome.Height;
    internal int NavigationButtonCount => _chrome.NavigationButtonCount;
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
        StopJadePlaybackWatch();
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
        CoreWebView2ControllerOptions? options = null;
        if (_profile != BrowserProfile.Default)
        {
            options = environment.CreateCoreWebView2ControllerOptions();
            var guest = _profile == BrowserProfile.MyTvGuest;
            options.ProfileName = guest ? MyTvProfile + "Guest" : MyTvProfile;
            options.IsInPrivateModeEnabled = guest;
        }
        await _view.EnsureCoreWebView2Async(environment, options);
        if (_closing || IsDisposed)
            throw new OperationCanceledException();

        var core = CurrentCore!;
        // The Basic level lets the player use the Google tag's storage in this profile.
        if (_profile != BrowserProfile.Default)
            core.Profile.PreferredTrackingPreventionLevel = CoreWebView2TrackingPreventionLevel.Basic;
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
            var jade = args.IsUserInitiated && !args.IsRedirected ? DashboardJadeAddress(core.Source, args.Uri) : null;
            var profile = ProfileForNavigation(args.Uri);
            if (jade is not null || profile != _profile)
            {
                args.Cancel = true;
                if (_profile == BrowserProfile.MyTvGuest && (args.IsRedirected || !args.IsUserInitiated))
                {
                    SetStatus("站外跳转已停止。");
                    return;
                }
                var destination = jade ?? args.Uri;
                _ = OpenSecondaryWindowAsync(popup => popup.Navigate(destination), profile);
                return;
            }
            StopJadePlaybackWatch();
            _navigationId = args.NavigationId;
            SetStatus("正在加载…");
        };
        core.FrameNavigationStarting += (_, args) =>
        {
            if (!IsAllowedNavigation(args.Uri) && args.Uri != "about:srcdoc")
                args.Cancel = true;
        };
        core.LaunchingExternalUriScheme += (_, args) => args.Cancel = true;
        core.SourceChanged += (_, args) =>
        {
            UpdateChrome();
            if (!args.IsNewDocument)
                WatchJadePlayback(core);
        };
        core.HistoryChanged += (_, _) => UpdateChrome();
        core.NavigationCompleted += (_, args) =>
        {
            if (args.NavigationId != _navigationId)
                return;
            SetStatus(args.IsSuccess || args.WebErrorStatus == CoreWebView2WebErrorStatus.OperationCanceled
                ? ""
                : "网页加载失败，可刷新重试。");
            if (args.IsSuccess)
                WatchJadePlayback(core);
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

    private BrowserProfile ProfileForNavigation(string address)
    {
        if (address == "about:blank")
            return _profile;
        var isMyTv = _smoke?.IsTelevisionAddress(address) ??
            (Uri.TryCreate(address, UriKind.Absolute, out var uri) &&
            uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort &&
            (uri.Host == "mytvsuper.com" || uri.Host.EndsWith(".mytvsuper.com", StringComparison.Ordinal)));
        if (!isMyTv)
            return BrowserProfile.Default;
        return _profile == BrowserProfile.MyTvGuest ? BrowserProfile.MyTvGuest : BrowserProfile.MyTv;
    }

    internal static bool IsJadeLiveAddress(string address)
    {
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort || uri.UserInfo.Length != 0 ||
            uri.Host is not ("mytvsuper.com" or "www.mytvsuper.com"))
            return false;

        return uri.AbsolutePath.Split('/') is ["", "tc" or "sc" or "en", "live", "81", ..];
    }

    private bool IsJadePlayback(string address) =>
        _smoke?.IsJadePlaybackAddress(address) ?? IsJadeLiveAddress(address);

    private void StopJadePlaybackWatch()
    {
        _jadePlaybackWatch?.Cancel();
        _jadePlaybackWatch = null;
        _chrome.SetJadeGuestRetryVisible(false);
    }

    private void WatchJadePlayback(CoreWebView2 core)
    {
        StopJadePlaybackWatch();
        if (_closing || _profile != BrowserProfile.MyTv || !IsJadePlayback(core.Source))
            return;

        var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        _jadePlaybackWatch = timeout;
        _ = CheckForJadeTrackerErrorAsync(core, core.Source, timeout);
    }

    private async Task CheckForJadeTrackerErrorAsync(CoreWebView2 core, string source, CancellationTokenSource timeout)
    {
        try
        {
            var wasBlocked = false;
            // The player can report this error after the page has finished loading.
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), timeout.Token);
                var blocked = await core.ExecuteScriptAsync(
                    "document.body?.innerText.includes('BLOCKS_TRACKERS-googletag') === true").WaitAsync(timeout.Token) == "true";
                if (_closing || timeout.IsCancellationRequested || core.Source != source)
                    return;
                if (blocked != wasBlocked)
                    _chrome.SetJadeGuestRetryVisible(blocked);
                wasBlocked = blocked;
            }
        }
        catch (Exception error) when (error is OperationCanceledException or InvalidOperationException or COMException) { }
        finally
        {
            if (ReferenceEquals(_jadePlaybackWatch, timeout))
                _jadePlaybackWatch = null;
            timeout.Dispose();
        }
    }

    private Task OpenJadeGuestAsync()
    {
        if (_profile != BrowserProfile.MyTv || CurrentCore is not { } core || !IsJadePlayback(core.Source))
            return Task.CompletedTask;
        var destination = _smoke?.TelevisionAddress ?? JadeLive;
        return OpenSecondaryWindowAsync(guest => guest.Navigate(destination), BrowserProfile.MyTvGuest);
    }

    internal static string? DashboardJadeAddress(string source, string address)
    {
        if (!Uri.TryCreate(source, UriKind.Absolute, out var opener) ||
            opener.Scheme != Uri.UriSchemeHttps || !opener.IsDefaultPort || opener.UserInfo.Length != 0 ||
            opener.Host is not ("task.titanyung.top" or "nav.titanyung.top") ||
            !Uri.TryCreate(address, UriKind.Absolute, out var target) ||
            target.Scheme != Uri.UriSchemeHttps || !target.IsDefaultPort || target.UserInfo.Length != 0 ||
            target.Host is not ("mytvsuper.com" or "www.mytvsuper.com") ||
            target.Query.Length != 0 || target.Fragment.Length != 0)
            return null;

        var path = Uri.UnescapeDataString(target.AbsolutePath).TrimEnd('/');
        return path is "" or "/tc" or "/tc/home" or "/tc/live/81" or "/tc/live/81/翡翠台" ? JadeLive : null;
    }

    private async void OpenPopupAsync(CoreWebView2NewWindowRequestedEventArgs args)
    {
        args.Handled = true;
        if (!IsAllowedNavigation(args.Uri))
            return;

        var destination = DashboardJadeAddress(CurrentCore?.Source ?? "", args.Uri) ?? args.Uri;
        var profile = ProfileForNavigation(destination);
        if (_profile == BrowserProfile.MyTvGuest && profile != _profile && !args.IsUserInitiated)
            return;
        var deferral = args.GetDeferral();
        try
        {
            await OpenSecondaryWindowAsync(core =>
            {
                // WebView2 requires NewWindow to share the opener's profile.
                if (destination == args.Uri && profile == _profile)
                    args.NewWindow = core;
                else
                    core.Navigate(destination);
            }, profile);
        }
        finally
        {
            deferral.Complete();
        }
    }

    private async Task OpenSecondaryWindowAsync(Action<CoreWebView2> navigate, BrowserProfile profile)
    {
        var environment = _environment;
        if (environment is null || _closing || _workspace._closing)
            return;

        PreviewWindow? popup = null;
        try
        {
            popup = ShowSecondaryWindow("网页", profile);
            var core = await popup.InitializeBrowserAsync(environment);
            if (_closing || _workspace._closing)
                return;

            navigate(core);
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

    private PreviewWindow ShowSecondaryWindow(string title, BrowserProfile profile)
    {
        var window = new PreviewWindow(_workspace, _smoke, title, profile);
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

    private void UpdateChrome()
    {
        if (_closing || IsDisposed)
            return;
        var core = CurrentCore;
        _chrome.SetState(core?.CanGoBack == true, core?.CanGoForward == true, _ready);
        var title = core is null ? "" : new string(core.DocumentTitle
            .Where(character => !char.IsControl(character)).Take(72).ToArray());
        if (string.IsNullOrWhiteSpace(title))
            title = _defaultPageTitle;
        var origin = core is not null && TryWebAddress(core.Source, out var uri)
            ? $"{uri!.Scheme}://{DisplayHost(uri)}"
            : "";
        var status = _profile == BrowserProfile.MyTvGuest
            ? string.IsNullOrEmpty(_status) ? "访客模式" : "访客模式  ·  " + _status
            : _status;
        _chrome.SetPage(title, origin, status);
        Text = IsWorkspace ? PreviewTheme.AppName : $"{title} · {PreviewTheme.AppName}";
    }

    private void SetStatus(string message)
    {
        _status = message;
        UpdateChrome();
    }
}
