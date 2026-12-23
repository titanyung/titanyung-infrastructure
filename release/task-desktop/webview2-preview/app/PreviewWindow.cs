using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Titanyung.WebView2Preview;

internal sealed class PreviewWindow : Form
{
    private const string Workbench = "https://task.titanyung.top/";
    private const string JadeLive = "https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";
    private const string MyTvProfile = "MyTvSuper";
    private const string WorkbenchTabTitle = "工作台";
    private const string StartingStatus = "正在初始化 WebView2…";
    private const string LoadingStatus = "正在加载…";
    private readonly BrowserSession _session;
    private readonly SmokeTest? _smoke;
    private readonly string _profilePath;
    private readonly bool _isolated;
    private readonly BrowserPaneHost _contentHost;
    private readonly NavigationChrome _chrome;
    private readonly PageTabs _tabStrip;
    private readonly List<BrowserTab> _tabs = [];
    private readonly List<BrowserTab> _panes = [];
    private readonly BrowserTab _workbench;
    private BrowserTab _active;
    private CoreWebView2Environment? _environment;
    private Task<CoreWebView2Environment>? _bwhEnvironment;
    private WorkbenchRelay? _relay;
    internal int RelayConnections => _relay?.Connections ?? 0;
    internal int RelayPort => _relay?.Port ?? 0;
    internal object ActiveTabIdentity => _active.Button;
    private bool _closing;
    private bool _layingOutPanes;

    private enum BrowserProfile { Default, WorkbenchBwh, MyTv, MyTvGuest }

    private sealed class BrowserTab(BrowserProfile profile, BrowserTab? opener)
    {
        public BrowserProfile Profile { get; set; } = profile;
        public bool ChangingRoute { get; set; }
        public string? RequestedAddress { get; set; }
        public BrowserTab? Opener { get; set; } = opener;
        public WebView2 View { get; set; } = CreateView();
        public static WebView2 CreateView() => new()
        {
            Name = "EmbeddedWebView",
            DefaultBackgroundColor = PreviewTheme.Window,
            Visible = false
        };
        public PageTabs.PageTabButton Button { get; set; } = null!;
        public CoreWebView2? Core => Closed ? null : View.CoreWebView2;
        public CancellationTokenSource? JadePlaybackWatch { get; set; }
        public string Status { get; set; } = StartingStatus;
        public ulong NavigationId { get; set; }
        public bool JadeTrackerBlocked { get; set; }
        public bool Closed { get; set; }
    }

    internal PreviewWindow(BrowserSession session, SmokeTest? smoke, string profilePath, bool isolated)
    {
        _session = session;
        _smoke = smoke;
        _profilePath = profilePath;
        _isolated = isolated;
        Text = PreviewTheme.AppName;
        Icon = PreviewTheme.WindowIcon;
        Name = isolated ? "TaskIsolatedWindow" : "TaskWorkbenchWindow";
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(1160, 736);
        MinimumSize = new Size(620, 450);
        ShowInTaskbar = smoke is null;

        _contentHost = new BrowserPaneHost();
        _tabStrip = new PageTabs();
        _chrome = new NavigationChrome(_tabStrip, GoBack, GoForward, Reload, ToggleWorkbenchAsync, OpenJadeGuestAsync, OpenIsolatedWindow);
        _chrome.SplitMenu.Opening += (_, e) =>
        {
            PopulateSplitMenu();
            e.Cancel = _tabs.Count < 2;
        };
        _chrome.SplitMenu.Closing += (_, e) =>
        {
            if (e.CloseReason == ToolStripDropDownCloseReason.ItemClicked)
                e.Cancel = true;
        };
        Controls.Add(_contentHost);
        Controls.Add(_chrome);

        _workbench = AddTab(BrowserProfile.Default, null);
        _active = _workbench;
        _panes.Add(_workbench);
        ApplyPaneLayout(_workbench);
        Shown += async (_, _) => await StartAsync();
    }

    internal CoreWebView2? CurrentCore => _active.Core;
    internal CoreWebView2? LastOpenedTab { get; private set; }
    internal PreviewWindow? LastIsolatedWindow { get; private set; }
    internal int BrowserTabCount => _tabs.Count;
    internal int BrowserWindowCount => _session.Count;
    internal int VisiblePaneCount => _panes.Count;
    internal int NavigationChromeHeight => _chrome.Height;
    internal int NavigationButtonCount => _chrome.NavigationButtonCount;
    internal Rectangle ActiveContentBounds => _contentHost.Bounds;
    internal Rectangle PaneBounds(CoreWebView2 core) => _panes.Find(tab => tab.Core == core)?.View.Bounds ?? Rectangle.Empty;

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
        foreach (var tab in _tabs)
            tab.View.DefaultBackgroundColor = PreviewTheme.Window;
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        base.OnFormClosing(e);
        if (e.Cancel)
            return;

        _closing = true;
        _relay?.Dispose();
        foreach (var tab in _tabs)
        {
            tab.Closed = true;
            StopJadePlaybackWatch(tab);
        }
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (CommandForKey(keyData) is not { } command)
            return base.ProcessCmdKey(ref msg, keyData);
        command();
        return true;
    }

    private Action? CommandForKey(Keys key) => key switch
    {
        Keys.Alt | Keys.Left => GoBack,
        Keys.Alt | Keys.Right => GoForward,
        Keys.F5 or (Keys.Control | Keys.R) => Reload,
        Keys.Alt | Keys.Home => OpenWorkbench,
        Keys.Control | Keys.W when _active != _workbench => () => CloseTab(_active),
        Keys.Control | Keys.Tab => () => CycleTabs(1),
        Keys.Control | Keys.Shift | Keys.Tab => () => CycleTabs(-1),
        Keys.Control | Keys.Shift | Keys.N => OpenIsolatedWindow,
        _ => null
    };

    private async Task StartAsync()
    {
        try
        {
            var options = new CoreWebView2EnvironmentOptions { ReleaseChannels = CoreWebView2ReleaseChannels.Stable };
            var environment = await CoreWebView2Environment.CreateAsync(null, _profilePath, options);
            if (_closing || IsDisposed)
                return;

            if (_isolated)
            {
                if (!PathsMatch(environment.UserDataFolder, _profilePath))
                    throw new InvalidOperationException("WebView2 did not use the isolated window's data folder.");
                environment.BrowserProcessExited += (_, _) =>
                {
                    if (_closing)
                        DeleteIsolatedData(_profilePath);
                };
            }

            _environment = environment;
            var core = await InitializeBrowserAsync(_workbench, environment);
            _chrome.EnableIsolatedWindow();
            core.Navigate(_smoke?.WorkbenchAddress ?? Workbench);
            if (_smoke is not null && !_isolated)
            {
                await _smoke.RunAsync(this, environment.BrowserVersionString);
                _session.CloseWindows();
            }
        }
        catch (Exception exception)
        {
            if (_closing || IsDisposed)
                return;
            if (_smoke is not null && !_isolated)
            {
                _smoke.Report.Error = SmokeReport.ErrorName(exception);
                _session.CloseWindows();
                return;
            }

            SetStatus(_workbench, exception is WebView2RuntimeNotFoundException
                ? "找不到 WebView2 Runtime。请安装 Evergreen Runtime 后重新启动。"
                : "无法启动 WebView2。请重新打开任务管理系统。");
        }
    }

    private static bool PathsMatch(string first, string second) =>
        string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(first)),
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(second)), StringComparison.OrdinalIgnoreCase);

    private static void DeleteIsolatedData(string path)
    {
        try { Directory.Delete(path, recursive: true); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }

    private async Task<CoreWebView2> InitializeBrowserAsync(BrowserTab tab, CoreWebView2Environment environment)
    {
        CoreWebView2ControllerOptions? options = null;
        if (tab.Profile is BrowserProfile.MyTv or BrowserProfile.MyTvGuest)
        {
            options = environment.CreateCoreWebView2ControllerOptions();
            var guest = tab.Profile == BrowserProfile.MyTvGuest;
            options.ProfileName = guest ? MyTvProfile + "Guest" : MyTvProfile;
            options.IsInPrivateModeEnabled = guest;
        }
        await tab.View.EnsureCoreWebView2Async(environment, options);
        if (_closing || tab.Closed)
            throw new OperationCanceledException();

        var core = tab.View.CoreWebView2!;
        // The Basic level lets the player use the Google tag's storage in this profile.
        if (tab.Profile is BrowserProfile.MyTv or BrowserProfile.MyTvGuest)
            core.Profile.PreferredTrackingPreventionLevel = CoreWebView2TrackingPreventionLevel.Basic;
        ConfigureBrowser(tab, core);
        if (tab.Profile is BrowserProfile.Default or BrowserProfile.WorkbenchBwh)
            await core.AddScriptToExecuteOnDocumentCreatedAsync(DashboardLinkScript());
        if (_closing || tab.Closed)
            throw new OperationCanceledException();

        UpdateChrome();
        return core;
    }

    private void ConfigureBrowser(BrowserTab tab, CoreWebView2 core)
    {
        core.Settings.IsWebMessageEnabled = false;
        core.Settings.AreHostObjectsAllowed = false;
        core.NavigationStarting += (_, args) =>
        {
            if (!IsAllowedNavigation(args.Uri) || tab.Closed || tab.Core != core)
            {
                args.Cancel = true;
                return;
            }
            var jade = args.IsUserInitiated && !args.IsRedirected ? DashboardJadeAddress(core.Source, args.Uri) : null;
            var profile = ProfileForNavigation(args.Uri, tab.Profile);
            if (jade is not null || profile != tab.Profile)
            {
                args.Cancel = true;
                if (tab.Profile == BrowserProfile.MyTvGuest && (args.IsRedirected || !args.IsUserInitiated))
                {
                    SetStatus(tab, "站外跳转已停止。");
                    return;
                }
                var destination = jade ?? args.Uri;
                _ = OpenTabAsync(tab, profile, popup => popup.Navigate(destination));
                return;
            }
            StopJadePlaybackWatch(tab);
            tab.RequestedAddress = args.Uri;
            tab.NavigationId = args.NavigationId;
            SetStatus(tab, LoadingStatus);
        };
        core.FrameNavigationStarting += (_, args) =>
        {
            if (!IsAllowedNavigation(args.Uri) && args.Uri != "about:srcdoc")
                args.Cancel = true;
        };
        core.LaunchingExternalUriScheme += (_, args) => args.Cancel = true;
        core.SourceChanged += (_, args) =>
        {
            if (tab.Core != core) return;
            if (IsWorkbenchAddress(core.Source))
                tab.RequestedAddress = core.Source;
            UpdateTab(tab);
            if (!args.IsNewDocument)
                WatchJadePlayback(tab, core);
        };
        core.HistoryChanged += (_, _) => UpdateTab(tab);
        core.NavigationCompleted += (_, args) =>
        {
            if (args.NavigationId != tab.NavigationId || tab.Closed || tab.Core != core)
                return;
            if (!args.IsSuccess && tab.Profile == BrowserProfile.WorkbenchBwh)
                _relay?.Recheck();
            SetStatus(tab, args.IsSuccess || args.WebErrorStatus == CoreWebView2WebErrorStatus.OperationCanceled
                ? ""
                : tab.Profile == BrowserProfile.WorkbenchBwh
                    ? RelayPort == 0
                        ? "BWH 未接通。请更新电脑上的 FlClash 订阅并启动代理，再按 F5 重试。"
                        : $"BWH 中转失败（{RelayPort} · {args.WebErrorStatus}），可刷新或切回 DMIT。"
                    : IsWorkbenchAddress(tab.RequestedAddress ?? "")
                        ? "工作台加载失败，可点击「BWH 链接」在当前标签页重试。"
                        : "网页加载失败，可刷新重试。");
            if (args.IsSuccess)
                WatchJadePlayback(tab, core);
        };
        core.DocumentTitleChanged += (_, _) => UpdateTab(tab);
        core.NewWindowRequested += (_, args) => OpenPopupAsync(tab, core, args);
        core.WindowCloseRequested += (_, _) =>
        {
            if (!_closing && !tab.Closed && tab != _workbench)
                BeginInvoke(() => CloseTab(tab));
        };
        core.BasicAuthenticationRequested += (_, args) => AuthenticateAsync(tab, args);
        _smoke?.ConfigureFixtureControl(core);
    }

    private string DashboardLinkScript()
    {
        var scopes = _smoke is null
            ? new[] { Workbench, "https://nav.titanyung.top/" }
            : new[] { _smoke.WorkbenchAddress, _smoke.DashboardAddress };
        return $$"""
            (() => {
              if (window !== window.top) return;
              const scopes = {{JsonSerializer.Serialize(scopes)}}.map(value => new URL(value));
              if (!scopes.some(scope => scope.origin === location.origin &&
                  (scope.pathname === "/" || scope.pathname === location.pathname))) return;
              window.addEventListener("click", event => {
                if (!event.isTrusted || event.defaultPrevented || event.button !== 0 ||
                    event.ctrlKey || event.shiftKey || event.altKey || event.metaKey) return;
                const link = event.composedPath().find(node =>
                  node instanceof HTMLAnchorElement || node instanceof HTMLAreaElement);
                if (!link?.hasAttribute("href") || link.hasAttribute("download")) return;
                const target = link.target || document.querySelector("base[target]")?.target || "_self";
                if (target.toLowerCase() !== "_self") return;
                const url = new URL(link.href, document.baseURI);
                if (!["https:", "http:"].includes(url.protocol) || url.username || url.password ||
                    url.href.split("#")[0] === location.href.split("#")[0]) return;
                const original = link.getAttribute("target");
                link.target = "_blank";
                setTimeout(() => {
                  if (link.target !== "_blank") return;
                  if (original === null) link.removeAttribute("target");
                  else link.target = original;
                }, 0);
              });
            })();
            """;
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

    private BrowserProfile ProfileForNavigation(string address, BrowserProfile sourceProfile)
    {
        if (address == "about:blank" ||
            sourceProfile == BrowserProfile.WorkbenchBwh && IsWorkbenchAddress(address))
            return sourceProfile;
        var isMyTv = _smoke?.IsTelevisionAddress(address) ??
            (Uri.TryCreate(address, UriKind.Absolute, out var uri) &&
            uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort &&
            (uri.Host == "mytvsuper.com" || uri.Host.EndsWith(".mytvsuper.com", StringComparison.Ordinal)));
        if (!isMyTv)
            return BrowserProfile.Default;
        return sourceProfile == BrowserProfile.MyTvGuest ? BrowserProfile.MyTvGuest : BrowserProfile.MyTv;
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

    private void StopJadePlaybackWatch(BrowserTab tab)
    {
        tab.JadePlaybackWatch?.Cancel();
        tab.JadePlaybackWatch = null;
        tab.JadeTrackerBlocked = false;
    }

    private void WatchJadePlayback(BrowserTab tab, CoreWebView2 core)
    {
        StopJadePlaybackWatch(tab);
        UpdateTab(tab);
        if (_closing || tab.Closed || tab.Profile != BrowserProfile.MyTv || !IsJadePlayback(core.Source))
            return;

        var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        tab.JadePlaybackWatch = timeout;
        _ = CheckForJadeTrackerErrorAsync(tab, core, core.Source, timeout);
    }

    private async Task CheckForJadeTrackerErrorAsync(
        BrowserTab tab, CoreWebView2 core, string source, CancellationTokenSource timeout)
    {
        try
        {
            // The player can report this error after the page has finished loading.
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), timeout.Token);
                var blocked = await core.ExecuteScriptAsync(
                    "document.body?.innerText.includes('BLOCKS_TRACKERS-googletag') === true").WaitAsync(timeout.Token) == "true";
                if (_closing || tab.Closed || timeout.IsCancellationRequested || core.Source != source)
                    return;
                if (blocked != tab.JadeTrackerBlocked)
                {
                    tab.JadeTrackerBlocked = blocked;
                    UpdateTab(tab);
                }
            }
        }
        catch (Exception error) when (error is OperationCanceledException or InvalidOperationException or COMException) { }
        finally
        {
            if (ReferenceEquals(tab.JadePlaybackWatch, timeout))
                tab.JadePlaybackWatch = null;
            timeout.Dispose();
        }
    }

    private bool IsWorkbenchAddress(string address)
    {
        var origin = new Uri(_smoke is { LiveRelay: false } ? _smoke.WorkbenchAddress : Workbench);
        return TryWebAddress(address, out var uri) && uri!.Scheme == origin.Scheme &&
               string.Equals(uri.IdnHost, origin.IdnHost, StringComparison.OrdinalIgnoreCase) &&
               uri.Port == origin.Port;
    }

    private Task<CoreWebView2Environment> BwhEnvironmentAsync() =>
        _bwhEnvironment ??= CreateBwhEnvironmentAsync();

    private async Task<CoreWebView2Environment> CreateBwhEnvironmentAsync()
    {
        var path = _profilePath + "-BwhWorkbench";
        _relay ??= new WorkbenchRelay(_smoke is { LiveRelay: false } ? new Uri(_smoke.WorkbenchAddress).Port : null);
        var options = new CoreWebView2EnvironmentOptions
        {
            ReleaseChannels = CoreWebView2ReleaseChannels.Stable,
            AdditionalBrowserArguments = _relay.Arguments
        };
        var environment = await CoreWebView2Environment.CreateAsync(null, path, options);
        if (!PathsMatch(environment.UserDataFolder, path))
            throw new InvalidOperationException("WebView2 did not use the BWH workbench data folder.");
        if (_isolated)
            environment.BrowserProcessExited += (_, _) =>
            {
                if (_closing)
                    DeleteIsolatedData(path);
            };
        return environment;
    }

    private string? WorkbenchDestination(BrowserTab tab)
    {
        if (tab.Core is not { } core || tab.Profile is BrowserProfile.MyTv or BrowserProfile.MyTvGuest)
            return null;
        if (tab.RequestedAddress is { } address && IsWorkbenchAddress(address))
            return address;
        return IsWorkbenchAddress(core.Source) ? core.Source : null;
    }

    private async Task ToggleWorkbenchAsync()
    {
        var tab = _active;
        if (_closing || tab.ChangingRoute || _environment is null ||
            WorkbenchDestination(tab) is not { } destination)
            return;

        var viaBwh = tab.Profile != BrowserProfile.WorkbenchBwh;
        var oldView = tab.View;
        var previousProfile = tab.Profile;
        var oldNavigation = tab.NavigationId;
        var replacement = BrowserTab.CreateView();
        tab.ChangingRoute = true;
        SetStatus(tab, viaBwh ? "正在通过 BWH 中转…" : "正在切回 DMIT…");
        try
        {
            // The network context belongs to a WebView2 environment. Prepare a new
            // control off-screen, then swap it into the existing tab and pane.
            var environment = viaBwh ? await BwhEnvironmentAsync() : _environment;
            if (viaBwh && !_closing) _relay?.Recheck();
            if (_closing || tab.Closed) return;
            _contentHost.Controls.Add(replacement);
            await replacement.EnsureCoreWebView2Async(environment);
            if (_closing || tab.Closed) return;
            var next = replacement.CoreWebView2!;
            await next.AddScriptToExecuteOnDocumentCreatedAsync(DashboardLinkScript());
            if (_closing || tab.Closed) return;
            if (WorkbenchDestination(tab) != destination)
            {
                SetStatus(tab, "");
                return;
            }
            var wasLast = LastOpenedTab == tab.Core;
            tab.ChangingRoute = false;
            tab.Profile = viaBwh ? BrowserProfile.WorkbenchBwh : BrowserProfile.Default;
            tab.View = replacement;
            tab.NavigationId = 0;
            ConfigureBrowser(tab, next);
            BindView(tab);
            next.Navigate(destination);
            if (wasLast) LastOpenedTab = next;
            ApplyPaneLayout(_active);
            oldView.Dispose();
            if (_active == tab) replacement.Focus();
        }
        catch (Exception)
        {
            if (_closing || tab.Closed) return;
            if (_bwhEnvironment is { IsFaulted: true }) _bwhEnvironment = null;
            if (!oldView.IsDisposed)
            {
                tab.Profile = previousProfile;
                tab.View = oldView;
                tab.NavigationId = oldNavigation;
                ApplyPaneLayout(_active);
            }
            SetStatus(tab, viaBwh ? "BWH 中转启动失败，请重试。" : "DMIT 链路启动失败，请重试。");
        }
        finally
        {
            if (tab.View != replacement)
                replacement.Dispose();
            tab.ChangingRoute = false;
            UpdateTab(tab);
        }
    }

    private Task OpenJadeGuestAsync()
    {
        var opener = _active;
        if (opener.Profile != BrowserProfile.MyTv || opener.Core is not { } core || !IsJadePlayback(core.Source))
            return Task.CompletedTask;
        var destination = _smoke?.TelevisionAddress ?? JadeLive;
        return OpenTabAsync(opener, BrowserProfile.MyTvGuest, guest => guest.Navigate(destination));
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

    private async void OpenPopupAsync(
        BrowserTab opener, CoreWebView2 source, CoreWebView2NewWindowRequestedEventArgs args)
    {
        args.Handled = true;
        if (opener.Closed || !IsAllowedNavigation(args.Uri))
            return;

        var destination = DashboardJadeAddress(source.Source, args.Uri) ?? args.Uri;
        var profile = ProfileForNavigation(destination, opener.Profile);
        if (opener.Profile == BrowserProfile.MyTvGuest && profile != opener.Profile && !args.IsUserInitiated)
            return;
        var deferral = args.GetDeferral();
        try
        {
            await OpenTabAsync(opener, profile, core =>
            {
                // WebView2 requires NewWindow to share the opener's profile.
                if (destination == args.Uri && profile == opener.Profile)
                    args.NewWindow = core;
                else
                    core.Navigate(destination);
            });
        }
        finally
        {
            deferral.Complete();
        }
    }

    private BrowserTab AddTab(BrowserProfile profile, BrowserTab? opener)
    {
        var tab = new BrowserTab(profile, opener);
        tab.Button = _tabStrip.AddTab(() => SelectTab(tab), () => CloseTab(tab), opener is null);
        _tabStrip.SetIdentity(tab.Button, opener is null ? WorkbenchTabTitle : "网页", "", StartingStatus);
        BindView(tab);
        _tabs.Add(tab);
        _contentHost.Controls.Add(tab.View);
        return tab;
    }

    private void BindView(BrowserTab tab)
    {
        tab.View.Enter += (_, _) => ActivatePane(tab);
        tab.View.GotFocus += (_, _) => ActivatePane(tab);
        tab.View.KeyDown += (_, e) =>
        {
            if (_closing || _active != tab || CommandForKey(e.KeyData) is not { } command)
                return;
            e.SuppressKeyPress = true;
            // WebView2 blocks the browser process until the keyboard event returns.
            BeginInvoke(() =>
            {
                if (!_closing && _active == tab)
                    command();
            });
        };
    }

    private async Task OpenTabAsync(BrowserTab opener, BrowserProfile profile, Action<CoreWebView2> navigate)
    {
        if (_environment is not { } environment || _closing || opener.Closed)
            return;

        BrowserTab? tab = null;
        try
        {
            if (profile == BrowserProfile.WorkbenchBwh)
                environment = await BwhEnvironmentAsync();
            if (_closing || opener.Closed)
                return;
            tab = AddTab(profile, opener);
            var core = await InitializeBrowserAsync(tab, environment);
            if (_closing || opener.Closed || tab.Closed)
                return;

            navigate(core);
            LastOpenedTab = core;
            if (_active == opener)
                SelectTab(tab);
            tab = null;
        }
        catch (Exception)
        {
            if (!_closing && !opener.Closed)
                SetStatus(opener, profile == BrowserProfile.WorkbenchBwh
                    ? "无法打开 BWH 工作台。"
                    : "无法打开此网页。");
        }
        finally
        {
            if (tab is not null)
                CloseTab(tab);
        }
    }

    private async void AuthenticateAsync(BrowserTab tab, CoreWebView2BasicAuthenticationRequestedEventArgs args)
    {
        args.Cancel = true;
        if (_closing || tab.Closed || !TryWebAddress(args.Uri, out var uri) || uri!.Scheme != Uri.UriSchemeHttps)
            return;

        var deferral = args.GetDeferral();
        try
        {
            // WebView2 callbacks must return before WinForms enters a modal message loop.
            await Task.Yield();
            if (_closing || tab.Closed || IsDisposed)
                return;

            if (_smoke is not null)
            {
                _smoke.RespondToFixtureAuthentication(uri!, args);
                return;
            }

            SelectTab(tab);
            if (WindowState == FormWindowState.Minimized)
                WindowState = FormWindowState.Normal;
            Activate();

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
            if (!_closing && !tab.Closed)
                SetStatus(tab, "网页验证无法完成。");
        }
        finally
        {
            deferral.Complete();
        }
    }

    internal void OpenWorkbench() => SelectTab(_workbench);

    internal void SelectTab(CoreWebView2 core)
    {
        if (_tabs.Find(tab => tab.Core == core) is { } tab)
            SelectTab(tab);
    }

    private void SelectTab(BrowserTab tab)
    {
        if (_closing || tab.Closed)
            return;

        if (!_panes.Contains(tab))
        {
            _panes[_panes.IndexOf(_active)] = tab;
            ApplyPaneLayout(tab);
        }
        else
        {
            ActivatePane(tab);
        }
        tab.View.Focus();
    }

    private void ActivatePane(BrowserTab tab)
    {
        if (_closing || _layingOutPanes || tab == _active || !_panes.Contains(tab))
            return;

        _active = tab;
        _contentHost.Highlight(tab.View);
        _tabStrip.SelectTab(tab.Button);
        UpdateChrome();
        if (_chrome.SplitMenu.Visible)
            UpdateSplitMenu();
    }

    private void ApplyPaneLayout(BrowserTab active)
    {
        _layingOutPanes = true;
        try
        {
            _active = active;
            _contentHost.ShowPanes(_panes.Select(tab => tab.View).ToArray(), active.View);
            _tabStrip.MarkPanes(_panes.Select(tab => tab.Button));
            _tabStrip.SelectTab(active.Button);
        }
        finally
        {
            _layingOutPanes = false;
        }

        UpdateChrome();
        if (_chrome.SplitMenu.Visible)
            UpdateSplitMenu();
    }

    private void PopulateSplitMenu()
    {
        var menu = _chrome.SplitMenu;
        while (menu.Items.Count > 0)
            menu.Items[0].Dispose();

        menu.Items.Add(new ToolStripLabel { Name = "SplitViewSummary", ForeColor = PreviewTheme.MutedText });
        var single = new ToolStripMenuItem("恢复单页")
        {
            Name = "SplitViewSingle",
            ForeColor = PreviewTheme.Text
        };
        single.Click += (_, _) =>
        {
            menu.Close();
            _panes.Clear();
            _panes.Add(_active);
            ApplyPaneLayout(_active);
            _active.View.Focus();
        };
        menu.Items.Add(single);
        menu.Items.Add(new ToolStripSeparator());
        foreach (var tab in _tabs)
        {
            var item = new ToolStripMenuItem(TabTitle(tab).Replace("&", "&&"))
            {
                Name = "SplitViewTab",
                Tag = tab,
                ForeColor = PreviewTheme.Text
            };
            item.Click += (_, _) => TogglePane(tab);
            menu.Items.Add(item);
        }
        UpdateSplitMenu();
    }

    private void UpdateSplitMenu()
    {
        var items = _chrome.SplitMenu.Items;
        if (items["SplitViewSummary"] is ToolStripLabel summary)
        {
            summary.Text = _panes.Count == BrowserPaneHost.MaxPanes
                ? "已显示 4 个标签。点其他标签替换当前栏"
                : "勾选要同屏查看的标签（最多 4 个）";
        }
        if (items["SplitViewSingle"] is { } single)
            single.Enabled = _panes.Count > 1;
        foreach (var item in items.OfType<ToolStripMenuItem>())
        {
            if (item.Tag is not BrowserTab tab)
                continue;
            item.Checked = _panes.Contains(tab);
            item.Enabled = !tab.Closed && (!item.Checked || _panes.Count > 1);
            item.ToolTipText = tab == _active ? "当前栏" : tab.Button.SelectButton.AccessibleDescription;
        }
    }

    private void TogglePane(BrowserTab tab)
    {
        if (_closing || tab.Closed)
            return;

        var active = _active;
        var pane = _panes.IndexOf(tab);
        if (pane >= 0)
        {
            if (_panes.Count == 1)
                return;
            _panes.RemoveAt(pane);
            if (active == tab)
                active = _panes[Math.Min(pane, _panes.Count - 1)];
        }
        else if (_panes.Count < BrowserPaneHost.MaxPanes)
        {
            _panes.Add(tab);
        }
        else
        {
            _panes[_panes.IndexOf(active)] = tab;
            active = tab;
        }
        ApplyPaneLayout(active);
    }

    internal void CloseTab(CoreWebView2 core)
    {
        if (_tabs.Find(tab => tab.Core == core) is { } tab)
            CloseTab(tab);
    }

    private void CloseTab(BrowserTab tab)
    {
        if (_closing || tab == _workbench || tab.Closed)
            return;

        var core = tab.Core;
        tab.Closed = true;
        StopJadePlaybackWatch(tab);
        if (core is not null && LastOpenedTab == core)
            LastOpenedTab = null;

        var wasActive = _active == tab;
        var fallback = tab.Opener ?? _tabs[_tabs.IndexOf(tab) - 1];
        var pane = _panes.IndexOf(tab);
        foreach (var child in _tabs.Where(child => child.Opener == tab))
            child.Opener = tab.Opener;
        _tabs.Remove(tab);
        if (pane >= 0)
        {
            _panes.RemoveAt(pane);
            if (_panes.Count == 0)
                _panes.Add(fallback);
            ApplyPaneLayout(wasActive ? _panes[Math.Min(pane, _panes.Count - 1)] : _active);
        }
        else
        {
            UpdateChrome();
            if (_chrome.SplitMenu.Visible)
                UpdateSplitMenu();
        }
        _tabStrip.RemoveTab(tab.Button);
        tab.View.Dispose();
        if (wasActive && !_chrome.SplitMenu.Visible)
            _active.View.Focus();
    }

    private void CycleTabs(int step)
    {
        var index = (_tabs.IndexOf(_active) + step + _tabs.Count) % _tabs.Count;
        SelectTab(_tabs[index]);
    }

    private void OpenIsolatedWindow()
    {
        if (_environment is null || _closing)
            return;
        try
        {
            var window = _session.OpenWindow(this);
            LastIsolatedWindow = window;
            window.FormClosed += (_, _) =>
            {
                if (LastIsolatedWindow == window)
                    LastIsolatedWindow = null;
            };
        }
        catch (Exception)
        {
            SetStatus(_active, "无法新建独立窗口。");
        }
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

    internal void Reload()
    {
        if (_active.Profile == BrowserProfile.WorkbenchBwh)
            _relay?.Recheck();
        CurrentCore?.Reload();
    }

    private string TabTitle(BrowserTab tab)
    {
        if (tab == _workbench)
            return WorkbenchTabTitle;
        var core = tab.Core;
        var title = core is null ? "" : new string(core.DocumentTitle
            .Where(character => !char.IsControl(character)).Take(72).ToArray());
        return string.IsNullOrWhiteSpace(title) ? "网页" : title;
    }

    private void UpdateTabIdentity(BrowserTab tab, string title)
    {
        var site = "";
        var origin = "";
        if (tab.Core is { } core && TryWebAddress(core.Source, out var uri) && uri is not null)
        {
            site = DisplayHost(uri);
            origin = $"{uri.Scheme}://{site}";
            if (uri.Scheme == Uri.UriSchemeHttp)
                site = origin;
        }
        var detail = string.IsNullOrEmpty(site) && tab.Status is StartingStatus or LoadingStatus ? tab.Status : site;
        if (tab.Profile == BrowserProfile.MyTvGuest)
            detail = string.IsNullOrEmpty(site) ? "访客模式" : $"{site} · 访客";
        _tabStrip.SetIdentity(tab.Button, title, origin, detail);
    }

    private void UpdateTab(BrowserTab tab)
    {
        if (_closing || tab.Closed)
            return;
        if (_active == tab)
            UpdateChrome();
        else
            UpdateTabIdentity(tab, TabTitle(tab));
    }

    private void UpdateChrome()
    {
        if (_closing || IsDisposed)
            return;
        var core = CurrentCore;
        _chrome.SetState(core?.CanGoBack == true, core?.CanGoForward == true, core is not null);
        var viaBwh = _active.Profile == BrowserProfile.WorkbenchBwh;
        _chrome.SetWorkbenchRoute(WorkbenchDestination(_active) is not null,
            _active.ChangingRoute ? !viaBwh : viaBwh, _active.ChangingRoute);
        _chrome.SetSplitState(_panes.Count, _tabs.Count > 1);
        _chrome.SetJadeGuestRetryVisible(_active.JadeTrackerBlocked);
        var title = TabTitle(_active);
        UpdateTabIdentity(_active, title);
        _chrome.SetNotice(_active.Status is StartingStatus or LoadingStatus ? "" : _active.Status);
        var appName = _isolated ? $"{PreviewTheme.AppName} · 独立窗口" : PreviewTheme.AppName;
        Text = _active == _workbench ? appName : $"{title} · {appName}";
    }

    private void SetStatus(BrowserTab tab, string message)
    {
        tab.Status = message;
        if (_active == tab)
            UpdateChrome();
    }

}
