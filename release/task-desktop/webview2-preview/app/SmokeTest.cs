using System.ComponentModel;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Titanyung.WebView2Preview;

internal sealed class SmokeReport
{
    public bool Passed { get; set; }
    public string Stage { get; set; } = "initialize-control";
    public string? RuntimeVersion { get; set; }
    public string? Error { get; set; }
    public SmokeChecks Checks { get; } = new();
    public SmokeDiagnostics Diagnostics { get; } = new();

    public static string ErrorName(Exception exception) =>
        exception is OperationCanceledException ? "TimeoutOrCanceled" : exception.GetType().Name;
}

internal sealed class SmokeChecks
{
    public bool ControlInitialized { get; set; }
    public bool SecureOrigin { get; set; }
    public bool WorkbenchAuthentication { get; set; }
    public bool DirectLinkOpensInNewTab { get; set; }
    public bool LinksOpenInNewTab { get; set; }
    public bool ScriptPopupOpensInNewTab { get; set; }
    public bool NativeBackNavigation { get; set; }
    public bool BwhWorkbenchButton { get; set; }
    public bool SameTabRoundTrip { get; set; }
    public int BwhPort { get; set; }
    public bool EmptyRelayFallback { get; set; }
    public bool ReloadNavigation { get; set; }
    public bool TelevisionFromDashboard { get; set; }
    public bool JadeAddressFromDashboard { get; set; }
    public bool TelevisionTrackingProfileIsolated { get; set; }
    public bool JadeGuestRetryIsolated { get; set; }
    public bool BrandingRestored { get; set; }
    public bool WorkbenchTabPreserved { get; set; }
    public bool NarrowChromeFits { get; set; }
    public bool IsolatedWindowDataSeparated { get; set; }
    public bool IsolatedWindowTabsStayLocal { get; set; }
    public bool SplitView { get; set; }
    public bool TabDragReorder { get; set; }
    public bool CrossColumnDrag { get; set; }
    public bool DragPreservesPage { get; set; }
    public bool SplitTabHeaders { get; set; }
}

internal sealed class SmokeDiagnostics
{
    public int NavigationStarts { get; set; }
    public int NavigationCompletions { get; set; }
    public string? LastNavigationStatus { get; set; }
    public int LastNavigationHttpStatus { get; set; }
    public int CertificateErrors { get; set; }
    public int AcceptedFixtureCertificates { get; set; }
    public string? LastCertificateStatus { get; set; }
    public int AuthenticationChallenges { get; set; }
    public int BasicChallenges { get; set; }
    public int FixtureAuthenticationResponses { get; set; }
    public int FixtureConnections { get; set; }
    public int FixtureTlsSessions { get; set; }
    public int FixtureTlsFailures { get; set; }
    public string? FirstFixtureTlsError { get; set; }
    public int? FirstFixtureTlsNativeCode { get; set; }
    public int FixtureRequests { get; set; }
    public int FixtureWorkbenchChallenges { get; set; }
    public bool FixtureWorkbenchAuthenticated { get; set; }
}

internal sealed class SmokeTest : IDisposable
{
    private const string FixtureUsername = "preview-fixture";
    private const string FixturePassword = "smoke-only";
    private const string OverflowPathPrefix = "/layout/overflow/";
    private readonly FixtureServer _fixture = new();
    private readonly string _temporaryPath = Path.Combine(Path.GetTempPath(), "task-webview2-smoke-" + Guid.NewGuid());
    private int _authenticationPrompts;

    public SmokeTest(SmokeReport report) => Report = report;

    public SmokeReport Report { get; }
    public string ProfilePath => Path.Combine(_temporaryPath, "WebView2Profile");
    private const string LiveAddress = "https://task.titanyung.top/?check=3115#task-links-open";
    public bool LiveRelay { get; private set; }
    public string WorkbenchAddress => _fixture.Address("127.0.0.1", "/workbench");
    public string DashboardAddress => _fixture.Address("localhost", "/dashboard");
    public string TelevisionAddress => _fixture.Address("localhost", "/live");
    private string JadeErrorAddress => _fixture.Address("localhost", "/live/player-error");
    private string GuestRedirectAddress => _fixture.Address("localhost", "/live/redirect");

    public bool IsTelevisionAddress(string address) =>
        IsJadePlaybackAddress(address) || address == GuestRedirectAddress ||
        address == _fixture.Address("localhost", "/live/next");

    public bool IsJadePlaybackAddress(string address) =>
        address == TelevisionAddress || address == JadeErrorAddress;

    public bool IsFixtureUri(Uri uri) =>
        (LiveRelay && uri.GetLeftPart(UriPartial.Query) == new Uri(LiveAddress).GetLeftPart(UriPartial.Query)) ||
        uri.Scheme == Uri.UriSchemeHttps && uri.Port == _fixture.Port &&
        uri.Host is "localhost" or "127.0.0.1";

    public void ConfigureFixtureControl(CoreWebView2 core)
    {
        var diagnostics = Report.Diagnostics;
        core.NavigationStarting += (_, _) => diagnostics.NavigationStarts++;
        core.NavigationCompleted += (_, args) =>
        {
            diagnostics.NavigationCompletions++;
            diagnostics.LastNavigationStatus = args.WebErrorStatus.ToString();
            diagnostics.LastNavigationHttpStatus = args.HttpStatusCode;
        };
        core.ServerCertificateErrorDetected += (_, args) =>
        {
            diagnostics.CertificateErrors++;
            diagnostics.LastCertificateStatus = args.ErrorStatus.ToString();
            if (Uri.TryCreate(args.RequestUri, UriKind.Absolute, out var uri) && uri.Port == _fixture.Port && IsFixtureUri(uri))
            {
                using var certificate = X509Certificate2.CreateFromPem(args.ServerCertificate.ToPemEncoding());
                if (certificate.GetCertHashString(HashAlgorithmName.SHA256) == _fixture.CertificateHash)
                {
                    // Smoke mode trusts only the ephemeral loopback fixture certificate it created.
                    diagnostics.AcceptedFixtureCertificates++;
                    args.Action = CoreWebView2ServerCertificateErrorAction.AlwaysAllow;
                    return;
                }
            }
            args.Action = CoreWebView2ServerCertificateErrorAction.Cancel;
        };
    }

    public void RespondToFixtureAuthentication(Uri uri, CoreWebView2BasicAuthenticationRequestedEventArgs args)
    {
        Report.Diagnostics.AuthenticationChallenges++;
        if (args.Challenge.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            Report.Diagnostics.BasicChallenges++;
        if (uri.AbsoluteUri != WorkbenchAddress || ++_authenticationPrompts > 3)
            return;
        args.Response.UserName = FixtureUsername;
        args.Response.Password = FixturePassword;
        args.Cancel = false;
        Report.Diagnostics.FixtureAuthenticationResponses++;
    }

    private void VerifyJadeAddress()
    {
        const string dashboard = "https://nav.titanyung.top/";
        const string homepage = "https://www.mytvsuper.com/tc/home/";
        const string jade = "https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";
        if (PreviewWindow.DashboardJadeAddress(dashboard, homepage) != jade ||
            PreviewWindow.DashboardJadeAddress("https://task.titanyung.top/", "https://www.mytvsuper.com/") != jade ||
            PreviewWindow.DashboardJadeAddress(dashboard, "https://www.mytvsuper.com/tc/live/81/翡翠台/") != jade ||
            PreviewWindow.DashboardJadeAddress(dashboard, jade) != jade ||
            PreviewWindow.DashboardJadeAddress(dashboard, "https://mytvsuper.com/tc/live/81/翡翠台/") != jade ||
            PreviewWindow.DashboardJadeAddress(dashboard, "https://www.mytvsuper.com/tc/live/82/") is not null ||
            PreviewWindow.DashboardJadeAddress(dashboard, homepage + "?next=account") is not null ||
            PreviewWindow.DashboardJadeAddress(dashboard, "https://www.mytvsuper.com.example.invalid/tc/home/") is not null ||
            PreviewWindow.DashboardJadeAddress("https://nav.titanyung.top.example.invalid/", homepage) is not null ||
            PreviewWindow.DashboardJadeAddress(jade, homepage) is not null)
            throw new InvalidOperationException("The dashboard Jade URL changed an unrelated navigation or missed the live channel.");

        if (!PreviewWindow.IsJadeLiveAddress(jade) ||
            !PreviewWindow.IsJadeLiveAddress("https://mytvsuper.com/en/live/81/") ||
            PreviewWindow.IsJadeLiveAddress("https://www.mytvsuper.com/tc/live/810/") ||
            PreviewWindow.IsJadeLiveAddress("https://mytvsuper.com.example.invalid/tc/live/81/") ||
            PreviewWindow.IsJadeLiveAddress("https://www.mytvsuper.com:8443/tc/live/81/"))
            throw new InvalidOperationException("The playback retry must stay scoped to the official Jade live page.");

        Report.Checks.JadeAddressFromDashboard = true;
    }

    public async Task RunAsync(PreviewWindow window, string runtimeVersion)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        var cancellation = timeout.Token;

        Report.RuntimeVersion = runtimeVersion;
        var workbench = TaskCore(window);
        var originalTrackingLevel = workbench.Profile.PreferredTrackingPreventionLevel;
        Report.Checks.ControlInitialized = true;

        Report.Stage = "workbench-authentication";
        await WaitForDocumentAsync(window, WorkbenchAddress, "workbench", cancellation);
        if (_authenticationPrompts != 1 || !_fixture.WorkbenchAuthenticated)
            throw new InvalidOperationException("The fixture did not receive Basic authentication.");
        Report.Checks.WorkbenchAuthentication = true;
        if (await workbench.ExecuteScriptAsync("window.isSecureContext").WaitAsync(cancellation) != "true")
            throw new InvalidOperationException("The workbench fixture is not a secure document.");
        Report.Checks.SecureOrigin = true;

        Report.Stage = "direct-link-opens-in-new-tab";
        await ClickAsync(workbench, "dashboard-direct", cancellation);
        var direct = await WaitForTabAsync(window, DashboardAddress, "dashboard-view", cancellation);
        if (window.CurrentCore != direct || window.BrowserWindowCount != 1 ||
            window.BrowserTabCount != 2 || direct == workbench || workbench.Source != WorkbenchAddress)
            throw new InvalidOperationException("An ordinary workbench link replaced the opener or opened another window.");
        window.CloseTab(direct);
        window.SelectTab(workbench);
        Report.Checks.DirectLinkOpensInNewTab = true;

        Report.Stage = "link-opens-in-new-tab";
        await ClickAsync(workbench, "dashboard", cancellation);
        var dashboard = await WaitForTabAsync(window, DashboardAddress, "dashboard-view", cancellation);
        if (window.CurrentCore != dashboard || window.BrowserWindowCount != 1 ||
            window.BrowserTabCount != 2 || dashboard == workbench || workbench.Source != WorkbenchAddress)
            throw new InvalidOperationException("The workbench popup did not preserve its opener in the same app window.");
        Report.Checks.LinksOpenInNewTab = true;

        Report.Stage = "television-link-from-dashboard";
        await ClickAsync(dashboard, "television", cancellation);
        var tv = await WaitForTabAsync(window, TelevisionAddress, "main-video", cancellation);
        if (window.CurrentCore != tv || window.BrowserWindowCount != 1 ||
            window.BrowserTabCount != 3 || tv == dashboard || dashboard.Source != DashboardAddress)
            throw new InvalidOperationException("The dashboard television link did not preserve its opener in a second tab.");
        Report.Checks.TelevisionFromDashboard = true;
        VerifyJadeAddress();
        if (tv.Profile.ProfileName == workbench.Profile.ProfileName ||
            tv.Profile.PreferredTrackingPreventionLevel != CoreWebView2TrackingPreventionLevel.Basic ||
            dashboard.Profile.ProfileName != workbench.Profile.ProfileName ||
            dashboard.Profile.PreferredTrackingPreventionLevel != originalTrackingLevel ||
            workbench.Profile.PreferredTrackingPreventionLevel != originalTrackingLevel)
            throw new InvalidOperationException("The television tracking preference changed the default app profile.");
        var workbenchTab = window.Controls.Find("PageTabSelect", true).OfType<Button>()
            .Single(button => button.Text == "工作台");
        workbenchTab.PerformClick();
        if (window.CurrentCore != workbench || window.Text != PreviewTheme.AppName || window.Icon != PreviewTheme.WindowIcon ||
            window.NavigationButtonCount != 6)
            throw new InvalidOperationException("The installed application name, icon or navigation controls do not match.");
        window.SelectTab(tv);
        if (!window.Text.EndsWith(" · " + PreviewTheme.AppName, StringComparison.Ordinal))
            throw new InvalidOperationException("The active tab title did not update the app window.");
        Report.Checks.BrandingRestored = true;

        Report.Stage = "back-navigation";
        var nextPage = _fixture.Address("localhost", "/live/next");
        tv.Navigate(nextPage);
        await WaitForDocumentAsync(window, nextPage, "next-video", cancellation);
        if (!tv.CanGoBack)
            throw new InvalidOperationException("The embedded TV tab has no back history.");
        window.GoBack();
        var returned = await WaitForDocumentAsync(window, TelevisionAddress, "main-video", cancellation);
        if (returned != tv)
            throw new InvalidOperationException("Back did not reuse the embedded TV tab.");
        Report.Checks.NativeBackNavigation = true;

        Report.Stage = "reload-navigation";
        var previousRequests = _fixture.MainTelevisionRequests;
        window.Reload();
        while (_fixture.MainTelevisionRequests == previousRequests)
            await Task.Delay(100, cancellation);
        await WaitForDocumentAsync(window, TelevisionAddress, "main-video", cancellation);
        Report.Checks.ReloadNavigation = true;

        Report.Stage = "script-popup-opens-in-new-tab";
        await EvaluateWithGestureAsync(tv, $"window.open({JsonSerializer.Serialize(nextPage)}, '_blank')", cancellation);
        var scriptCore = await WaitForTabAsync(window, nextPage, "next-video", cancellation);
        if (window.CurrentCore != scriptCore || window.BrowserWindowCount != 1 ||
            window.BrowserTabCount != 4 || scriptCore == tv || tv.Source != TelevisionAddress)
            throw new InvalidOperationException("A scripted popup did not open independently of its source page.");
        if (scriptCore.Profile.ProfileName != tv.Profile.ProfileName ||
            await scriptCore.ExecuteScriptAsync("window.opener !== null").WaitAsync(cancellation) != "true")
            throw new InvalidOperationException("A television popup did not reuse the television profile.");
        Report.Checks.ScriptPopupOpensInNewTab = true;
        window.CloseTab(scriptCore);
        window.SelectTab(tv);

        Report.Stage = "television-profile-boundary";
        await EvaluateWithGestureAsync(tv, $"window.open({JsonSerializer.Serialize(DashboardAddress)}, '_blank')", cancellation);
        var ordinaryCore = await WaitForTabAsync(window, DashboardAddress, "dashboard-view", cancellation);
        if (ordinaryCore.Profile.ProfileName != workbench.Profile.ProfileName ||
            ordinaryCore.Profile.PreferredTrackingPreventionLevel != originalTrackingLevel)
            throw new InvalidOperationException("A link outside television inherited its playback tracking preference.");
        window.CloseTab(ordinaryCore);
        Report.Checks.TelevisionTrackingProfileIsolated = true;

        Report.Stage = "workbench-return";
        window.SelectTab(tv);
        window.OpenWorkbench();
        var workbenchAgain = await WaitForDocumentAsync(window, WorkbenchAddress, "workbench", cancellation);
        if (!window.Visible || workbenchAgain != workbench || window.BrowserWindowCount != 1 ||
            window.BrowserTabCount != 3 || tv.Source != TelevisionAddress || dashboard.Source != DashboardAddress)
            throw new InvalidOperationException("Returning to the workbench did not preserve the open tabs.");
        Report.Checks.WorkbenchTabPreserved = true;

        Report.Stage = "window-layout";
        await VerifyLayoutAsync(window, workbench, tv, cancellation);
        Report.Checks.NarrowChromeFits = true;

        await VerifyTabDragAsync(window, workbench, dashboard, tv, cancellation);

        Report.Stage = "jade-guest-retry";
        await VerifyJadeGuestRetryAsync(window, workbench, tv, nextPage, cancellation);
        Report.Checks.JadeGuestRetryIsolated = true;

        var splitPanes = await VerifySplitViewAsync(window, workbench, dashboard, tv, nextPage, cancellation);
        window.SelectTab(workbench);
        await VerifyIsolatedWindowAsync(window, workbench, splitPanes, cancellation);
        Report.Checks.SplitView = true;
        Report.Checks.SplitTabHeaders = true;

        Report.Stage = "bwh-workbench-button";
        LiveRelay = Environment.GetEnvironmentVariable("TASK_WEBVIEW2_SMOKE_LIVE_BWH") == "1";
        var destination = LiveRelay ? LiveAddress : WorkbenchAddress;
        var marker = LiveRelay ? "task-links-open" : "workbench";
        if (LiveRelay)
        {
            workbench.Navigate(destination);
            await WaitForDocumentAsync(window, destination, marker, cancellation);
        }

        var bwhButton = (Button)window.Controls.Find("BwhWorkbenchButton", true).Single();
        var splitButton = (Button)window.Controls.Find("SplitViewButton", true).Single();
        var tabsBeforeBwh = window.BrowserTabCount;
        var originalTab = window.ActiveTabIdentity;
        if (!bwhButton.Visible || !bwhButton.Enabled || bwhButton.Right > splitButton.Left || bwhButton.Text != "BWH 链接")
            throw new InvalidOperationException("The BWH button is missing from the toolbar.");
        async Task<CoreWebView2> SwitchAsync(string caption)
        {
            var original = window.CurrentCore;
            bwhButton.PerformClick();
            while (window.CurrentCore == original || !bwhButton.Enabled)
                await Task.Delay(50, cancellation);
            var result = await WaitForDocumentAsync(window, destination, marker, cancellation);
            if (bwhButton.Text != caption || window.ActiveTabIdentity != originalTab ||
                window.BrowserTabCount != tabsBeforeBwh || window.BrowserWindowCount != 1)
                throw new InvalidOperationException("The workbench switch changed tabs or left the wrong route selected.");
            VerifySplitColumns(window, [result, .. splitPanes.Skip(1)]);
            return result;
        }

        // Use a dedicated test bridge on the Windows runner, without a subscription
        // credential. The production FlClash tunnel is tested separately with Concord.
        using var bridge = LiveRelay ? new SmokeBridge() : null;
        var bwh = await SwitchAsync("DMIT链路");
        if (window.RelayConnections < 1 || (LiveRelay && window.RelayPort != WorkbenchRelay.FlClashPort))
            throw new InvalidOperationException("WebView2 did not open the workbench through the relay.");
        Report.Checks.BwhPort = window.RelayPort;
        window.SelectTab(dashboard);
        if (bwhButton.Enabled || bwhButton.Text != "BWH 链接")
            throw new InvalidOperationException("The selected route leaked to a different website.");
        window.SelectTab(bwh);
        if (!bwhButton.Enabled || bwhButton.Text != "DMIT链路")
            throw new InvalidOperationException("Route lost when another pane gained focus.");
        Report.Checks.BwhWorkbenchButton = true;
        Report.Stage = "dmit-return-in-same-tab";
        var dmit = await SwitchAsync("BWH 链接");
        if (dmit.Environment.UserDataFolder != dashboard.Environment.UserDataFolder)
            throw new InvalidOperationException("DMIT did not restore the normal profile.");
        Report.Checks.SameTabRoundTrip = true;
        if (bridge is not null)
        {
            Report.Stage = "empty-response-fallback";
            bridge.Empty = true;
            using var relay = new WorkbenchRelay(null);
            var next = await relay.SelectPortAsync(cancellation);
            if (bridge.Dropped == 0 || next is not (29763 or 443))
                throw new InvalidOperationException("An empty local connection was considered usable.");
            Report.Checks.EmptyRelayFallback = true;
        }

        Report.Stage = "complete";
        Report.Passed = true;
    }

    private sealed class SmokeBridge : IDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly TcpListener _server = new(IPAddress.Loopback, WorkbenchRelay.FlClashPort);
        public volatile bool Empty;
        public int Dropped;

        public SmokeBridge()
        {
            _server.Start();
            _ = RunAsync(_stop.Token);
        }

        private async Task RunAsync(CancellationToken token)
        {
            try
            {
                while (!token.IsCancellationRequested)
                {
                    var client = await _server.AcceptTcpClientAsync(token).ConfigureAwait(false);
                    if (Empty)
                    {
                        Interlocked.Increment(ref Dropped);
                        client.Dispose();
                    }
                    else _ = BridgeAsync(client, token);
                }
            }
            catch (Exception) when (token.IsCancellationRequested) { }
        }

        private static async Task BridgeAsync(TcpClient local, CancellationToken token)
        {
            using var remote = new TcpClient();
            using (local)
            try
            {
                var stream = local.GetStream();
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(token);
                handshake.CancelAfter(TimeSpan.FromSeconds(5));
                var expected = "CONNECT workbench-bwh.invalid:443 HTTP/1.1\r\nHost: workbench-bwh.invalid:443\r\n\r\n"u8.ToArray();
                var request = new byte[expected.Length];
                await stream.ReadExactlyAsync(request, handshake.Token).ConfigureAwait(false);
                if (!expected.SequenceEqual(request)) return;
                await remote.ConnectAsync(IPAddress.Parse("45.78.70.23"), 29763, handshake.Token).ConfigureAwait(false);
                await stream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), handshake.Token)
                    .ConfigureAwait(false);
                var send = local.GetStream().CopyToAsync(remote.GetStream(), token);
                var receive = remote.GetStream().CopyToAsync(local.GetStream(), token);
                await Task.WhenAny(send, receive).ConfigureAwait(false);
                local.Close();
                remote.Close();
                await Task.WhenAll(send, receive).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
        }

        public void Dispose()
        {
            _stop.Cancel();
            _server.Stop();
            _stop.Dispose();
        }
    }

    private async Task VerifyJadeGuestRetryAsync(
        PreviewWindow window, CoreWebView2 workbench, CoreWebView2 tv, string nextPage, CancellationToken cancellation)
    {
        window.SelectTab(tv);
        var retry = (Button)window.Controls.Find("JadeGuestRetry", true).Single();
        if (retry.Visible)
            throw new InvalidOperationException("The guest retry appeared during a healthy television navigation.");

        const string cookieName = "task-fixture-tv";
        var normalCookie = tv.CookieManager.CreateCookie(cookieName, "regular", "localhost", "/");
        tv.CookieManager.AddOrUpdateCookie(normalCookie);
        tv.Navigate(JadeErrorAddress);
        await WaitForDocumentAsync(window, JadeErrorAddress, "player-error", cancellation);
        while (!retry.Visible)
            await Task.Delay(100, cancellation);

        Report.Stage = "jade-guest-tab";
        retry.PerformClick();
        var guest = await WaitForTabAsync(window, TelevisionAddress, "main-video", cancellation);
        if (window.CurrentCore != guest || window.BrowserWindowCount != 1 ||
            guest == tv || window.BrowserTabCount != 4 ||
            !guest.Profile.IsInPrivateModeEnabled || tv.Profile.IsInPrivateModeEnabled ||
            workbench.Profile.IsInPrivateModeEnabled ||
            tv.Source != JadeErrorAddress || guest.Profile.ProfileName == tv.Profile.ProfileName)
            throw new InvalidOperationException("Guest retry did not preserve the original player in its own profile.");

        Report.Stage = "jade-guest-cookies";
        var guestCookies = await guest.CookieManager.GetCookiesAsync(TelevisionAddress).WaitAsync(cancellation);
        var normalCookies = await tv.CookieManager.GetCookiesAsync(TelevisionAddress).WaitAsync(cancellation);
        if (guestCookies.Any(cookie => cookie.Name == cookieName) || !normalCookies.Any(cookie => cookie.Name == cookieName))
            throw new InvalidOperationException("Guest retry did not isolate existing television cookies.");

        Report.Stage = "jade-guest-popup";
        await EvaluateWithGestureAsync(guest, $"window.open({JsonSerializer.Serialize(nextPage)}, '_blank')", cancellation);
        var guestPopupCore = await WaitForTabAsync(window, nextPage, "next-video", cancellation);
        if (!guestPopupCore.Profile.IsInPrivateModeEnabled || guestPopupCore.Profile.ProfileName != guest.Profile.ProfileName)
            throw new InvalidOperationException("A new guest television tab left the guest profile.");
        window.CloseTab(guestPopupCore);
        window.SelectTab(guest);

        Report.Stage = "jade-guest-blocks-external-redirect";
        var redirected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void RecordRedirect(object? sender, CoreWebView2NavigationStartingEventArgs args)
        {
            if (args.IsRedirected && args.Uri == DashboardAddress && args.Cancel)
                redirected.TrySetResult();
        }
        guest.NavigationStarting += RecordRedirect;
        try
        {
            guest.Navigate(GuestRedirectAddress);
            await redirected.Task.WaitAsync(cancellation);
        }
        finally
        {
            guest.NavigationStarting -= RecordRedirect;
        }
        if (window.BrowserWindowCount != 1 || window.BrowserTabCount != 4 || window.CurrentCore != guest)
            throw new InvalidOperationException("Automatic external navigation silently opened the regular profile.");

        Report.Stage = "jade-guest-explicit-external-link";
        await EvaluateWithGestureAsync(guest, $"window.open({JsonSerializer.Serialize(DashboardAddress)}, '_blank')", cancellation);
        var ordinaryCore = await WaitForTabAsync(window, DashboardAddress, "dashboard-view", cancellation);
        if (ordinaryCore.Profile.IsInPrivateModeEnabled || ordinaryCore.Profile.ProfileName != workbench.Profile.ProfileName)
            throw new InvalidOperationException("An explicit external link did not leave the guest profile.");
        window.CloseTab(ordinaryCore);

        Report.Stage = "jade-guest-retry-visibility";
        window.SelectTab(guest);
        guest.Navigate(JadeErrorAddress);
        await WaitForDocumentAsync(window, JadeErrorAddress, "player-error", cancellation);
        await Task.Delay(1400, cancellation);
        if (retry.Visible)
            throw new InvalidOperationException("The guest retry leaked into a guest tab.");
        window.SelectTab(tv);
        tv.Navigate(nextPage);
        await WaitForDocumentAsync(window, nextPage, "next-video", cancellation);
        await Task.Delay(1400, cancellation);
        if (retry.Visible)
            throw new InvalidOperationException("The guest retry leaked into a non-Jade tab.");
        window.CloseTab(guest);
    }

    private static Control[] TabStrips(PreviewWindow window) =>
        window.Controls.Find("PageTabs", true).Where(strip => strip.Visible)
            .OrderBy(strip => strip.PointToScreen(Point.Empty).X).ToArray();

    private static Button[] CheckTitles(PreviewWindow window, int column, params string[] titles)
    {
        var buttons = TabStrips(window)[column].Controls.Find("PageTabSelect", true)
            .OfType<Button>().OrderBy(button => button.PointToScreen(Point.Empty).X).ToArray();
        if (buttons.Any(button => !button.Visible) || !buttons.Select(button => button.Text).SequenceEqual(titles))
            throw new InvalidOperationException($"Unexpected visual order in tab column {column + 1}.");
        if (!buttons.Select(button => button.Parent!.TabIndex).SequenceEqual(Enumerable.Range(0, titles.Length)))
            throw new InvalidOperationException($"Focus order differs from tab order in column {column + 1}.");
        return buttons;
    }

    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern nint SendMouseMessage(nint handle, uint message, nuint button, nint coordinates);

    // Exercise the real selector's capture and hit testing without moving the machine's cursor.
    private static async Task DragTitleAsync(Button source, Control target, bool after, bool cancel = false)
    {
        const uint down = 0x0201, move = 0x0200, up = 0x0202;
        static nint Pack(Point point) => (point.X & 0xffff) | (point.Y << 16);
        var start = new Point(source.Width / 2, source.Height / 2);
        var drop = source.PointToClient(target.PointToScreen(new Point(
            after ? target.Width * 3 / 4 : target.Width / 4, target.Height / 2)));
        var handle = source.Handle;
        SendMouseMessage(handle, down, 1, Pack(start));
        SendMouseMessage(handle, move, 1, Pack(drop));
        if (cancel)
        {
            drop.Y = -source.Height * 5;
            SendMouseMessage(handle, move, 1, Pack(drop));
        }
        SendMouseMessage(handle, up, 0, Pack(drop));
        await Task.Yield();
    }

    private async Task VerifyTabDragAsync(PreviewWindow window, CoreWebView2 workbench,
        CoreWebView2 dashboard, CoreWebView2 television, CancellationToken cancellation)
    {
        Report.Stage = "tab-drag-reorder";
        ArrangeWindow(window, 1160, 720);
        // Keep the three test titles in view even on a narrow build desktop.
        window.Width = Math.Max(window.Width, 1100 * window.DeviceDpi / 96);
        const string home = "工作台";
        var board = dashboard.DocumentTitle;
        var tv = television.DocumentTitle;
        window.SelectTab(dashboard);
        await dashboard.ExecuteScriptAsync("""
            const field = document.createElement('textarea');
            field.id = 'drag-draft';
            field.value = 'unsaved text';
            document.body.appendChild(field);
            """).WaitAsync(cancellation);
        var original = CheckTitles(window, 0, home, board, tv);
        await DragTitleAsync(original[1], original[2], after: true);
        var reordered = CheckTitles(window, 0, home, tv, board);
        VerifyVisiblePanes(window, [dashboard]);
        Report.Stage = "tab-drag-outside-cancels";
        await DragTitleAsync(reordered[2], reordered[1], after: false, cancel: true);
        CheckTitles(window, 0, home, tv, board);
        Report.Checks.TabDragReorder = true;

        Report.Stage = "tab-drag-between-columns";
        window.SelectTab(workbench);
        await ShowSplitTabAsync(window, board, 1, cancellation);
        VerifySplitColumns(window, [workbench, dashboard]);
        var left = CheckTitles(window, 0, home, tv);
        var right = CheckTitles(window, 1, board);
        left[1].PerformClick();
        VerifySplitColumns(window, [television, dashboard]);
        await DragTitleAsync(left[1], right[0], after: false);
        VerifySplitColumns(window, [workbench, television]);
        CheckTitles(window, 0, home);
        right = CheckTitles(window, 1, tv, board);
        right[1].PerformClick();
        VerifySplitColumns(window, [workbench, dashboard]);

        Report.Stage = "tab-drag-reorder-inside-column";
        await DragTitleAsync(right[1], right[0], after: false);
        right = CheckTitles(window, 1, board, tv);
        VerifySplitColumns(window, [workbench, dashboard]);
        await DragTitleAsync(right[0], CheckTitles(window, 0, home)[0], after: true);
        VerifySplitColumns(window, [dashboard, television]);
        left = CheckTitles(window, 0, home, board);
        right = CheckTitles(window, 1, tv);
        if (window.CurrentCore != dashboard ||
            await dashboard.ExecuteScriptAsync("document.querySelector('#drag-draft')?.value").WaitAsync(cancellation)
                != "\"unsaved text\"")
            throw new InvalidOperationException("Moving a tab did not keep its browser and draft.");
        Report.Checks.DragPreservesPage = true;

        Report.Stage = "tab-drag-collapse-empty-column";
        // Releasing on the page, below the tab strip, appends to the target column.
        var targetPage = VerifyVisiblePanes(window, [dashboard, television]).Single(view => view.CoreWebView2 == dashboard);
        await DragTitleAsync(right[0], targetPage, after: true);
        VerifyVisiblePanes(window, [television]);
        VerifyCompactRow(window);
        CheckTitles(window, 0, home, board, tv);
        if (window.CurrentCore != television || window.BrowserTabCount != 3 || window.BrowserWindowCount != 1)
            throw new InvalidOperationException("Moving the last tab did not collapse the empty column.");
        Report.Checks.CrossColumnDrag = true;
    }

    private async Task<CoreWebView2[]> VerifySplitViewAsync(
        PreviewWindow window, CoreWebView2 workbench, CoreWebView2 dashboard, CoreWebView2 television,
        string nextPage, CancellationToken cancellation)
    {
        Report.Stage = "split-view-choose-panes";
        ArrangeWindow(window, 1160, 720);
        window.SelectTab(workbench);
        VerifyVisiblePanes(window, [workbench]);

        var opener = workbench;
        var extra = new List<CoreWebView2>();
        for (var index = 1; index <= 3; index++)
        {
            var address = _fixture.Address("localhost", OverflowPathPrefix + index);
            await EvaluateWithGestureAsync(opener, $"window.open({JsonSerializer.Serialize(address)}, '_blank')", cancellation);
            opener = await WaitForTabAsync(window, address, "overflow-page", cancellation);
            extra.Add(opener);
        }
        var tabCount = window.BrowserTabCount;
        if (tabCount != 6 || window.BrowserWindowCount != 1)
            throw new InvalidOperationException("The split picker does not have six tabs in the same window.");

        window.SelectTab(workbench);
        await ShowSplitTabAsync(window, dashboard.DocumentTitle, 1, cancellation);
        Report.Stage = "split-view-two-columns";
        VerifyColumnWidths(window, [workbench, dashboard]);
        await ShowSplitTabAsync(window, extra[0].DocumentTitle, 2, cancellation);
        Report.Stage = "split-view-three-columns";
        VerifyColumnWidths(window, [workbench, dashboard, extra[0]]);
        await ShowSplitTabAsync(window, television.DocumentTitle, 3, cancellation);
        Report.Stage = "split-view-four-columns";
        var originalPanes = new[] { workbench, dashboard, extra[0], television };
        var views = VerifyColumnWidths(window, originalPanes);
        if (window.CurrentCore != workbench)
            throw new InvalidOperationException("Showing four columns changed the focused tab.");

        Report.Stage = "split-view-focus-pane";
        window.Activate();
        var televisionView = views.Single(view => view.CoreWebView2 == television);
        televisionView.Focus();
        using (var focusTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        {
            focusTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            while (window.CurrentCore != television)
                await Task.Delay(50, focusTimeout.Token);
        }

        Report.Stage = "split-view-back-in-pane";
        television.Navigate(TelevisionAddress);
        await WaitForDocumentAsync(window, TelevisionAddress, "main-video", cancellation);
        television.Navigate(nextPage);
        await WaitForDocumentAsync(window, nextPage, "next-video", cancellation);
        var back = (Button)window.Controls.Find("BackButton", true).Single();
        using (var historyTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
        {
            historyTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            while (!television.CanGoBack || !back.Enabled)
                await Task.Delay(50, historyTimeout.Token);
        }
        back.PerformClick();
        await WaitForDocumentAsync(window, TelevisionAddress, "main-video", cancellation);

        Report.Stage = "split-view-other-panes-preserved";
        VerifySplitColumns(window, originalPanes);
        if (workbench.Source != WorkbenchAddress || dashboard.Source != DashboardAddress)
            throw new InvalidOperationException("Back in the active pane changed a different page.");

        Report.Stage = "split-view-replace-pane";
        await ShowSplitTabAsync(window, extra[2].DocumentTitle, 4, cancellation);
        VerifySplitColumns(window, [workbench, dashboard, extra[0], extra[2]]);
        if (window.CurrentCore != extra[2] || window.BrowserTabCount != tabCount || !window.PaneBounds(television).IsEmpty)
            throw new InvalidOperationException("Choosing a fifth page did not replace only the focused pane.");

        Report.Stage = "split-view-return-to-single";
        await ChooseSplitItemAsync(window, "SplitViewSingle", null, 4, cancellation);
        VerifyVisiblePanes(window, [extra[2]]);
        if (window.CurrentCore != extra[2] || window.BrowserTabCount != tabCount)
            throw new InvalidOperationException("Returning to one pane did not keep the active page and all six tabs.");

        window.SelectTab(workbench);
        await ShowSplitTabAsync(window, dashboard.DocumentTitle, 1, cancellation);
        await ShowSplitTabAsync(window, television.DocumentTitle, 2, cancellation);
        await ShowSplitTabAsync(window, extra[2].DocumentTitle, 3, cancellation);
        var selectedPanes = new[] { workbench, dashboard, television, extra[2] };
        VerifySplitColumns(window, selectedPanes);
        var captureDirectory = Environment.GetEnvironmentVariable("TASK_WEBVIEW2_SMOKE_CAPTURE_DIR");
        if (!string.IsNullOrEmpty(captureDirectory) && Path.IsPathFullyQualified(captureDirectory))
        {
            Directory.CreateDirectory(captureDirectory);
            await CaptureWindowAsync(window, Path.Combine(captureDirectory, "WebView2-split-view.png"), cancellation);
        }
        return selectedPanes;
    }

    private static Task ShowSplitTabAsync(
        PreviewWindow window, string title, int paneCount, CancellationToken cancellation) =>
        ChooseSplitItemAsync(window, "SplitViewTab", title, paneCount, cancellation);

    private static async Task ChooseSplitItemAsync(
        PreviewWindow window, string itemName, string? title, int paneCount, CancellationToken cancellation)
    {
        var button = (Button)window.Controls.Find("SplitViewButton", true).Single();
        if (!button.Visible || !button.Enabled ||
            button.ContextMenuStrip is not { Name: "SplitViewMenu" } menu)
            throw new InvalidOperationException("The window has no accessible split-view picker.");

        var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void RecordOpened(object? sender, EventArgs args) => opened.TrySetResult();
        menu.Opened += RecordOpened;
        try
        {
            button.PerformClick();
            await opened.Task.WaitAsync(cancellation);
            var items = menu.Items.OfType<ToolStripMenuItem>().ToArray();
            if (!menu.Visible || items.Count(item => item.Name == "SplitViewTab" && item.Checked) != paneCount ||
                items.Count(item => item.Name == "SplitViewTab") != window.BrowserTabCount)
                throw new InvalidOperationException("The split picker did not reflect all tabs and visible panes.");
            var choice = items.Single(item => item.Name == itemName &&
                (title is null || string.Equals(item.Text, title, StringComparison.Ordinal)));
            if (!choice.Available || !choice.Enabled || title is not null && choice.Checked)
                throw new InvalidOperationException("The requested split-view choice was unavailable.");
            choice.PerformClick();
        }
        finally
        {
            menu.Opened -= RecordOpened;
            if (menu.Visible)
                menu.Close();
        }
    }

    private async Task VerifyIsolatedWindowAsync(
        PreviewWindow window, CoreWebView2 workbench, CoreWebView2[] mainSplitPanes, CancellationToken cancellation)
    {
        Report.Stage = "isolated-window-data";
        var mainTabCount = window.BrowserTabCount;
        const string key = "task-fixture-window";
        var ordinaryCookie = workbench.CookieManager.CreateCookie(key, "ordinary", "127.0.0.1", "/");
        workbench.CookieManager.AddOrUpdateCookie(ordinaryCookie);
        await workbench.ExecuteScriptAsync($"localStorage.setItem('{key}', 'ordinary')").WaitAsync(cancellation);
        var challengesBefore = _authenticationPrompts;
        var button = (Button)window.Controls.Find("NewIsolatedWindow", true).Single();
        button.PerformClick();
        var isolated = await WaitForWindowAsync(() => window.LastIsolatedWindow, cancellation);
        try
        {
            var isolatedCore = await WaitForDocumentAsync(isolated, WorkbenchAddress, "workbench", cancellation);
            if (isolated.Handle == window.Handle || window.BrowserWindowCount != 2 || window.BrowserTabCount != mainTabCount ||
                isolated.BrowserTabCount != 1 || _authenticationPrompts != challengesBefore + 1 ||
                string.Equals(isolatedCore.Environment.UserDataFolder, workbench.Environment.UserDataFolder, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The independent window did not start a separate authenticated browser session.");
            VerifyVisiblePanes(isolated, [isolatedCore]);
            VerifyVisiblePanes(window, mainSplitPanes);

            var originalCookies = await workbench.CookieManager.GetCookiesAsync(WorkbenchAddress).WaitAsync(cancellation);
            var isolatedCookies = await isolatedCore.CookieManager.GetCookiesAsync(WorkbenchAddress).WaitAsync(cancellation);
            var storage = await isolatedCore.ExecuteScriptAsync($"localStorage.getItem('{key}')").WaitAsync(cancellation);
            if (!originalCookies.Any(cookie => cookie.Name == key && cookie.Value == "ordinary") ||
                isolatedCookies.Any(cookie => cookie.Name == key) || storage != "null")
                throw new InvalidOperationException("The independent window inherited cookies or site storage.");
            Report.Checks.IsolatedWindowDataSeparated = true;

            Report.Stage = "isolated-window-local-tabs";
            var isolatedCookie = isolatedCore.CookieManager.CreateCookie(key, "isolated", "127.0.0.1", "/");
            isolatedCore.CookieManager.AddOrUpdateCookie(isolatedCookie);
            await isolatedCore.ExecuteScriptAsync($"localStorage.setItem('{key}', 'isolated')").WaitAsync(cancellation);
            await EvaluateWithGestureAsync(isolatedCore, $"window.open({JsonSerializer.Serialize(WorkbenchAddress)}, '_blank')", cancellation);
            var popup = await WaitForTabAsync(isolated, WorkbenchAddress, "workbench", cancellation);
            var popupCookies = await popup.CookieManager.GetCookiesAsync(WorkbenchAddress).WaitAsync(cancellation);
            var popupStorage = await popup.ExecuteScriptAsync($"localStorage.getItem('{key}')").WaitAsync(cancellation);
            var ordinaryStorage = await workbench.ExecuteScriptAsync($"localStorage.getItem('{key}')").WaitAsync(cancellation);
            if (popup == isolatedCore || isolated.CurrentCore != popup || isolated.BrowserTabCount != 2 ||
                window.BrowserTabCount != mainTabCount || window.BrowserWindowCount != 2 ||
                popup.Environment.UserDataFolder != isolatedCore.Environment.UserDataFolder ||
                !popupCookies.Any(cookie => cookie.Name == key && cookie.Value == "isolated") ||
                popupStorage != "\"isolated\"" || ordinaryStorage != "\"ordinary\"")
                throw new InvalidOperationException("The popup did not stay inside the independent window's browser session.");
            Report.Checks.IsolatedWindowTabsStayLocal = true;

            Report.Stage = "isolated-window-split";
            await ShowSplitTabAsync(isolated, "工作台", 1, cancellation);
            VerifySplitColumns(isolated, [popup, isolatedCore]);
            VerifyVisiblePanes(window, mainSplitPanes);
            await ChooseSplitItemAsync(isolated, "SplitViewSingle", null, 2, cancellation);
            VerifyVisiblePanes(isolated, [popup]);
            VerifyVisiblePanes(window, mainSplitPanes);
        }
        finally
        {
            isolated.Close();
        }

        if (window.IsDisposed || window.CurrentCore != workbench || window.BrowserTabCount != mainTabCount ||
            window.BrowserWindowCount != 1 || workbench.Source != WorkbenchAddress)
            throw new InvalidOperationException("Closing the independent window affected the workbench.");
        VerifyVisiblePanes(window, mainSplitPanes);
    }

    private static WebView2[] VerifyColumnWidths(PreviewWindow window, CoreWebView2[] expected)
    {
        var views = VerifySplitColumns(window, expected);
        ArrangeWindow(window, 720, 520);
        VerifySplitColumns(window, expected);
        ArrangeWindow(window, 1160, 720);
        return views;
    }

    private static WebView2[] VerifySplitColumns(PreviewWindow window, CoreWebView2[] expected)
    {
        var views = VerifyVisiblePanes(window, expected);
        VerifyCompactRow(window);
        var columns = expected.Select(window.PaneBounds).ToArray();
        var strips = TabStrips(window);
        for (var index = 0; index < columns.Length; index++)
        {
            var strip = strips[index];
            var left = window.PointToClient(strip.PointToScreen(Point.Empty)).X;
            if (left != columns[index].Left || strip.Width != columns[index].Width ||
                !strip.Controls.Find("PageTabSelect", true).Any(button => button.Visible) ||
                strip.Controls.Find("TabsOverflowButton", true).Length != 1)
                throw new InvalidOperationException($"Tab strip {index + 1} did not match its web column.");
        }
        var content = window.ActiveContentBounds;
        var dpi = window.DeviceDpi;
        var inset = (2 * dpi + 48) / 96;
        var gap = (4 * dpi + 48) / 96 + 2 * inset;
        if (columns[0].Left != inset || columns[^1].Right != content.Width - inset ||
            columns.Any(column => column.Top != inset || column.Bottom != content.Height - inset) ||
            columns.Max(column => column.Width) - columns.Min(column => column.Width) > 1)
            throw new InvalidOperationException("The split columns did not fill the content area at equal width and full height.");

        for (var index = 1; index < columns.Length; index++)
        {
            if (columns[index].Left - columns[index - 1].Right != gap)
                throw new InvalidOperationException("Split columns changed selection order or had inconsistent gaps.");
        }
        return views;
    }

    private static WebView2[] VerifyVisiblePanes(PreviewWindow window, CoreWebView2[] expected)
    {
        var panes = window.Controls.Find("EmbeddedWebView", true).OfType<WebView2>()
            .Where(view => view.Visible).ToArray();
        if (panes.Length != expected.Length || window.VisiblePaneCount != expected.Length ||
            expected.Any(core => !panes.Any(view => view.CoreWebView2 == core)))
            throw new InvalidOperationException($"Expected {expected.Length} specific WebView panes, found {panes.Length}.");

        var bounds = panes.Select(view => window.RectangleToClient(view.RectangleToScreen(view.ClientRectangle))).ToArray();
        var content = window.ActiveContentBounds;
        for (var index = 0; index < bounds.Length; index++)
        {
            var pane = bounds[index];
            if (pane.Width <= 0 || pane.Height <= 0 || !content.Contains(pane))
                throw new InvalidOperationException("A WebView pane is empty or outside the content area.");
            for (var prior = 0; prior < index; prior++)
            {
                var overlap = Rectangle.Intersect(bounds[prior], pane);
                if (overlap.Width > 0 && overlap.Height > 0)
                    throw new InvalidOperationException("Split WebView panes overlap.");
            }
        }
        return panes;
    }

    private static CoreWebView2 TaskCore(PreviewWindow window) =>
        window.CurrentCore ?? throw new InvalidOperationException("The native control was not initialized.");

    private static async Task<PreviewWindow> WaitForWindowAsync(Func<PreviewWindow?> findWindow, CancellationToken cancellation)
    {
        while (true)
        {
            if (findWindow() is { Visible: true, IsDisposed: false } window)
                return window;
            await Task.Delay(100, cancellation);
        }
    }

    private static Task<CoreWebView2> WaitForDocumentAsync(
        PreviewWindow window, string address, string marker, CancellationToken cancellation) =>
        WaitForPageAsync(() => window.CurrentCore, address, marker, cancellation);

    private static Task<CoreWebView2> WaitForTabAsync(
        PreviewWindow window, string address, string marker, CancellationToken cancellation) =>
        WaitForPageAsync(() => window.LastOpenedTab, address, marker, cancellation);

    private static async Task<CoreWebView2> WaitForPageAsync(
        Func<CoreWebView2?> findCore, string address, string marker, CancellationToken cancellation)
    {
        var script = $"document.getElementById({JsonSerializer.Serialize(marker)}) !== null";
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            var core = findCore();
            if (core?.Source == address &&
                await core.ExecuteScriptAsync(script).WaitAsync(cancellation) == "true")
                return core;

            await Task.Delay(100, cancellation);
        }
    }

    private static async Task ClickAsync(CoreWebView2 core, string element, CancellationToken cancellation)
    {
        var coordinates = await core.ExecuteScriptAsync($$"""
            (() => {
                const link = document.getElementById({{JsonSerializer.Serialize(element)}});
                link.scrollIntoView({ block: 'center' });
                const bounds = link.getBoundingClientRect();
                return [bounds.left + bounds.width / 2, bounds.top + bounds.height / 2];
            })()
            """).WaitAsync(cancellation);
        var point = JsonSerializer.Deserialize<double[]>(coordinates) ??
            throw new InvalidOperationException("The fixture link did not have a clickable position.");
        foreach (var type in new[] { "mousePressed", "mouseReleased" })
        {
            var arguments = JsonSerializer.Serialize(new { type, x = point[0], y = point[1], button = "left", clickCount = 1 });
            await core.CallDevToolsProtocolMethodAsync("Input.dispatchMouseEvent", arguments).WaitAsync(cancellation);
        }
    }

    private static async Task EvaluateWithGestureAsync(CoreWebView2 core, string expression, CancellationToken cancellation)
    {
        var arguments = JsonSerializer.Serialize(new { expression, userGesture = true });
        await core.CallDevToolsProtocolMethodAsync("Runtime.evaluate", arguments).WaitAsync(cancellation);
    }

    private async Task VerifyLayoutAsync(
        PreviewWindow window, CoreWebView2 workbench, CoreWebView2 television, CancellationToken cancellation)
    {
        var captureDirectory = Environment.GetEnvironmentVariable("TASK_WEBVIEW2_SMOKE_CAPTURE_DIR");
        var capture = !string.IsNullOrEmpty(captureDirectory) && Path.IsPathFullyQualified(captureDirectory);
        var overflow = (Button)window.Controls.Find("TabsOverflowButton", true).Single();

        window.SelectTab(workbench);
        ArrangeWindow(window, 1160, 720);
        VerifyCompactRow(window);
        if (overflow.Visible && window.ClientSize.Width >= 1000 * window.DeviceDpi / 96.0)
            throw new InvalidOperationException("The overflow picker appeared even though the workbench tabs fit.");

        if (capture)
        {
            Directory.CreateDirectory(captureDirectory!);
            await CaptureWindowAsync(window, Path.Combine(captureDirectory!, "WebView2-preview-workbench.png"), cancellation);
        }

        window.SelectTab(television);
        ArrangeWindow(window, 720, 520);
        VerifyCompactRow(window);
        await VerifyOverflowPickerAsync(window, television, overflow, cancellation);
        Report.Stage = "window-layout";
        VerifyCompactRow(window);

        if (capture)
            await CaptureWindowAsync(window, Path.Combine(captureDirectory!, "WebView2-preview-secondary.png"), cancellation);
    }

    private static void VerifyCompactRow(PreviewWindow window)
    {
        var navigation = window.Controls.Find("NavigationChrome", true).Single();
        var strips = TabStrips(window);
        if (strips.Length != window.VisiblePaneCount)
            throw new InvalidOperationException("Each pane needs its own visible tab strip.");
        var tabs = strips[0];
        var back = navigation.Controls.Find("BackButton", true).Single();
        var split = navigation.Controls.Find("SplitViewButton", true).Single();
        var isolated = navigation.Controls.Find("NewIsolatedWindow", true).Single();
        Rectangle Bounds(Control control) => window.RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
        static double Midline(Rectangle bounds) => bounds.Top + bounds.Height / 2.0;

        var content = window.ActiveContentBounds;
        var chrome = window.NavigationChromeHeight;
        var scale = window.DeviceDpi / 96.0;
        var tabBounds = Bounds(tabs);
        var backBounds = Bounds(back);
        var splitBounds = Bounds(split);
        var isolatedBounds = Bounds(isolated);
        if (strips.Length > 1)
        {
            var notice = navigation.Controls.Find("NavigationNotice", true).Single();
            var rows = chrome - (notice.Visible ? notice.Height : 0);
            if (Math.Abs(rows - 84 * scale) > 2 ||
                content.Left != 0 || content.Right != window.ClientSize.Width ||
                Math.Abs(content.Top - chrome) > 2 || content.Bottom != window.ClientSize.Height ||
                !back.Visible || !split.Visible || !isolated.Visible ||
                backBounds.Left < 0 || splitBounds.Right > isolatedBounds.Left ||
                isolatedBounds.Right > window.ClientSize.Width ||
                strips.Select(Bounds).Any(bounds => bounds.Width <= 0 || bounds.Bottom > chrome ||
                    bounds.Top < Math.Max(backBounds.Bottom, Math.Max(splitBounds.Bottom, isolatedBounds.Bottom)) ||
                    Math.Abs(bounds.Height - 44 * scale) > 2 || bounds.Top != tabBounds.Top))
                throw new InvalidOperationException("Split tab strips overlapped the toolbar or the web content.");
            return;
        }
        if (chrome < 48 * scale - 1 || chrome > 56 * scale + 1 ||
            content.Left != 0 || content.Right != window.ClientSize.Width ||
            Math.Abs(content.Top - chrome) > 2 || content.Bottom != window.ClientSize.Height ||
            !tabs.Visible || !back.Visible || !split.Visible || !isolated.Visible || tabBounds.Width <= 0 ||
            backBounds.Left < 0 || Math.Max(splitBounds.Right, isolatedBounds.Right) > window.ClientSize.Width ||
            backBounds.Right > tabBounds.Left || tabBounds.Right > Math.Min(splitBounds.Left, isolatedBounds.Left) ||
            Math.Min(splitBounds.Right, isolatedBounds.Right) > Math.Max(splitBounds.Left, isolatedBounds.Left) ||
            Math.Abs(Midline(tabBounds) - Midline(backBounds)) > 5 * scale ||
            Math.Abs(Midline(tabBounds) - Midline(splitBounds)) > 5 * scale ||
            Math.Abs(Midline(tabBounds) - Midline(isolatedBounds)) > 5 * scale)
            throw new InvalidOperationException($"Single-row chrome does not fit: {chrome}px header, {content.Width}x{content.Height}px content.");
    }

    private async Task VerifyOverflowPickerAsync(
        PreviewWindow window, CoreWebView2 television, Button overflow, CancellationToken cancellation)
    {
        Report.Stage = "tab-overflow-picker";
        var originalCount = window.BrowserTabCount;
        var extraTabs = new List<CoreWebView2>();
        try
        {
            CoreWebView2? hidden = null;
            var opener = television;
            for (var index = 1; index <= 8 && hidden is null; index++)
            {
                var address = _fixture.Address("localhost", OverflowPathPrefix + index);
                await EvaluateWithGestureAsync(opener, $"window.open({JsonSerializer.Serialize(address)}, '_blank')", cancellation);
                opener = await WaitForTabAsync(window, address, "overflow-page", cancellation);
                extraTabs.Add(opener);
                if (overflow.Visible && extraTabs.Count > 1)
                {
                    var buttons = window.Controls.Find("PageTabSelect", true).OfType<Button>();
                    hidden = extraTabs.Take(extraTabs.Count - 1).FirstOrDefault(core =>
                        buttons.Any(button => !button.Visible && button.Text == core.DocumentTitle));
                }
            }

            if (hidden is null || !overflow.Visible || !overflow.Enabled ||
                overflow.Parent?.ClientRectangle.Contains(overflow.Bounds) != true ||
                overflow.ContextMenuStrip is not { } menu ||
                menu.Name != "TabsOverflowMenu")
                throw new InvalidOperationException("Extra tabs did not produce an accessible overflow picker.");

            var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            void RecordOpened(object? sender, EventArgs args) => opened.TrySetResult();
            menu.Opened += RecordOpened;
            try
            {
                overflow.PerformClick();
                await opened.Task.WaitAsync(cancellation);
                var hiddenOption = menu.Items.OfType<ToolStripMenuItem>()
                    .SingleOrDefault(item => item.Available && item.Enabled &&
                        string.Equals(item.Text, hidden.DocumentTitle, StringComparison.Ordinal));
                if (!menu.Visible || hiddenOption is null)
                    throw new InvalidOperationException("The overflow picker did not list a hidden tab.");
                hiddenOption.PerformClick();
                if (window.CurrentCore != hidden || window.BrowserWindowCount != 1 ||
                    window.BrowserTabCount != originalCount + extraTabs.Count)
                    throw new InvalidOperationException("Selecting a hidden tab changed the app window or lost tabs.");
            }
            finally
            {
                menu.Opened -= RecordOpened;
                if (menu.Visible)
                    menu.Close();
            }
        }
        finally
        {
            foreach (var tab in extraTabs.AsEnumerable().Reverse())
                window.CloseTab(tab);
            window.SelectTab(television);
        }

        if (window.BrowserTabCount != originalCount || window.CurrentCore != television)
            throw new InvalidOperationException("Closing overflow fixtures did not restore the narrow window.");
    }

    private static void ArrangeWindow(PreviewWindow window, int desiredWidth, int desiredHeight)
    {
        var area = Screen.FromControl(window).WorkingArea;
        var scale = window.DeviceDpi / 96.0;
        int width = Math.Min((int)Math.Round(desiredWidth * scale), area.Width - 24);
        int height = Math.Min((int)Math.Round(desiredHeight * scale), area.Height - 24);
        window.Bounds = new Rectangle(area.X + (area.Width - width) / 2, area.Y + (area.Height - height) / 2, width, height);
        window.PerformLayout();
    }

    private static async Task CaptureWindowAsync(PreviewWindow window, string output, CancellationToken cancellation)
    {
        window.Activate();
        window.BringToFront();
        await Task.Delay(325, cancellation);
        var bounds = window.Bounds;
        using var image = new Bitmap(bounds.Width, bounds.Height);
        using var graphics = Graphics.FromImage(image);
        graphics.CopyFromScreen(bounds.Location, Point.Empty, bounds.Size);
        image.Save(output, System.Drawing.Imaging.ImageFormat.Png);
    }

    public void Dispose()
    {
        _fixture.CopyDiagnosticsTo(Report.Diagnostics);
        _fixture.Dispose();
        try { Directory.Delete(_temporaryPath, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private sealed class FixtureServer : IDisposable
    {
        private static readonly string ExpectedAuthentication = "Basic " +
            Convert.ToBase64String(Encoding.ASCII.GetBytes(FixtureUsername + ":" + FixturePassword));
        private readonly X509Certificate2 _certificate;
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stopping = new();
        private int _workbenchAuthenticated;
        private int _mainTelevisionRequests;
        private int _connections;
        private int _tlsSessions;
        private int _tlsFailures;
        private int _requests;
        private int _workbenchChallenges;
        private string? _firstTlsError;
        private int _firstTlsNativeCode;

        public FixtureServer()
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            names.AddIpAddress(IPAddress.Loopback);
            request.CertificateExtensions.Add(names.Build());
            using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(2));
            // Windows Schannel needs a key container for a TLS server credential.
            // Import without PersistKeySet so disposing the certificate removes the temporary key.
            var passphrase = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            var pfx = generated.Export(X509ContentType.Pfx, passphrase);
            try
            {
                _certificate = new X509Certificate2(pfx, passphrase, X509KeyStorageFlags.UserKeySet);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = ListenAsync(_stopping.Token);
        }

        public int Port { get; }
        public string CertificateHash => _certificate.GetCertHashString(HashAlgorithmName.SHA256);
        public bool WorkbenchAuthenticated => Volatile.Read(ref _workbenchAuthenticated) != 0;
        public int MainTelevisionRequests => Volatile.Read(ref _mainTelevisionRequests);
        public string Address(string host, string path) => $"https://{host}:{Port}{path}";

        public void CopyDiagnosticsTo(SmokeDiagnostics diagnostics)
        {
            diagnostics.FixtureConnections = Volatile.Read(ref _connections);
            diagnostics.FixtureTlsSessions = Volatile.Read(ref _tlsSessions);
            diagnostics.FixtureTlsFailures = Volatile.Read(ref _tlsFailures);
            diagnostics.FirstFixtureTlsError = Volatile.Read(ref _firstTlsError);
            diagnostics.FirstFixtureTlsNativeCode = diagnostics.FirstFixtureTlsError is null
                ? null
                : Volatile.Read(ref _firstTlsNativeCode);
            diagnostics.FixtureRequests = Volatile.Read(ref _requests);
            diagnostics.FixtureWorkbenchChallenges = Volatile.Read(ref _workbenchChallenges);
            diagnostics.FixtureWorkbenchAuthenticated = WorkbenchAuthenticated;
        }

        private async Task ListenAsync(CancellationToken cancellation)
        {
            try
            {
                while (!cancellation.IsCancellationRequested)
                {
                    var client = await _listener.AcceptTcpClientAsync(cancellation);
                    Interlocked.Increment(ref _connections);
                    _ = RespondAsync(client, cancellation);
                }
            }
            catch (OperationCanceledException) { }
            catch (SocketException) when (cancellation.IsCancellationRequested) { }
        }

        private async Task RespondAsync(TcpClient client, CancellationToken cancellation)
        {
            using (client)
            using (var transport = new SslStream(client.GetStream()))
            {
                var tlsReady = false;
                try
                {
                    await transport.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _certificate,
                        EnabledSslProtocols = SslProtocols.Tls12
                    }, cancellation);
                    tlsReady = true;
                    Interlocked.Increment(ref _tlsSessions);

                    using var reader = new StreamReader(transport, Encoding.ASCII, leaveOpen: true);
                    var request = await reader.ReadLineAsync(cancellation);
                    var path = request?.Split(' ', 3).ElementAtOrDefault(1);
                    if (path is null)
                        return;
                    Interlocked.Increment(ref _requests);
                    var authenticated = false;
                    for (var index = 0; index < 100; index++)
                    {
                        var header = await reader.ReadLineAsync(cancellation);
                        if (string.IsNullOrEmpty(header))
                            break;
                        if (header.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase))
                            authenticated = header[14..].Trim() == ExpectedAuthentication;
                    }

                    var overflowTitle = path.StartsWith(OverflowPathPrefix, StringComparison.Ordinal) &&
                        int.TryParse(path.AsSpan(OverflowPathPrefix.Length), out var ordinal) && ordinal is >= 1 and <= 8
                        ? $"布局验证 {ordinal}"
                        : null;
                    var extra = "";
                    string body;
                    string status;
                    switch (path)
                    {
                        case "/workbench" when authenticated:
                            Interlocked.Exchange(ref _workbenchAuthenticated, 1);
                            status = "200 OK";
                            body = $"<h1 id='workbench'>任务管理系统</h1><a id='dashboard' href='{Address("localhost", "/dashboard")}' target='_blank' rel='noopener'>导航看板</a>" +
                                $" <a id='dashboard-direct' href='{Address("localhost", "/dashboard")}'>普通链接</a>";
                            break;
                        case "/workbench":
                            Interlocked.Increment(ref _workbenchChallenges);
                            status = "401 Unauthorized";
                            extra = "WWW-Authenticate: Basic realm=\"Preview fixture\"\r\n";
                            body = "Fixture authentication required";
                            break;
                        case "/dashboard":
                            status = "200 OK";
                            body = "<h1 id='dashboard-view'>导航看板</h1><a id='television' href='/live' target='_blank' rel='noopener'>TVB 翡翠台</a>";
                            break;
                        case "/live":
                            Interlocked.Increment(ref _mainTelevisionRequests);
                            status = "200 OK";
                            body = "<h1 id='main-video'>TVB 翡翠台</h1><a id='next' href='/live/next'>验证站内返回</a>";
                            break;
                        case "/live/player-error":
                            status = "200 OK";
                            body = "<h1 id='player-error'>TVB 翡翠台</h1><p>MP02-0005_edge159.0.0.0_W2026_BLOCKS_TRACKERS-googletag</p>";
                            break;
                        case "/live/redirect":
                            status = "302 Found";
                            extra = $"Location: {Address("localhost", "/dashboard")}\r\n";
                            body = "";
                            break;
                        case "/live/next":
                            status = "200 OK";
                            body = "<h1 id='next-video'>站内页面</h1><p>MP02-0005_edge159.0.0.0_W2026_BLOCKS_TRACKERS-googletag</p>";
                            break;
                        case string _ when overflowTitle is not null:
                            status = "200 OK";
                            body = $"<h1 id='overflow-page'>{overflowTitle}</h1>";
                            break;
                        default:
                            status = "404 Not Found";
                            body = "Fixture route not found";
                            break;
                    }

                    var title = overflowTitle ?? (path switch
                    {
                        "/workbench" => "任务管理系统",
                        "/dashboard" => "导航看板",
                        _ => "TVB 翡翠台"
                    });
                    var document = Encoding.UTF8.GetBytes("""
                        <!doctype html><html lang="zh-CN"><meta charset="utf-8"><style>
                        *{box-sizing:border-box}body{margin:0;background:#10151c;color:#edf1f5;font:16px 'Segoe UI','Microsoft YaHei UI',sans-serif}
                        main{max-width:850px;margin:auto;padding:clamp(30px,7vw,80px)}
                        h1{margin:10px 0 28px;font-size:36px;font-weight:650}p{margin:0;color:#a0b1c3}
                        a{display:inline-block;padding:13px 19px;border:1px solid #405a64;border-radius:8px;color:#86e3d5;background:#1b2a33;text-decoration:none}
                        </style>
                        """ + $"<title>{title}</title><main><p>本机界面验证页</p>{body}</main></html>");
                    var headers = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n" +
                        $"Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\n" +
                        $"Connection: close\r\nContent-Length: {document.Length}\r\n{extra}\r\n");
                    await transport.WriteAsync(headers, cancellation);
                    await transport.WriteAsync(document, cancellation);
                    await transport.FlushAsync(cancellation);
                }
                catch (OperationCanceledException) { }
                catch (Exception exception) when (exception is AuthenticationException or IOException or Win32Exception)
                {
                    if (!tlsReady && Interlocked.Increment(ref _tlsFailures) == 1)
                    {
                        var native = exception.InnerException as Win32Exception ?? exception as Win32Exception;
                        Volatile.Write(ref _firstTlsNativeCode, native?.NativeErrorCode ?? exception.HResult);
                        Volatile.Write(ref _firstTlsError, exception.GetType().Name);
                    }
                }
            }
        }

        public void Dispose()
        {
            _stopping.Cancel();
            _listener.Stop();
            _certificate.Dispose();
            _stopping.Dispose();
        }
    }
}
