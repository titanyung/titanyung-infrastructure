using System.ComponentModel;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;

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
    public bool LinksOpenInNewWindow { get; set; }
    public bool ScriptPopupOpensInNewWindow { get; set; }
    public bool NativeBackNavigation { get; set; }
    public bool ReloadNavigation { get; set; }
    public bool TelevisionFromDashboard { get; set; }
    public bool JadeAddressFromDashboard { get; set; }
    public bool TelevisionTrackingProfileIsolated { get; set; }
    public bool JadeGuestRetryIsolated { get; set; }
    public bool BrandingRestored { get; set; }
    public bool WorkbenchWindowPreserved { get; set; }
    public bool NarrowChromeFits { get; set; }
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
    private readonly FixtureServer _fixture = new();
    private readonly string _temporaryPath = Path.Combine(Path.GetTempPath(), "task-webview2-smoke-" + Guid.NewGuid());
    private int _authenticationPrompts;

    public SmokeTest(SmokeReport report) => Report = report;

    public SmokeReport Report { get; }
    public string ProfilePath => Path.Combine(_temporaryPath, "WebView2Profile");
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
            if (Uri.TryCreate(args.RequestUri, UriKind.Absolute, out var uri) && IsFixtureUri(uri))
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
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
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

        Report.Stage = "link-opens-in-new-window";
        await ClickAsync(workbench, "dashboard", cancellation);
        var dashboardWindow = await WaitForWindowAsync(() => window.LastOpenedWindow, cancellation);
        var dashboard = await WaitForDocumentAsync(dashboardWindow, DashboardAddress, "dashboard-view", cancellation);
        if (dashboardWindow.Handle == window.Handle || dashboard == workbench || window.BrowserWindowCount != 2 || workbench.Source != WorkbenchAddress)
            throw new InvalidOperationException("The workbench link did not leave its original page in a separate app window.");
        Report.Checks.LinksOpenInNewWindow = true;

        Report.Stage = "television-link-from-dashboard";
        await ClickAsync(dashboard, "television", cancellation);
        var televisionWindow = await WaitForWindowAsync(() => dashboardWindow.LastOpenedWindow, cancellation);
        var tv = await WaitForDocumentAsync(televisionWindow, TelevisionAddress, "main-video", cancellation);
        if (televisionWindow.Handle == dashboardWindow.Handle || tv == dashboard || window.BrowserWindowCount != 3 || dashboard.Source != DashboardAddress)
            throw new InvalidOperationException("The dashboard television link did not open its own window.");
        Report.Checks.TelevisionFromDashboard = true;
        VerifyJadeAddress();
        if (tv.Profile.ProfileName == workbench.Profile.ProfileName ||
            tv.Profile.PreferredTrackingPreventionLevel != CoreWebView2TrackingPreventionLevel.Basic ||
            dashboard.Profile.ProfileName != workbench.Profile.ProfileName ||
            dashboard.Profile.PreferredTrackingPreventionLevel != originalTrackingLevel ||
            workbench.Profile.PreferredTrackingPreventionLevel != originalTrackingLevel)
            throw new InvalidOperationException("The television tracking preference changed the default app profile.");
        if (window.Text != PreviewTheme.AppName || !televisionWindow.Text.EndsWith(" · " + PreviewTheme.AppName, StringComparison.Ordinal) ||
            window.Icon != PreviewTheme.WindowIcon || televisionWindow.Icon != PreviewTheme.WindowIcon ||
            window.NavigationButtonCount != 3 || televisionWindow.NavigationButtonCount != 3)
            throw new InvalidOperationException("The installed application name, icon or navigation controls do not match.");
        Report.Checks.BrandingRestored = true;

        Report.Stage = "back-navigation";
        await ClickAsync(tv, "next", cancellation);
        var nextPage = _fixture.Address("localhost", "/live/next");
        await WaitForDocumentAsync(televisionWindow, nextPage, "next-video", cancellation);
        if (!tv.CanGoBack)
            throw new InvalidOperationException("The embedded TV tab has no back history.");
        televisionWindow.GoBack();
        var returned = await WaitForDocumentAsync(televisionWindow, TelevisionAddress, "main-video", cancellation);
        if (returned != tv)
            throw new InvalidOperationException("Back did not reuse the embedded TV tab.");
        Report.Checks.NativeBackNavigation = true;

        Report.Stage = "reload-navigation";
        var previousRequests = _fixture.MainTelevisionRequests;
        televisionWindow.Reload();
        while (_fixture.MainTelevisionRequests == previousRequests)
            await Task.Delay(100, cancellation);
        await WaitForDocumentAsync(televisionWindow, TelevisionAddress, "main-video", cancellation);
        Report.Checks.ReloadNavigation = true;

        Report.Stage = "script-popup-opens-in-new-window";
        await EvaluateWithGestureAsync(tv, $"window.open({JsonSerializer.Serialize(nextPage)}, '_blank')", cancellation);
        var scriptWindow = await WaitForWindowAsync(() => televisionWindow.LastOpenedWindow, cancellation);
        var scriptCore = await WaitForDocumentAsync(scriptWindow, nextPage, "next-video", cancellation);
        if (scriptWindow == window || scriptWindow == televisionWindow || window.BrowserWindowCount != 4 || tv.Source != TelevisionAddress)
            throw new InvalidOperationException("A scripted popup did not open independently of its source page.");
        if (scriptCore.Profile.ProfileName != tv.Profile.ProfileName)
            throw new InvalidOperationException("A television popup did not reuse the television profile.");
        Report.Checks.ScriptPopupOpensInNewWindow = true;
        scriptWindow.Close();

        Report.Stage = "television-profile-boundary";
        await EvaluateWithGestureAsync(tv, $"window.open({JsonSerializer.Serialize(DashboardAddress)}, '_blank')", cancellation);
        var ordinaryWindow = await WaitForWindowAsync(() => televisionWindow.LastOpenedWindow, cancellation);
        var ordinaryCore = await WaitForDocumentAsync(ordinaryWindow, DashboardAddress, "dashboard-view", cancellation);
        if (ordinaryCore.Profile.ProfileName != workbench.Profile.ProfileName ||
            ordinaryCore.Profile.PreferredTrackingPreventionLevel != originalTrackingLevel)
            throw new InvalidOperationException("A link outside television inherited its playback tracking preference.");
        ordinaryWindow.Close();
        Report.Checks.TelevisionTrackingProfileIsolated = true;

        Report.Stage = "workbench-return";
        window.Close();
        if (window.Visible || window.IsDisposed || !televisionWindow.Visible)
            throw new InvalidOperationException("Closing the workbench also affected the independent TVB window.");
        televisionWindow.OpenWorkbench();
        var workbenchAgain = await WaitForDocumentAsync(window, WorkbenchAddress, "workbench", cancellation);
        if (!window.Visible || workbenchAgain != workbench || window.BrowserWindowCount != 3 || televisionWindow.IsDisposed)
            throw new InvalidOperationException("Returning to the workbench did not preserve both windows.");
        Report.Checks.WorkbenchWindowPreserved = true;

        Report.Stage = "window-layout";
        await VerifyLayoutAsync(window, televisionWindow, cancellation);
        Report.Checks.NarrowChromeFits = true;

        Report.Stage = "jade-guest-retry";
        await VerifyJadeGuestRetryAsync(window, televisionWindow, nextPage, cancellation);
        Report.Checks.JadeGuestRetryIsolated = true;

        televisionWindow.Close();
        dashboardWindow.Close();

        Report.Stage = "complete";
        Report.Passed = true;
    }

    private async Task VerifyJadeGuestRetryAsync(
        PreviewWindow workbenchWindow, PreviewWindow televisionWindow, string nextPage, CancellationToken cancellation)
    {
        var tv = TaskCore(televisionWindow);
        var retry = (Button)televisionWindow.Controls.Find("JadeGuestRetry", true).Single();
        if (retry.Visible)
            throw new InvalidOperationException("The guest retry appeared during a healthy television navigation.");

        const string cookieName = "task-fixture-tv";
        var normalCookie = tv.CookieManager.CreateCookie(cookieName, "regular", "localhost", "/");
        tv.CookieManager.AddOrUpdateCookie(normalCookie);
        tv.Navigate(JadeErrorAddress);
        await WaitForDocumentAsync(televisionWindow, JadeErrorAddress, "player-error", cancellation);
        while (!retry.Visible)
            await Task.Delay(100, cancellation);

        Report.Stage = "jade-guest-window";
        retry.PerformClick();
        var guestWindow = await WaitForWindowAsync(() => televisionWindow.LastOpenedWindow, cancellation);
        var guest = await WaitForDocumentAsync(guestWindow, TelevisionAddress, "main-video", cancellation);
        if (guestWindow == televisionWindow || workbenchWindow.BrowserWindowCount != 4 ||
            !guest.Profile.IsInPrivateModeEnabled || tv.Profile.IsInPrivateModeEnabled ||
            TaskCore(workbenchWindow).Profile.IsInPrivateModeEnabled ||
            tv.Source != JadeErrorAddress || guest.Profile.ProfileName == tv.Profile.ProfileName)
            throw new InvalidOperationException("Guest retry did not preserve the original player in its own profile.");

        Report.Stage = "jade-guest-cookies";
        var guestCookies = await guest.CookieManager.GetCookiesAsync(TelevisionAddress).WaitAsync(cancellation);
        var normalCookies = await tv.CookieManager.GetCookiesAsync(TelevisionAddress).WaitAsync(cancellation);
        if (guestCookies.Any(cookie => cookie.Name == cookieName) || !normalCookies.Any(cookie => cookie.Name == cookieName))
            throw new InvalidOperationException("Guest retry did not isolate existing television cookies.");

        Report.Stage = "jade-guest-popup";
        await EvaluateWithGestureAsync(guest, $"window.open({JsonSerializer.Serialize(nextPage)}, '_blank')", cancellation);
        var guestPopup = await WaitForWindowAsync(() => guestWindow.LastOpenedWindow, cancellation);
        var guestPopupCore = await WaitForDocumentAsync(guestPopup, nextPage, "next-video", cancellation);
        if (!guestPopupCore.Profile.IsInPrivateModeEnabled || guestPopupCore.Profile.ProfileName != guest.Profile.ProfileName)
            throw new InvalidOperationException("A new guest television window left the guest profile.");
        guestPopup.Close();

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
        if (guestWindow.LastOpenedWindow is not null || workbenchWindow.BrowserWindowCount != 4)
            throw new InvalidOperationException("Automatic external navigation silently opened the regular profile.");

        Report.Stage = "jade-guest-explicit-external-link";
        await EvaluateWithGestureAsync(guest, $"window.open({JsonSerializer.Serialize(DashboardAddress)}, '_blank')", cancellation);
        var ordinaryPopup = await WaitForWindowAsync(() => guestWindow.LastOpenedWindow, cancellation);
        var ordinaryCore = await WaitForDocumentAsync(ordinaryPopup, DashboardAddress, "dashboard-view", cancellation);
        if (ordinaryCore.Profile.IsInPrivateModeEnabled || ordinaryCore.Profile.ProfileName != TaskCore(workbenchWindow).Profile.ProfileName)
            throw new InvalidOperationException("An explicit external link did not leave the guest profile.");
        ordinaryPopup.Close();

        Report.Stage = "jade-guest-retry-visibility";
        guest.Navigate(JadeErrorAddress);
        await WaitForDocumentAsync(guestWindow, JadeErrorAddress, "player-error", cancellation);
        tv.Navigate(nextPage);
        await WaitForDocumentAsync(televisionWindow, nextPage, "next-video", cancellation);
        await Task.Delay(1400, cancellation);
        var guestRetry = (Button)guestWindow.Controls.Find("JadeGuestRetry", true).Single();
        if (guestRetry.Visible || retry.Visible)
            throw new InvalidOperationException("The guest retry leaked into a guest window or a non-Jade page.");
        guestWindow.Close();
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

    private static async Task<CoreWebView2> WaitForDocumentAsync(
        PreviewWindow window, string address, string marker, CancellationToken cancellation)
    {
        var script = $"document.getElementById({JsonSerializer.Serialize(marker)}) !== null";
        while (true)
        {
            cancellation.ThrowIfCancellationRequested();
            var core = window.CurrentCore;
            if (core?.Source == address &&
                await core.ExecuteScriptAsync(script).WaitAsync(cancellation) == "true")
                return core;

            await Task.Delay(100, cancellation);
        }
    }

    private static Task ClickAsync(CoreWebView2 core, string element, CancellationToken cancellation) =>
        EvaluateWithGestureAsync(core, $"document.getElementById({JsonSerializer.Serialize(element)}).click()", cancellation);

    private static async Task EvaluateWithGestureAsync(CoreWebView2 core, string expression, CancellationToken cancellation)
    {
        var arguments = JsonSerializer.Serialize(new { expression, userGesture = true });
        await core.CallDevToolsProtocolMethodAsync("Runtime.evaluate", arguments).WaitAsync(cancellation);
    }

    private static async Task VerifyLayoutAsync(PreviewWindow workbench, PreviewWindow television, CancellationToken cancellation)
    {
        var captureDirectory = Environment.GetEnvironmentVariable("TASK_WEBVIEW2_SMOKE_CAPTURE_DIR");
        var capture = !string.IsNullOrEmpty(captureDirectory) && Path.IsPathFullyQualified(captureDirectory);
        if (capture)
        {
            Directory.CreateDirectory(captureDirectory!);
            ArrangeWindow(workbench, 1160, 720);
            await CaptureWindowAsync(workbench, Path.Combine(captureDirectory!, "WebView2-preview-workbench.png"), cancellation);
        }

        ArrangeWindow(television, 720, 520);
        var content = television.ActiveContentBounds;
        var chrome = television.NavigationChromeHeight;
        var scale = television.DeviceDpi / 96.0;
        if (chrome < 32 * scale || chrome > 110 * scale || content.Width < television.ClientSize.Width - 2 ||
            content.Height < television.ClientSize.Height - chrome - 2)
            throw new InvalidOperationException($"Compact chrome does not fit: {chrome}px header, {content.Width}x{content.Height}px content.");

        if (capture)
            await CaptureWindowAsync(television, Path.Combine(captureDirectory!, "WebView2-preview-secondary.png"), cancellation);
    }

    private static void ArrangeWindow(PreviewWindow window, int desiredWidth, int desiredHeight)
    {
        var area = Screen.FromControl(window).WorkingArea;
        int width = Math.Min(desiredWidth, area.Width - 24);
        int height = Math.Min(desiredHeight, area.Height - 24);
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

                    var extra = "";
                    string body;
                    string status;
                    switch (path)
                    {
                        case "/workbench" when authenticated:
                            Interlocked.Exchange(ref _workbenchAuthenticated, 1);
                            status = "200 OK";
                            body = $"<h1 id='workbench'>任务管理系统</h1><a id='dashboard' href='{Address("localhost", "/dashboard")}' target='_blank' rel='noopener'>导航看板</a>";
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
                        default:
                            status = "404 Not Found";
                            body = "Fixture route not found";
                            break;
                    }

                    var title = path switch
                    {
                        "/workbench" => "任务管理系统",
                        "/dashboard" => "导航看板",
                        _ => "TVB 翡翠台"
                    };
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
