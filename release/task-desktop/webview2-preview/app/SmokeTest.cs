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
    public bool PopupEmbedded { get; set; }
    public bool NativeBackNavigation { get; set; }
    public bool ReloadNavigation { get; set; }
    public bool DirectTelevisionNavigation { get; set; }
    public bool WorkbenchInSameWindow { get; set; }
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
    public string TelevisionAddress => _fixture.Address("localhost", "/live");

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

    public async Task RunAsync(PreviewWindow window, string runtimeVersion)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var cancellation = timeout.Token;

        Report.RuntimeVersion = runtimeVersion;
        var workbench = TaskCore(window);
        Report.Checks.ControlInitialized = true;

        Report.Stage = "workbench-authentication";
        await WaitForDocumentAsync(window, WorkbenchAddress, "workbench", cancellation);
        if (_authenticationPrompts != 1 || !_fixture.WorkbenchAuthenticated)
            throw new InvalidOperationException("The fixture did not receive Basic authentication.");
        Report.Checks.WorkbenchAuthentication = true;
        if (await workbench.ExecuteScriptAsync("window.isSecureContext").WaitAsync(cancellation) != "true")
            throw new InvalidOperationException("The workbench fixture is not a secure document.");
        Report.Checks.SecureOrigin = true;

        Report.Stage = "embedded-popup";
        await ClickAsync(workbench, "television", cancellation);
        var tv = await WaitForDocumentAsync(window, TelevisionAddress, "main-video", cancellation);
        if (tv == workbench || window.BrowserTabCount != 2 || Application.OpenForms.Count != 1)
            throw new InvalidOperationException("The new browsing context is not embedded in one app window.");
        Report.Checks.PopupEmbedded = true;

        Report.Stage = "back-navigation";
        await ClickAsync(tv, "next", cancellation);
        await WaitForDocumentAsync(window, _fixture.Address("localhost", "/live/next"), "next-video", cancellation);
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

        Report.Stage = "direct-television-navigation";
        await window.OpenTelevisionAsync().WaitAsync(cancellation);
        await WaitForDocumentAsync(window, TelevisionAddress, "main-video", cancellation);
        Report.Checks.DirectTelevisionNavigation = true;

        Report.Stage = "workbench-return";
        var tabCount = window.BrowserTabCount;
        window.OpenWorkbench();
        var workbenchAgain = await WaitForDocumentAsync(window, WorkbenchAddress, "workbench", cancellation);
        if (workbenchAgain != workbench || window.BrowserTabCount != tabCount || Application.OpenForms.Count != 1)
            throw new InvalidOperationException("The workbench button did not reuse the workbench tab.");
        Report.Checks.WorkbenchInSameWindow = true;

        Report.Stage = "complete";
        Report.Passed = true;
    }

    private static CoreWebView2 TaskCore(PreviewWindow window) =>
        window.CurrentCore ?? throw new InvalidOperationException("The native control was not initialized.");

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

    private static async Task ClickAsync(CoreWebView2 core, string element, CancellationToken cancellation)
    {
        var expression = $"document.getElementById({JsonSerializer.Serialize(element)}).click()";
        var arguments = JsonSerializer.Serialize(new { expression, userGesture = true });
        await core.CallDevToolsProtocolMethodAsync("Runtime.evaluate", arguments).WaitAsync(cancellation);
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
                            body = $"<h1 id='workbench'>Workbench fixture</h1><a id='television' href='{Address("localhost", "/live")}' target='_blank' rel='noopener'>Open TV fixture</a>";
                            break;
                        case "/workbench":
                            Interlocked.Increment(ref _workbenchChallenges);
                            status = "401 Unauthorized";
                            extra = "WWW-Authenticate: Basic realm=\"Preview fixture\"\r\n";
                            body = "Fixture authentication required";
                            break;
                        case "/live":
                            Interlocked.Increment(ref _mainTelevisionRequests);
                            status = "200 OK";
                            body = "<h1 id='main-video'>TV fixture</h1><a id='next' href='/live/next'>Next fixture page</a>";
                            break;
                        case "/live/next":
                            status = "200 OK";
                            body = "<h1 id='next-video'>Next fixture page</h1>";
                            break;
                        default:
                            status = "404 Not Found";
                            body = "Fixture route not found";
                            break;
                    }

                    var document = Encoding.UTF8.GetBytes("<!doctype html><meta charset='utf-8'>" + body);
                    var headers = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n" +
                        $"Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n" +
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
