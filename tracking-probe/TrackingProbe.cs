using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Web.WebView2.Core;

namespace Titanyung.WebView2Preview;

internal static class TrackingProbe
{
    private const string FixtureHost = "publisher-test.invalid";
    private const string FixtureAddress = "https://publisher-test.invalid/";
    private const string StandardGpt = "https://securepubads.g.doubleclick.net/tag/js/gpt.js";
    private const string LimitedGpt = "https://pagead2.googlesyndication.com/tag/js/gpt.js";
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static bool _started;

    internal static void Attach(PreviewWindow window, CoreWebView2 core, bool isWorkbench)
    {
        var report = Environment.GetEnvironmentVariable("TASK_TRACKING_PROBE_REPORT");
        if (!isWorkbench || _started || string.IsNullOrEmpty(report) || !Path.IsPathFullyQualified(report))
            return;
        _started = true;
        _ = RunAsync(window, core, report);
    }

    private static async Task RunAsync(PreviewWindow workbench, CoreWebView2 core, string report)
    {
        await Task.Yield();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var folder = Path.Combine(Path.GetTempPath(), "webview2-publisher-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(folder);
            var fixtures = new[] { new FixtureCase("standard", StandardGpt), new FixtureCase("limited-ads", LimitedGpt) };
            foreach (var fixture in fixtures)
                File.WriteAllText(Path.Combine(folder, fixture.FileName), FixtureHtml.Replace("GPT_SOURCE", fixture.Script));
            var defaultBefore = core.Profile.PreferredTrackingPreventionLevel.ToString();
            var cases = await Task.WhenAll(fixtures.Select(fixture => RunCaseAsync(workbench, fixture, folder, deadline.Token)));
            File.WriteAllText(report, JsonSerializer.Serialize(new
            {
                runtimeVersion = core.Environment.BrowserVersionString.Split(' ')[0],
                defaultBefore,
                defaultAfter = core.Profile.PreferredTrackingPreventionLevel.ToString(),
                cases
            }, Json));
        }
        catch (Exception error)
        {
            File.WriteAllText(report, JsonSerializer.Serialize(new { error = ErrorName(error) }, Json));
        }
        finally
        {
            Application.Exit();
            try { Directory.Delete(folder, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static async Task<CaseResult> RunCaseAsync(PreviewWindow workbench, FixtureCase fixture,
        string folder, CancellationToken cancellation)
    {
        var result = new CaseResult { Variant = fixture.Variant, RequestedLevel = "Basic" };
        try
        {
            var window = await workbench.OpenTrackingLimitedProbeWindowAsync(fixture.Variant).WaitAsync(cancellation);
            var core = window.CurrentCore ?? throw new InvalidOperationException("Tracking probe control unavailable.");
            result.ActualLevel = core.Profile.PreferredTrackingPreventionLevel.ToString();
            result.DedicatedProfile = core.Profile.ProfileName == "PublisherTest-" + fixture.Variant;
            core.SetVirtualHostNameToFolderMapping(FixtureHost, folder, CoreWebView2HostResourceAccessKind.Deny);
            core.NavigationCompleted += (_, args) =>
            {
                if (core.Source == fixture.Address)
                {
                    result.FixtureNavigationSucceeded = args.IsSuccess;
                    result.FixtureHttpStatus = args.HttpStatusCode;
                    result.FixtureWebError = args.IsSuccess ? null : args.WebErrorStatus.ToString();
                }
            };
            SubscribeNetwork(core, fixture, result);
            try
            {
                await core.CallDevToolsProtocolMethodAsync("Network.enable", "{}").WaitAsync(TimeSpan.FromSeconds(3), cancellation);
                await core.CallDevToolsProtocolMethodAsync("Log.enable", "{}").WaitAsync(TimeSpan.FromSeconds(3), cancellation);
                await core.CallDevToolsProtocolMethodAsync("Runtime.enable", "{}").WaitAsync(TimeSpan.FromSeconds(3), cancellation);
                result.InstrumentationReady = true;
            }
            catch (Exception error) when (error is not OperationCanceledException)
            {
                result.InstrumentationError = ErrorName(error);
            }

            core.Navigate(fixture.Address);
            var finish = Environment.TickCount64 + 14000;
            while (Environment.TickCount64 < finish)
            {
                cancellation.ThrowIfCancellationRequested();
                if (core.Source == fixture.Address)
                {
                    var observation = await core.ExecuteScriptAsync(InspectFixture).WaitAsync(TimeSpan.FromSeconds(3), cancellation);
                    using var document = JsonDocument.Parse(observation);
                    if (document.RootElement is { ValueKind: JsonValueKind.Object } value)
                    {
                        result.FixtureSecure = value.GetProperty("secure").GetBoolean();
                        var scriptStatus = value.GetProperty("script").GetString();
                        result.Script = scriptStatus is "load" or "error" or "pending" ? scriptStatus : null;
                        result.GptGlobal = value.GetProperty("gptGlobal").GetBoolean();
                        result.GptApiReady = value.GetProperty("gptApiReady").GetBoolean();
                        if (result.GptApiReady || result.Script == "error")
                        {
                            await Task.Delay(350, cancellation);
                            break;
                        }
                    }
                }
                await Task.Delay(350, cancellation);
            }
        }
        catch (Exception error) { result.Error = ErrorName(error); }
        return result;
    }

    private static void SubscribeNetwork(CoreWebView2 core, FixtureCase fixture, CaseResult result)
    {
        var tracked = new HashSet<string>(StringComparer.Ordinal);
        core.GetDevToolsProtocolEventReceiver("Network.requestWillBeSent").DevToolsProtocolEventReceived += (_, args) =>
        {
            using var json = JsonDocument.Parse(args.ParameterObjectAsJson);
            var root = json.RootElement;
            if (root.GetProperty("request").GetProperty("url").GetString() == fixture.Script &&
                root.GetProperty("requestId").GetString() is { } id)
            {
                tracked.Add(id);
                result.GptRequestSeen = true;
            }
        };
        core.GetDevToolsProtocolEventReceiver("Network.responseReceived").DevToolsProtocolEventReceived += (_, args) =>
        {
            using var json = JsonDocument.Parse(args.ParameterObjectAsJson);
            var root = json.RootElement;
            if (root.GetProperty("requestId").GetString() is not { } id || !tracked.Contains(id))
                return;
            var response = root.GetProperty("response");
            if (response.GetProperty("status").TryGetInt32(out var status) && status is >= 100 and <= 599)
                result.GptHttpStatus = status;
            if (response.TryGetProperty("mimeType", out var mime) && mime.GetString() is { } value &&
                Regex.IsMatch(value, @"\A[a-zA-Z0-9.+-]{1,30}/[a-zA-Z0-9.+-]{1,60}\z"))
                result.GptMimeType = value;
            if (root.TryGetProperty("type", out var type))
                result.GptResourceType = type.GetString() == "Script" ? "Script" : "Other";
        };
        core.GetDevToolsProtocolEventReceiver("Network.loadingFinished").DevToolsProtocolEventReceived += (_, args) =>
        {
            using var json = JsonDocument.Parse(args.ParameterObjectAsJson);
            if (json.RootElement.GetProperty("requestId").GetString() is { } id && tracked.Contains(id))
                result.GptNetworkFinished = true;
        };
        core.GetDevToolsProtocolEventReceiver("Network.loadingFailed").DevToolsProtocolEventReceived += (_, args) =>
        {
            using var json = JsonDocument.Parse(args.ParameterObjectAsJson);
            var root = json.RootElement;
            if (root.GetProperty("requestId").GetString() is not { } id || !tracked.Contains(id))
                return;
            if (root.GetProperty("errorText").GetString() is { } error && Regex.IsMatch(error, @"\Anet::ERR_[A-Z0-9_]{1,45}\z"))
                result.GptNetworkError = error;
            if (root.TryGetProperty("blockedReason", out var reason) && reason.GetString() is { } blocked &&
                Regex.IsMatch(blocked, @"\A[a-zA-Z-]{1,40}\z"))
                result.GptBlockedReason = blocked;
        };
        core.GetDevToolsProtocolEventReceiver("Log.entryAdded").DevToolsProtocolEventReceived += (_, args) =>
        {
            using var json = JsonDocument.Parse(args.ParameterObjectAsJson);
            var entry = json.RootElement.GetProperty("entry");
            if (entry.GetProperty("text").GetString() is not { } message ||
                !message.Contains(fixture.Host, StringComparison.OrdinalIgnoreCase))
                return;
            if (message.Contains("Tracking Prevention blocked access to storage", StringComparison.OrdinalIgnoreCase))
            {
                result.TrackerStorageBlock = true;
                result.GptStorageBlock = true;
            }
            result.GptCspLog |= message.Contains("Content Security Policy", StringComparison.OrdinalIgnoreCase);
            result.GptMimeLog |= message.Contains("MIME type", StringComparison.OrdinalIgnoreCase);
        };
        core.GetDevToolsProtocolEventReceiver("Runtime.exceptionThrown").DevToolsProtocolEventReceived += (_, args) =>
        {
            using var json = JsonDocument.Parse(args.ParameterObjectAsJson);
            var detail = json.RootElement.GetProperty("exceptionDetails");
            if (detail.TryGetProperty("url", out var url) && url.GetString() == fixture.Script)
                result.GptScriptException = true;
        };
    }

    private sealed record FixtureCase(string Variant, string Script)
    {
        internal string FileName => Variant + ".html";
        internal string Address => FixtureAddress + FileName;
        internal string Host => new Uri(Script).Host;
    }

    private static string ErrorName(Exception error) => error is OperationCanceledException or TimeoutException
        ? "Timeout" : error.GetType().Name;

    private sealed class CaseResult
    {
        public required string Variant { get; init; }
        public required string RequestedLevel { get; init; }
        public string? ActualLevel { get; set; }
        public bool DedicatedProfile { get; set; }
        public bool InstrumentationReady { get; set; }
        public string? InstrumentationError { get; set; }
        public bool FixtureNavigationSucceeded { get; set; }
        public int FixtureHttpStatus { get; set; }
        public string? FixtureWebError { get; set; }
        public bool FixtureSecure { get; set; }
        public bool GptRequestSeen { get; set; }
        public int? GptHttpStatus { get; set; }
        public string? GptMimeType { get; set; }
        public string? GptResourceType { get; set; }
        public bool GptNetworkFinished { get; set; }
        public string? GptNetworkError { get; set; }
        public string? GptBlockedReason { get; set; }
        public bool TrackerStorageBlock { get; set; }
        public bool GptStorageBlock { get; set; }
        public bool GptCspLog { get; set; }
        public bool GptMimeLog { get; set; }
        public bool GptScriptException { get; set; }
        public string? Script { get; set; }
        public bool GptGlobal { get; set; }
        public bool GptApiReady { get; set; }
        public string? Error { get; set; }
    }

    private const string FixtureHtml = """
        <!doctype html><meta charset="utf-8"><title>Publisher script diagnostic</title>
        <body data-publisher-script="pending">
        <script>
          const probe = document.createElement('script');
          probe.src = 'GPT_SOURCE';
          probe.onload = () => { document.body.dataset.publisherScript = 'load'; };
          probe.onerror = () => { document.body.dataset.publisherScript = 'error'; };
          document.head.append(probe);
        </script>
        """;

    private const string InspectFixture = """
        document.body?.dataset.publisherScript ? ({
          secure: window.isSecureContext,
          script: document.body.dataset.publisherScript,
          gptGlobal: typeof window.googletag === 'object',
          gptApiReady: window.googletag?.apiReady === true
        }) : null
        """;
}

internal sealed partial class PreviewWindow
{
    internal async Task<PreviewWindow> OpenTrackingLimitedProbeWindowAsync(string variant)
    {
        var environment = _environment ?? throw new InvalidOperationException("WebView2 is not initialized.");
        var options = environment.CreateCoreWebView2ControllerOptions();
        options.ProfileName = "PublisherTest-" + variant;
        var window = ShowSecondaryWindow("Publisher script diagnostic");
        try
        {
            await window._view.EnsureCoreWebView2Async(environment, options);
            var core = window.CurrentCore ?? throw new InvalidOperationException("Tracking probe control unavailable.");
            core.Profile.PreferredTrackingPreventionLevel = CoreWebView2TrackingPreventionLevel.Basic;
            window._environment = environment;
            window.ConfigureBrowser(core);
            return window;
        }
        catch
        {
            window.Close();
            throw;
        }
    }
}
