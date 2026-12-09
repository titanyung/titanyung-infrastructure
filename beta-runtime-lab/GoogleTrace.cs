using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Web.WebView2.Core;

namespace Titanyung.TvbClientDiagnostics;

internal sealed class GoogleTrace
{
    private static readonly HashSet<string> GoogleHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "securepubads.g.doubleclick.net", "pubads.g.doubleclick.net", "googleads.g.doubleclick.net",
        "www.googletagservices.com", "www.googletagmanager.com", "pagead2.googlesyndication.com"
    };
    private static readonly HashSet<string> ResourceTypes = new(StringComparer.Ordinal)
    {
        "Document", "Script", "XHR", "Fetch", "Image", "Media", "Stylesheet", "Font", "Other",
        "Ping", "Preflight", "TextTrack", "EventSource", "Manifest", "WebSocket", "Prefetch"
    };
    private static readonly Regex MimePattern = new(@"\A[a-zA-Z0-9.+_-]{1,32}/[a-zA-Z0-9.+_-]{1,64}\z", RegexOptions.CultureInvariant);
    private static readonly Regex ErrorPattern = new(@"\Anet::ERR_[A-Z0-9_]{1,45}\z", RegexOptions.CultureInvariant);
    private static readonly Regex ReasonPattern = new(@"\A[a-zA-Z-]{1,40}\z", RegexOptions.CultureInvariant);

    private readonly Dictionary<string, ResourceResult> _pending = new(StringComparer.Ordinal);
    private readonly Dictionary<ResourceKey, ResourceResult> _results = [];
    private readonly HashSet<string> _logCategories = new(StringComparer.Ordinal);
    private readonly HashSet<string> _instrumentedDomains = new(StringComparer.Ordinal);
    private string? _mainFrameId;
    private long? _navigationStart;
    private int _providerRequestCount;
    private int _googleRequestCount;
    private bool _documentCsp;
    private bool _documentCspReportOnly;
    private bool _storageBlock;

    internal async Task<bool> StartAsync(CoreWebView2 core, CancellationToken cancellation)
    {
        Subscribe(core, "Network.requestWillBeSent", Request);
        Subscribe(core, "Network.responseReceived", Response);
        Subscribe(core, "Network.loadingFinished", Finish);
        Subscribe(core, "Network.loadingFailed", Failure);
        Subscribe(core, "Page.frameNavigated", FrameNavigated);
        Subscribe(core, "Log.entryAdded", Log);
        Subscribe(core, "Runtime.exceptionThrown", RuntimeException);

        if (!await EnableAsync(core, "Network", cancellation))
            return false;
        if (await EnableAsync(core, "Page", cancellation))
        {
            try
            {
                var tree = await core.CallDevToolsProtocolMethodAsync("Page.getFrameTree", "{}")
                    .WaitAsync(TimeSpan.FromSeconds(2), cancellation);
                using var json = JsonDocument.Parse(tree);
                _mainFrameId = ReadString(ReadObject(ReadObject(json.RootElement, "frameTree"), "frame"), "id");
            }
            catch (Exception error) when (error is not OperationCanceledException) { }
        }
        await EnableAsync(core, "Log", cancellation);
        await EnableAsync(core, "Runtime", cancellation);
        return true;
    }

    internal void BeginNavigation() => _navigationStart = Stopwatch.GetTimestamp();

    internal GoogleTraceSnapshot Snapshot()
    {
        var resources = _results.Values
            .OrderBy(result => result.Key.Host, StringComparer.Ordinal)
            .ThenBy(result => result.Key.Kind, StringComparer.Ordinal)
            .ThenBy(result => result.Key.ResourceType, StringComparer.Ordinal)
            .ThenBy(result => result.Key.Frame, StringComparer.Ordinal)
            .Select(result => new GoogleResourceSnapshot(result.Key.Host, result.Key.Kind, result.Key.ResourceType, result.Key.Frame,
                result.Requests, result.Statuses.Order().ToArray(), Sorted(result.MimeTypes), result.Finished, result.Failed,
                result.Redirected, Sorted(result.Errors), Sorted(result.BlockedReasons), result.FirstRequestMs, result.FirstFinishedMs))
            .ToArray();
        return new GoogleTraceSnapshot(resources, Sorted(_logCategories), _documentCsp, _documentCspReportOnly, _storageBlock,
            Sorted(_instrumentedDomains));
    }

    private async Task<bool> EnableAsync(CoreWebView2 core, string domain, CancellationToken cancellation)
    {
        try
        {
            await core.CallDevToolsProtocolMethodAsync(domain + ".enable", "{}")
                .WaitAsync(TimeSpan.FromSeconds(2), cancellation);
            _instrumentedDomains.Add(domain);
            return true;
        }
        catch (Exception error) when (error is not OperationCanceledException) { return false; }
    }

    private static void Subscribe(CoreWebView2 core, string name, Action<JsonElement> method)
    {
        core.GetDevToolsProtocolEventReceiver(name).DevToolsProtocolEventReceived += (_, args) =>
        {
            try
            {
                using var json = JsonDocument.Parse(args.ParameterObjectAsJson);
                method(json.RootElement);
            }
            catch (Exception error) when (error is JsonException or InvalidOperationException or KeyNotFoundException) { }
        };
    }

    private void FrameNavigated(JsonElement root)
    {
        var frame = ReadObject(root, "frame");
        if (ReadString(frame, "parentId") is null && ReadString(frame, "id") is { } id)
            _mainFrameId = id;
    }

    private void Request(JsonElement root)
    {
        if (ReadString(root, "requestId") is not { } id)
            return;

        // Chromium reuses requestId across redirect hops. Retire the previous hop even
        // when the destination is outside this diagnostic's allowlist.
        var redirect = ReadObject(root, "redirectResponse");
        if (_pending.Remove(id, out var previous) && redirect.ValueKind == JsonValueKind.Object)
        {
            previous.Redirected++;
            CaptureResponse(redirect, previous);
        }

        var request = ReadObject(root, "request");
        var type = ReadString(root, "type");
        if (Classify(ReadString(request, "url"), type) is not { } sample)
            return;
        if (sample.Kind == "provider-js" ? _providerRequestCount++ >= 180 : _googleRequestCount++ >= 360)
            return;

        var key = new ResourceKey(sample.Host, sample.Kind, ResourceTypes.Contains(type ?? "") ? type! : "Unknown",
            FrameScope(ReadString(root, "frameId")));
        if (!_results.TryGetValue(key, out var result))
            _results[key] = result = new ResourceResult(key);
        result.Requests++;
        result.FirstRequestMs ??= RelativeMilliseconds();
        _pending[id] = result;
    }

    private void Response(JsonElement root)
    {
        var response = ReadObject(root, "response");
        var type = ReadString(root, "type");
        if (type == "Document" && FrameScope(ReadString(root, "frameId")) == "main" &&
            TryHttps(ReadString(response, "url")) is { } document && IsProvider(document.Host))
            CaptureCsp(response);

        if (ReadString(root, "requestId") is { } id && _pending.TryGetValue(id, out var result))
            CaptureResponse(response, result);
    }

    private static void CaptureResponse(JsonElement response, ResourceResult result)
    {
        // Verify the response belongs to the same allowlisted resource class as the request.
        if (Classify(ReadString(response, "url"), result.Key.ResourceType) is not { } sample ||
            sample.Host != result.Key.Host || sample.Kind != result.Key.Kind)
            return;
        if (response.TryGetProperty("status", out var code) && code.ValueKind == JsonValueKind.Number &&
            code.TryGetInt32(out var status) && status is >= 100 and <= 599)
            result.Statuses.Add(status);
        if (ReadString(response, "mimeType") is { } mime && MimePattern.IsMatch(mime) && result.MimeTypes.Count < 8)
            result.MimeTypes.Add(mime.ToLowerInvariant());
    }

    private void CaptureCsp(JsonElement response)
    {
        var headers = ReadObject(response, "headers");
        if (headers.ValueKind != JsonValueKind.Object)
            return;
        foreach (var header in headers.EnumerateObject())
        {
            _documentCsp |= header.NameEquals("content-security-policy") ||
                header.Name.Equals("Content-Security-Policy", StringComparison.OrdinalIgnoreCase);
            _documentCspReportOnly |= header.Name.Equals("Content-Security-Policy-Report-Only", StringComparison.OrdinalIgnoreCase);
        }
    }

    private void Finish(JsonElement root)
    {
        if (ReadString(root, "requestId") is not { } id || !_pending.Remove(id, out var result))
            return;
        result.Finished++;
        result.FirstFinishedMs ??= RelativeMilliseconds();
    }

    private void Failure(JsonElement root)
    {
        if (ReadString(root, "requestId") is not { } id || !_pending.Remove(id, out var result))
            return;
        result.Failed++;
        if (ReadString(root, "errorText") is { } error && ErrorPattern.IsMatch(error))
            result.Errors.Add(error);
        if (ReadString(root, "blockedReason") is { } blocked && ReasonPattern.IsMatch(blocked))
            result.BlockedReasons.Add(blocked);
    }

    private void Log(JsonElement root)
    {
        var entry = ReadObject(root, "entry");
        var message = ReadString(entry, "text");
        var google = IsGoogleSignal(ReadString(entry, "url")) || IsGoogleSignal(message);
        if (Contains(message, "tracking prevention blocked access to storage") && google)
        {
            _storageBlock = true;
            _logCategories.Add("google-tracking-storage-block");
        }
        if (Contains(message, "content security policy"))
            _logCategories.Add(google ? "google-csp" : "csp");
        if (Contains(message, "mime type") || Contains(message, "strict mime"))
            _logCategories.Add(google ? "google-mime" : "mime");
        if (Contains(message, "integrity") && (Contains(message, "digest") || Contains(message, "subresource")))
            _logCategories.Add(google ? "google-integrity" : "integrity");
        if (google && (Contains(message, "is not defined") || Contains(message, "is not a function") || Contains(message, "uncaught")))
            RecordGoogleException(message);
    }

    private void RuntimeException(JsonElement root)
    {
        var details = ReadObject(root, "exceptionDetails");
        var exception = ReadObject(details, "exception");
        var description = ReadString(exception, "description");
        var google = IsGoogleSignal(ReadString(details, "url")) || IsGoogleSignal(description);
        var frames = ReadObject(ReadObject(details, "stackTrace"), "callFrames");
        if (!google && frames.ValueKind == JsonValueKind.Array)
            google = frames.EnumerateArray().Take(12).Any(frame => IsGoogleSignal(ReadString(frame, "url")));
        if (google)
            RecordGoogleException(ReadString(exception, "className") ?? description);
    }

    private void RecordGoogleException(string? value)
    {
        var category = Contains(value, "ReferenceError") || Contains(value, "is not defined") ? "google-js-reference-error" :
            Contains(value, "TypeError") || Contains(value, "is not a function") ? "google-js-type-error" :
            Contains(value, "SyntaxError") ? "google-js-syntax-error" : "google-js-exception";
        _logCategories.Add(category);
    }

    private static (string Host, string Kind)? Classify(string? value, string? type)
    {
        if (TryHttps(value) is not { } uri)
            return null;
        var host = uri.IdnHost.ToLowerInvariant();
        var path = uri.AbsolutePath;
        var looksLikeScript = type == "Script" || path.EndsWith(".js", StringComparison.OrdinalIgnoreCase) ||
            path.EndsWith(".mjs", StringComparison.OrdinalIgnoreCase);
        if (GoogleHosts.Contains(host))
        {
            var kind = (host, path) switch
            {
                ("securepubads.g.doubleclick.net", "/tag/js/gpt.js") => "gpt-standard",
                ("pagead2.googlesyndication.com", "/tag/js/gpt.js") => "gpt-limited",
                ("www.googletagservices.com", "/tag/js/gpt.js") => "gpt-legacy",
                _ => looksLikeScript ? "other-js" : "non-script"
            };
            return (host, kind);
        }
        return IsProvider(host) && looksLikeScript ? ("mytvsuper.com", "provider-js") : null;
    }

    private static Uri? TryHttps(string? value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
        uri.IsDefaultPort && uri.UserInfo.Length == 0 ? uri : null;

    private static bool IsProvider(string host) => host.Equals("mytvsuper.com", StringComparison.OrdinalIgnoreCase) ||
        host.EndsWith(".mytvsuper.com", StringComparison.OrdinalIgnoreCase);

    private string FrameScope(string? frameId) => frameId is null || _mainFrameId is null ? "unknown" :
        frameId == _mainFrameId ? "main" : "child";

    private long? RelativeMilliseconds() => _navigationStart is { } start ? (long)Stopwatch.GetElapsedTime(start).TotalMilliseconds : null;

    private static bool IsGoogleSignal(string? value) => Contains(value, "googletag") || Contains(value, "gpt.js") ||
        Contains(value, "adsbygoogle") || GoogleHosts.Any(host => Contains(value, host));

    private static bool Contains(string? value, string key) => value?.Contains(key, StringComparison.OrdinalIgnoreCase) == true;
    private static string[] Sorted(IEnumerable<string> values) => values.Order(StringComparer.Ordinal).ToArray();
    private static JsonElement ReadObject(JsonElement root, string key) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty(key, out var value) ? value : default;
    private static string? ReadString(JsonElement root, string key) =>
        ReadObject(root, key) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;

    private sealed record ResourceKey(string Host, string Kind, string ResourceType, string Frame);

    private sealed class ResourceResult(ResourceKey key)
    {
        internal ResourceKey Key { get; } = key;
        internal int Requests { get; set; }
        internal int Finished { get; set; }
        internal int Failed { get; set; }
        internal int Redirected { get; set; }
        internal long? FirstRequestMs { get; set; }
        internal long? FirstFinishedMs { get; set; }
        internal HashSet<int> Statuses { get; } = [];
        internal HashSet<string> MimeTypes { get; } = new(StringComparer.Ordinal);
        internal HashSet<string> Errors { get; } = new(StringComparer.Ordinal);
        internal HashSet<string> BlockedReasons { get; } = new(StringComparer.Ordinal);
    }
}

internal sealed record GoogleResourceSnapshot(string Host, string Kind, string ResourceType, string Frame, int Requests,
    int[] HttpStatuses, string[] MimeTypes, int Finished, int Failed, int Redirected, string[] NetworkErrors,
    string[] BlockedReasons, long? FirstRequestMs, long? FirstFinishedMs);
internal sealed record GoogleTraceSnapshot(GoogleResourceSnapshot[] Resources, string[] LogCategories, bool DocumentCsp,
    bool DocumentCspReportOnly, bool StorageBlock, string[] InstrumentedDomains);
