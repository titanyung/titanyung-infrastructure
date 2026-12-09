using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Web.WebView2.Core;

namespace Titanyung.TvbClientDiagnostics;

internal sealed class GoogleTrace
{
    private static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "securepubads.g.doubleclick.net", "pubads.g.doubleclick.net", "googleads.g.doubleclick.net",
        "www.googletagservices.com", "www.googletagmanager.com", "pagead2.googlesyndication.com"
    };

    private readonly Dictionary<string, HostResult> _requests = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HostResult> _provider = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HostResult> _fixture = new(StringComparer.OrdinalIgnoreCase);
    private bool _usingFixture;
    private bool _providerStorageBlock;
    private bool _fixtureStorageBlock;

    internal async Task<bool> StartAsync(CoreWebView2 core, CancellationToken cancellation)
    {
        Subscribe(core, "Network.requestWillBeSent", Request);
        Subscribe(core, "Network.responseReceived", Response);
        Subscribe(core, "Network.loadingFailed", Failure);
        Subscribe(core, "Log.entryAdded", Log);
        try
        {
            await core.CallDevToolsProtocolMethodAsync("Network.enable", "{}").WaitAsync(TimeSpan.FromSeconds(3), cancellation);
            await core.CallDevToolsProtocolMethodAsync("Log.enable", "{}").WaitAsync(TimeSpan.FromSeconds(3), cancellation);
            return true;
        }
        catch (Exception error) when (error is not OperationCanceledException) { return false; }
    }

    internal void SwitchToFixture() => _usingFixture = true;

    internal GoogleTraceSnapshot Snapshot()
    {
        var collection = _usingFixture ? _fixture : _provider;
        var hosts = collection.Values.OrderBy(host => host.Host, StringComparer.Ordinal).Select(host => new GoogleHostSnapshot(
            host.Host, host.Requests, host.Statuses.Order().ToArray(), host.Errors.Order(StringComparer.Ordinal).ToArray(),
            host.BlockedReasons.Order(StringComparer.Ordinal).ToArray())).ToArray();
        return new GoogleTraceSnapshot(_usingFixture ? _fixtureStorageBlock : _providerStorageBlock, hosts);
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

    private void Request(JsonElement root)
    {
        if (_requests.Count >= 120 || root.GetProperty("requestId").GetString() is not { } id ||
            !Uri.TryCreate(root.GetProperty("request").GetProperty("url").GetString(), UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort || uri.UserInfo.Length != 0 || !Hosts.Contains(uri.IdnHost))
            return;

        if (_usingFixture)
        {
            var owner = root.GetProperty("documentURL").GetString();
            if (owner != Program.Fixture)
                return;
        }

        var collection = _usingFixture ? _fixture : _provider;
        if (!collection.TryGetValue(uri.IdnHost, out var host))
            collection[uri.IdnHost] = host = new HostResult(uri.IdnHost);
        _requests[id] = host;
        host.Requests++;
    }

    private void Response(JsonElement root)
    {
        if (root.GetProperty("requestId").GetString() is { } id && _requests.TryGetValue(id, out var host) &&
            root.GetProperty("response").GetProperty("status").TryGetInt32(out var status) && status is >= 100 and <= 599)
            host.Statuses.Add(status);
    }

    private void Failure(JsonElement root)
    {
        if (root.GetProperty("requestId").GetString() is not { } id || !_requests.TryGetValue(id, out var host))
            return;
        if (root.GetProperty("errorText").GetString() is { } error && Regex.IsMatch(error, @"\Anet::ERR_[A-Z0-9_]{1,45}\z"))
            host.Errors.Add(error);
        if (root.TryGetProperty("blockedReason", out var reason) && reason.GetString() is { } blocked &&
            Regex.IsMatch(blocked, @"\A[a-zA-Z-]{1,40}\z"))
            host.BlockedReasons.Add(blocked);
    }

    private void Log(JsonElement root)
    {
        if (root.GetProperty("entry").GetProperty("text").GetString() is not { } message ||
            !message.Contains("Tracking Prevention blocked access to storage", StringComparison.OrdinalIgnoreCase) ||
            !Hosts.Any(host => message.Contains(host, StringComparison.OrdinalIgnoreCase)))
            return;
        if (_usingFixture)
            _fixtureStorageBlock = true;
        else
            _providerStorageBlock = true;
    }

    private sealed class HostResult(string host)
    {
        internal string Host { get; } = host;
        internal int Requests { get; set; }
        internal HashSet<int> Statuses { get; } = [];
        internal HashSet<string> Errors { get; } = new(StringComparer.Ordinal);
        internal HashSet<string> BlockedReasons { get; } = new(StringComparer.Ordinal);
    }
}

internal sealed record GoogleHostSnapshot(string Host, int Requests, int[] Statuses, string[] Errors, string[] BlockedReasons);
internal sealed record GoogleTraceSnapshot(bool StorageBlock, GoogleHostSnapshot[] Hosts);
