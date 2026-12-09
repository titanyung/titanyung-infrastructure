using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Web.WebView2.Core;

namespace Titanyung.WebView2Preview;

internal static class TvbRouteProbe
{
    private const string Jade = "https://mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static TvbRun? _run;

    internal static void Attach(PreviewWindow window, CoreWebView2 core, bool isWorkbench)
    {
        var reportPath = Environment.GetEnvironmentVariable("TASK_TVB_PROBE_REPORT");
        if (string.IsNullOrEmpty(reportPath) || !Path.IsPathFullyQualified(reportPath))
            return;

        _run ??= new TvbRun(reportPath);
        _run.Attach(window, core, isWorkbench);
    }

    private sealed class TvbRun(string reportPath)
    {
        private readonly List<RouteEvent> _events = [];
        private string _stage = "direct-jade";
        private int _windowId;
        private string? _runtimeVersion;
        private ProviderResult? _direct;
        private string? _error;

        internal void Attach(PreviewWindow window, CoreWebView2 core, bool isWorkbench)
        {
            var id = ++_windowId;
            core.NavigationStarting += (_, args) => Capture(id, "starting", args.Uri, args.IsRedirected, canceled: args.Cancel);
            core.SourceChanged += (_, _) => Capture(id, "source", core.Source);
            core.NavigationCompleted += (_, args) => Capture(id, "completed", core.Source, status: args.HttpStatusCode);

            if (isWorkbench)
            {
                _runtimeVersion = core.Environment.BrowserVersionString.Split(' ')[0];
                _ = RunAsync(window);
            }
        }

        private void Capture(int id, string kind, string? address, bool redirected = false, int status = 0, bool canceled = false)
        {
            if (_events.Count < 80 && ProviderRoute(address) is { } route)
                _events.Add(new RouteEvent(_stage, id, kind, route, redirected, status, canceled));
        }

        private async Task RunAsync(PreviewWindow root)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(27));
            try
            {
                var cancellation = deadline.Token;
                PreviewWindow? board = null;
                await Task.Yield();
                var direct = await root.OpenDiagnosticWindowAsync(Jade).WaitAsync(cancellation);
                _direct = await InspectAsync(direct, true, 18000, cancellation);
                _stage = "complete";
            }
            catch (Exception error)
            {
                _error = error is OperationCanceledException ? "Timeout" : error.GetType().Name;
            }
            finally
            {
                File.WriteAllText(reportPath, JsonSerializer.Serialize(new
                {
                    stage = _stage,
                    runtimeVersion = _runtimeVersion,
                    direct = _direct,
                    error = _error,
                    navigation = _events
                }, Json));
                Application.Exit();
            }
        }
    }

    private static async Task<ProviderResult> InspectAsync(PreviewWindow window, bool separateWindow, int milliseconds, CancellationToken cancellation)
    {
        ProviderResult? last = null;
        await PollAsync(async () =>
        {
            if (window.CurrentCore is not { } core || ProviderRoute(core.Source) is not { } route)
                return null;
            var observation = await ReadScriptAsync(core, ProviderScript, cancellation);
            last = new ProviderResult("observed-provider", route, separateWindow, observation);
            if (observation is { ValueKind: JsonValueKind.Object } evidence &&
                (evidence.GetProperty("playing").GetBoolean() || evidence.GetProperty("drmUnsupported").GetBoolean()))
                return last;
            return null;
        }, milliseconds, cancellation);
        return last ?? new ProviderResult("provider-target-unavailable", SeparateWindow: separateWindow);
    }

    private static async Task<JsonElement?> ReadScriptAsync(CoreWebView2 core, string script, CancellationToken cancellation)
    {
        try
        {
            var response = await core.ExecuteScriptAsync(script).WaitAsync(TimeSpan.FromSeconds(2), cancellation);
            using var document = JsonDocument.Parse(response);
            return document.RootElement.ValueKind == JsonValueKind.Object ? document.RootElement.Clone() : null;
        }
        catch (Exception error) when (error is not OperationCanceledException) { return null; }
    }

    private static async Task<T?> PollAsync<T>(Func<Task<T?>> step, int milliseconds, CancellationToken cancellation) where T : class
    {
        var expires = Environment.TickCount64 + milliseconds;
        do
        {
            cancellation.ThrowIfCancellationRequested();
            if (await step() is { } result)
                return result;
            await Task.Delay(300, cancellation);
        } while (Environment.TickCount64 < expires);
        return null;
    }

    private static string? Origin(string? address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme == "https" && uri.IsDefaultPort && uri.UserInfo.Length == 0
            ? uri.GetLeftPart(UriPartial.Authority) : null;

    private static string? ProviderRoute(string? address)
    {
        var origin = Origin(address);
        if (origin is not ("https://www.mytvsuper.com" or "https://mytvsuper.com"))
            return null;
        var parts = new Uri(address!).AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
            return origin + "/";

        var language = parts[0].ToLowerInvariant() is "en" or "sc" or "tc" ? parts[0].ToLowerInvariant() : null;
        var start = language is null ? 0 : 1;
        var prefix = language is null ? origin : $"{origin}/{language}";
        var rawSegment = parts.ElementAtOrDefault(start);
        var segment = rawSegment?.ToLowerInvariant();
        var token = parts.ElementAtOrDefault(start + 1);
        var slug = parts.ElementAtOrDefault(start + 2);
        if (segment is "geo" or "geoblock" or "geo-block" or "geo-restriction" or "region" or "region-blocked" or
            "out-of-region" or "not-in-region" or "not-available" or "outside-hong-kong" or "area-restriction" or "overseas")
            return prefix + "/[geo-or-region]";
        return prefix + (segment switch
        {
            null => "/",
            "home" => "/home",
            "live" when token == "81" && slug is null => "/live/81",
            "live" when token == "81" && string.Equals(slug, "%E7%BF%A1%E7%BF%A0%E5%8F%B0", StringComparison.OrdinalIgnoreCase)
                => "/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/",
            "live" when token == "81" => "/live/81/[other-slug]",
            "live" when token is not null => "/live/[other-channel]",
            "live" => "/live",
            "movie" or "movies" or "vod" or "program" or "programme" or "video" => "/[other-media]",
            "error" or "404" or "maintenance" or "unavailable" or "service-unavailable" => "/[error-page]",
            "login" or "signin" or "register" or "account" => "/[account-page]",
            _ when language is not null && rawSegment is not null &&
                Regex.IsMatch(rawSegment, @"\A[a-z-]{1,30}\z", RegexOptions.CultureInvariant) => "/" + rawSegment,
            _ => "/[other-non-media]"
        });
    }

    private sealed record RouteEvent(string Stage, int Window, string Kind, string Route, bool Redirected, int HttpStatus, bool Canceled);
    private sealed record ProviderResult(string Outcome, string? Route = null, bool SeparateWindow = false, JsonElement? Evidence = null);

    private const string ProviderScript = """
        (() => {
          if (location.protocol !== 'https:' || !['www.mytvsuper.com','mytvsuper.com'].includes(location.hostname)) return null;
          const text = document.body?.innerText ?? '';
          const videos = [...document.querySelectorAll('video')];
          return {
            ready: document.readyState === 'complete',
            videoElements: videos.length,
            playing: videos.some(video => !video.paused && video.currentTime > 2 && video.readyState >= 2),
            drmUnsupported: /\bDRM_NOT_SUPPORTED\b/.test(text),
            regionMessage: /地區限制|地区限制|僅限香港|仅限香港|not available in (?:your|this) (?:location|region|country)|only available in Hong Kong/i.test(text),
            browserUnsupported: /(?:瀏覽器|浏览器)[^。\r\n]{0,25}(?:不支援|不支持)|unsupported browser|browser[^.\r\n]{0,45}(?:not supported|does not support)/i.test(text),
            loginRequired: /請先登入|请先登录|登入後(?:觀看|收看)|登录后(?:观看|收看)|(?:sign in|log in) to (?:watch|continue)/i.test(text),
            subscriptionRequired: /需要訂閱|需要订阅|訂閱後觀看|订阅后观看|subscription required|subscribe to watch/i.test(text),
            maintenanceMessage: /服務維護中|服务维护中|system is under maintenance|service is under maintenance/i.test(text),
            genericError: /未能播放|無法播放|无法播放|發生錯誤|发生错误|something went wrong|unable to play|page is not available at the moment/i.test(text)
          };
        })()
        """;
}

internal sealed partial class PreviewWindow
{
    internal async Task<PreviewWindow> OpenDiagnosticWindowAsync(string address)
    {
        var environment = _environment ?? throw new InvalidOperationException("WebView2 is not initialized.");
        var popup = ShowSecondaryWindow("TVB route diagnostic");
        try
        {
            var core = await popup.InitializeBrowserAsync(environment);
            core.Navigate(address);
            return popup;
        }
        catch
        {
            popup.Close();
            throw;
        }
    }
}
