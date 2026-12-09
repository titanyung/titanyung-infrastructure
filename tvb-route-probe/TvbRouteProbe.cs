using System.Text.Json;
using Microsoft.Web.WebView2.Core;

namespace Titanyung.WebView2Preview;

internal static class TvbRouteProbe
{
    private const string Workbench = "https://task.titanyung.top";
    private const string Dashboard = "https://nav.titanyung.top";
    private const string Jade = "https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";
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
        private string _stage = "workbench";
        private int _windowId;
        private string? _runtimeVersion;
        private JsonElement? _workbenchCard;
        private JsonElement? _dashboardCard;
        private ProviderResult? _fromCard;
        private ProviderResult? _direct;
        private string? _error;

        internal void Attach(PreviewWindow window, CoreWebView2 core, bool isWorkbench)
        {
            var id = ++_windowId;
            core.NewWindowRequested += (_, args) => Capture(id, "popup-request", args.Uri);
            core.NavigationStarting += (_, args) => Capture(id, "starting", args.Uri, args.IsRedirected, canceled: args.Cancel);
            core.SourceChanged += (_, _) => Capture(id, "source", core.Source);
            core.NavigationCompleted += (_, args) => Capture(id, "completed", core.Source, status: args.HttpStatusCode);

            if (isWorkbench)
            {
                _runtimeVersion = core.Environment.BrowserVersionString.Split(' ')[0];
                _ = RunAsync(window, core);
            }
        }

        private void Capture(int id, string kind, string? address, bool redirected = false, int status = 0, bool canceled = false)
        {
            if (_events.Count < 80 && SafeRoute(address) is { } route)
                _events.Add(new RouteEvent(_stage, id, kind, route, redirected, status, canceled));
        }

        private async Task RunAsync(PreviewWindow root, CoreWebView2 rootCore)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(52));
            try
            {
                var cancellation = deadline.Token;
                if (await PollAsync(() => Task.FromResult(Origin(rootCore.Source) == Workbench ? rootCore : null), 7500, cancellation) is not null)
                {
                    _workbenchCard = await LinkAsync(rootCore, Workbench, "inspect-television", cancellation);
                    _stage = "dashboard";
                    var clicked = await PollAsync(() => LinkAsync(rootCore, Workbench, "dashboard", cancellation), 4200, cancellation);
                    if (clicked is not null)
                    {
                        var board = await PollAsync(() => Task.FromResult(
                            root.LastOpenedWindow is { CurrentCore: { } core } && Origin(core.Source) == Dashboard
                                ? root.LastOpenedWindow : null), 7200, cancellation);
                        if (board?.CurrentCore is { } dashboardCore)
                        {
                            _stage = "dashboard-card";
                            var previous = board.LastOpenedWindow;
                            _dashboardCard = await PollAsync(() => LinkAsync(dashboardCore, Dashboard, "television", cancellation), 5200, cancellation);
                            if (_dashboardCard is not null)
                            {
                                var resultingWindow = await PollAsync(() => Task.FromResult(
                                    ProviderRoute(dashboardCore.Source) is not null ? board :
                                    board.LastOpenedWindow is { CurrentCore: { } core } popup && popup != previous && ProviderRoute(core.Source) is not null
                                        ? popup : null), 6200, cancellation);
                                _fromCard = resultingWindow is null
                                    ? new ProviderResult("provider-target-unavailable")
                                    : await InspectAsync(resultingWindow, resultingWindow != board, 5000, cancellation);
                            }
                            else _fromCard = new ProviderResult("public-card-unavailable");
                        }
                        else _fromCard = new ProviderResult("dashboard-target-unavailable");
                    }
                    else _fromCard = new ProviderResult("workbench-dashboard-link-unavailable");
                }
                else _fromCard = new ProviderResult("workbench-unavailable");

                _stage = "direct-jade";
                var direct = await root.OpenDiagnosticWindowAsync(Jade).WaitAsync(cancellation);
                _direct = await InspectAsync(direct, true, 12500, cancellation);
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
                    workbenchCard = _workbenchCard,
                    dashboardCard = _dashboardCard,
                    fromCard = _fromCard,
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

    private static Task<JsonElement?> LinkAsync(CoreWebView2 core, string origin, string kind, CancellationToken cancellation) =>
        ReadScriptAsync(core, $"({LinkScript})({JsonSerializer.Serialize(origin)}, {JsonSerializer.Serialize(kind)})", cancellation);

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

    private static async Task<JsonElement?> PollAsync(Func<Task<JsonElement?>> step, int milliseconds, CancellationToken cancellation)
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

    private static string? SafeRoute(string? address) => Origin(address) switch
    {
        Workbench => Workbench,
        Dashboard => Dashboard,
        _ => ProviderRoute(address)
    };

    private static string? ProviderRoute(string? address)
    {
        var origin = Origin(address);
        if (origin is not ("https://www.mytvsuper.com" or "https://mytvsuper.com"))
            return null;
        var path = new Uri(address!).AbsolutePath.TrimEnd('/');
        return origin + (path switch
        {
            "" => "/",
            "/tc/home" or "/tc/live" or "/tc/live/81" => path,
            "/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0" => path + "/",
            _ => "/[other]"
        });
    }

    private sealed record RouteEvent(string Stage, int Window, string Kind, string Route, bool Redirected, int HttpStatus, bool Canceled);
    private sealed record ProviderResult(string Outcome, string? Route = null, bool SeparateWindow = false, JsonElement? Evidence = null);

    private const string LinkScript = """
        (origin, kind) => {
          if (location.origin !== origin) return null;
          const publicHost = new Set(['www.mytvsuper.com', 'mytvsuper.com']);
          const paths = new Set(['/', '/tc/home', '/tc/home/', '/tc/live', '/tc/live/', '/tc/live/81',
            '/tc/live/81/', '/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0', '/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/']);
          const visible = element => element.getClientRects().length > 0;
          for (const link of document.querySelectorAll('a[href]')) {
            if (!visible(link)) continue;
            let url;
            try { url = new URL(link.href); } catch { continue; }
            if (url.protocol !== 'https:' || url.port || url.username || url.password) continue;
            if (kind === 'dashboard') {
              if (url.origin !== 'https://nav.titanyung.top' || url.pathname !== '/') continue;
              link.click();
              return {targetBlank: link.target === '_blank'};
            }
            if (!publicHost.has(url.hostname)) continue;
            const path = url.pathname.replace(/%[0-9a-f]{2}/gi, part => part.toUpperCase());
            if (kind === 'television') link.click();
            return {origin: url.origin, path: paths.has(path) ? path : 'other', targetBlank: link.target === '_blank'};
          }
          if (kind !== 'television' || location.origin !== 'https://nav.titanyung.top') return null;
          const card = [...document.querySelectorAll('button,[role=button],[role=link],div,span')].find(element =>
            element.children.length === 0 && !element.closest('a') && visible(element) &&
            /^(?:mytv\s*super|tvb\s*翡翠台)$/i.test(element.textContent.trim()));
          if (!card) return null;
          card.click();
          return {labelMatched: true, hrefPresent: false};
        }
        """;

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
            regionMessage: /地區限制|地区限制|僅限香港|仅限香港|not available in your (?:location|region)/i.test(text),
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
