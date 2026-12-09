using System.Text.Json;
using Microsoft.Web.WebView2.Core;

namespace Titanyung.WebView2Preview;

internal static class TvbRouteProbe
{
    private const string Workbench = "https://task.titanyung.top";
    private const string Dashboard = "https://nav.titanyung.top";
    private const string Jade = "https://mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";
    private const string HomeControl = "https://www.mytvsuper.com/tc/home/";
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
        private ProviderResult? _dashboardHomeFixture;
        private ProviderResult? _direct;
        private ProviderResult? _homeControl;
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
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(85));
            try
            {
                var cancellation = deadline.Token;
                PreviewWindow? board = null;
                if (await PollAsync(() => Task.FromResult(Origin(rootCore.Source) == Workbench ? rootCore : null), 7500, cancellation) is not null)
                {
                    _workbenchCard = await LinkAsync(rootCore, Workbench, "inspect-television", cancellation);
                    _stage = "dashboard";
                    var clicked = await PollAsync(() => LinkAsync(rootCore, Workbench, "dashboard", cancellation), 4200, cancellation);
                    if (clicked is not null)
                    {
                        board = await PollAsync(() => Task.FromResult(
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

                _stage = "dashboard-home-fixture";
                _dashboardHomeFixture = await ProbeDashboardHomeAsync(board, cancellation);

                _stage = "bare-direct-jade";
                var direct = await root.OpenDiagnosticWindowAsync(Jade).WaitAsync(cancellation);
                _direct = await InspectAsync(direct, true, 9500, cancellation);

                _stage = "home-control";
                var home = await root.OpenDiagnosticWindowAsync(HomeControl).WaitAsync(cancellation);
                _homeControl = await InspectAsync(home, true, 6200, cancellation);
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
                    dashboardHomeFixture = _dashboardHomeFixture,
                    direct = _direct,
                    homeControl = _homeControl,
                    error = _error,
                    navigation = _events
                }, Json));
                Application.Exit();
            }
        }
    }

    private static async Task<ProviderResult> ProbeDashboardHomeAsync(PreviewWindow? board, CancellationToken cancellation)
    {
        if (board?.CurrentCore is not { } dashboardCore)
            return new ProviderResult("dashboard-target-unavailable");
        if (Origin(dashboardCore.Source) != Dashboard)
            return new ProviderResult("dashboard-origin-changed");

        var previous = board.LastOpenedWindow;
        if (await ReadScriptAsync(dashboardCore, DashboardHomeFixtureScript, cancellation) is null)
            return new ProviderResult("fixture-click-unavailable");
        var popup = await PollAsync(() => Task.FromResult(board.LastOpenedWindow is { CurrentCore: { } core } candidate &&
            candidate != previous && ProviderRoute(core.Source) is not null ? candidate : null), 6200, cancellation);
        return popup is null ? new ProviderResult("provider-target-unavailable") : await InspectAsync(popup, true, 6500, cancellation);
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
        var parts = new Uri(address!).AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
            return origin + "/";

        var language = parts[0].ToLowerInvariant() is "en" or "sc" or "tc" ? parts[0].ToLowerInvariant() : null;
        var start = language is null ? 0 : 1;
        var prefix = language is null ? origin : $"{origin}/{language}";
        var segment = parts.ElementAtOrDefault(start)?.ToLowerInvariant();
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
            _ => "/[other-non-media]"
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

    private const string DashboardHomeFixtureScript = """
        (() => {
          if (location.origin !== 'https://nav.titanyung.top') return null;
          const fixture = document.createElement('a');
          fixture.href = 'https://www.mytvsuper.com/tc/home/';
          fixture.target = '_blank';
          fixture.rel = 'noopener';
          fixture.hidden = true;
          (document.body ?? document.documentElement).append(fixture);
          try { fixture.click(); } finally { fixture.remove(); }
          return {clicked: true};
        })()
        """;

    private const string ProviderScript = """
        (() => {
          if (location.protocol !== 'https:' || !['www.mytvsuper.com','mytvsuper.com'].includes(location.hostname)) return null;
          const text = document.body?.innerText ?? '';
          const title = (document.title ?? '').trim().slice(0, 160);
          const titleClass = /翡翠[台臺]|\bjade(?:\s+channel)?\b/i.test(title) ? 'jade' :
            /主[頁页]|首[頁页]|\bhome(?:page)?\b/i.test(title) ? 'home' : 'other';
          const videos = [...document.querySelectorAll('video')];
          return {
            titleClass,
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
