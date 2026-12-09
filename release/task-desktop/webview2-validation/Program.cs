using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

static class Program
{
    private const string FixtureHost = "titanyung-fixture.test";
    private const string FixtureUrl = $"https://{FixtureHost}/index.html";
    private const string SampleUrl = "https://castlabs.github.io/wv-vmp-lab/";
    private const string TvbUrl = "https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";

    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        var reportFile = Environment.GetEnvironmentVariable("TASK_WEBVIEW2_REPORT")
            ?? throw new InvalidOperationException("A report path is required.");
        var profile = Path.Combine(Path.GetTempPath(), $"task-webview2-{Guid.NewGuid():N}");
        using var host = new Form { Text = "Task Desktop WebView2 validation", Width = 960, Height = 640 };
        using var view = new WebView2 { Dock = DockStyle.Fill };
        host.Controls.Add(view);

        host.Shown += async (_, _) =>
        {
            string? runtimeVersion = null;
            try
            {
                var environment = await CoreWebView2Environment.CreateAsync(userDataFolder: profile)
                    .WaitAsync(TimeSpan.FromSeconds(15));
                runtimeVersion = environment.BrowserVersionString;
                await view.EnsureCoreWebView2Async(environment).WaitAsync(TimeSpan.FromSeconds(15));
                var core = view.CoreWebView2;
                var popupRequests = 0;
                core.NewWindowRequested += (_, e) =>
                {
                    popupRequests++;
                    e.Handled = true;
                };
                core.SetVirtualHostNameToFolderMapping(FixtureHost, Path.Combine(AppContext.BaseDirectory, "fixture"),
                    CoreWebView2HostResourceAccessKind.Deny);

                var diagnostic = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
                core.WebMessageReceived += (_, e) =>
                {
                    if (e.Source != FixtureUrl) return;
                    using var message = JsonDocument.Parse(e.WebMessageAsJson);
                    diagnostic.TrySetResult(message.RootElement.Clone());
                };
                await Navigate(core, FixtureUrl);
                var browser = await diagnostic.Task.WaitAsync(TimeSpan.FromSeconds(12));
                var sample = await CheckPlayback(core, SampleUrl, isSample: true);
                var tvb = await CheckPlayback(core, TvbUrl, isSample: false);
                File.WriteAllText(reportFile, JsonSerializer.Serialize(new { runtimeVersion, browser, sample, tvb, popupRequests }));
            }
            catch (Exception e)
            {
                Environment.ExitCode = 1;
                File.WriteAllText(reportFile, JsonSerializer.Serialize(new
                {
                    runtimeVersion,
                    error = e.GetType().Name,
                    e.HResult,
                    e.Message
                }));
            }
            finally
            {
                host.Close();
            }
        };

        Application.Run(host);
    }

    private static async Task Navigate(CoreWebView2 core, string url)
    {
        var navigation = new TaskCompletionSource<CoreWebView2NavigationCompletedEventArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
        void Completed(object? sender, CoreWebView2NavigationCompletedEventArgs e) => navigation.TrySetResult(e);
        core.NavigationCompleted += Completed;
        try
        {
            core.Navigate(url);
            var result = await navigation.Task.WaitAsync(TimeSpan.FromSeconds(19));
            if (!result.IsSuccess)
                throw new InvalidOperationException($"Navigation failed: {result.WebErrorStatus} (HTTP {result.HttpStatusCode})");
        }
        finally
        {
            core.NavigationCompleted -= Completed;
        }
    }

    private static async Task<object> CheckPlayback(CoreWebView2 core, string url, bool isSample)
    {
        try
        {
            await Navigate(core, url);
            if (new Uri(core.Source).Host != new Uri(url).Host)
                return new { outcome = "unexpected-host" };

            if (isSample)
            {
                var loaded = false;
                for (var attempt = 0; attempt < 15 && !loaded; attempt++)
                {
                    loaded = await core.ExecuteScriptAsync(LoadProductionSample).WaitAsync(TimeSpan.FromSeconds(3)) == "true";
                    if (!loaded) await Task.Delay(500);
                }
                if (!loaded) return new { outcome = "sample-player-unavailable" };
            }

            var inspect = isSample ? InspectSample : InspectTvb;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(32));
            JsonElement evidence = default;
            while (!deadline.IsCancellationRequested)
            {
                await Task.Delay(900);
                using var probe = JsonDocument.Parse(await core.ExecuteScriptAsync(inspect).WaitAsync(TimeSpan.FromSeconds(4)));
                evidence = probe.RootElement.Clone();
                if (evidence.GetProperty("playback").GetBoolean()) return new { outcome = "playback", evidence };
                if (evidence.GetProperty("error").ValueKind == JsonValueKind.String) return new { outcome = "player-error", evidence };
            }
            return new { outcome = "playback-timeout", evidence };
        }
        catch (Exception e)
        {
            return new { outcome = "harness-error", error = e.GetType().Name, e.Message };
        }
    }

    private const string LoadProductionSample = """
        (() => {
          const backend = document.querySelector('#backendSelect');
          const asset = document.querySelector('#contentSelect');
          const load = document.querySelector('#loadContentBtn');
          const production = Array.from(backend?.options ?? []).find(option => option.text.trim() === 'Production');
          const clip = Array.from(asset?.options ?? []).find(option => option.text.trim() === 'Tears of Steel / H264');
          if (!production || !clip || !load || typeof window.shaka?.Player !== 'function') return false;
          backend.value = production.value;
          asset.value = clip.value;
          load.click();
          return true;
        })();
        """;

    private const string InspectSample = """
        (() => {
          const video = document.querySelector('#video');
          const log = document.querySelector('#logBox')?.textContent ?? '';
          const status = Array.from(log.matchAll(/<<\s+LICENSE\s*\|\s*(PLATFORM_[A-Z_]+)/g)).at(-1)?.[1] ?? null;
          const error = log.match(/Shaka Error ([A-Z0-9_]+\.[A-Z0-9_]+)/i)?.[1] ?? null;
          const frames = video?.getVideoPlaybackQuality?.().totalVideoFrames ?? 0;
          if (video?.readyState >= 2 && video.paused && !video.error) {
            video.muted = true;
            video.play().catch(() => {});
          }
          return {status, frames, licenseRequested: />>\s+LICENSE_REQUEST\b/.test(log),
            playback: Boolean(video?.currentTime >= 2 && frames > 0), error};
        })();
        """;

    private const string InspectTvb = """
        (() => {
          const videos = Array.from(document.querySelectorAll('video'));
          const visible = videos.filter(video => video.getBoundingClientRect().width >= 200);
          const status = document.body?.innerText ?? '';
          const error = status.match(/\b(?:DRM_NOT_SUPPORTED|GEO_BLOCKED|GEO_RESTRICTED|OUT_OF_SERVICE_AREA|LOCATION_RESTRICTED)\b/)?.[0] ?? null;
          const jadePage = location.pathname.startsWith('/tc/live/81/');
          const playback = jadePage && visible.some(video => video.mediaKeys &&
            video.getVideoPlaybackQuality?.().totalVideoFrames > 150 && !video.paused);
          return {playback, error, playerVisible: visible.length > 0,
            regionMessage: /只限(?:於)?香港地區|只可在香港(?:境內)?收看|所在地區(?:暫)?不(?:支援|提供)|only available in Hong Kong|not available in the region you are currently located/i.test(status),
            jadePage,
            mediaError: visible.find(video => video.error)?.error.code ?? null};
        })();
        """;
}
