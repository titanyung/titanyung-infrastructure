using System.Drawing;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace Titanyung.TvbClientDiagnostics;

internal static class Program
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true };
    private const string Jade = "https://www.mytvsuper.com/tc/live/81/%E7%BF%A1%E7%BF%A0%E5%8F%B0/";

    [STAThread]
    private static int Main()
    {
        ApplicationConfiguration.Initialize();
        var output = Environment.GetEnvironmentVariable("TASK_TVB_CLIENT_REPORT");
        if (!string.IsNullOrEmpty(output) && !Path.IsPathFullyQualified(output))
            return 2;

        using var window = new DiagnosticWindow(output);
        Application.Run(window);
        return window.ExitCode;
    }

    private sealed class DiagnosticWindow : Form
    {
        private readonly string? _output;
        private readonly string _temporary = Path.Combine(Path.GetTempPath(), "task-tvb-diagnostics-" + Guid.NewGuid().ToString("N"));
        private readonly CancellationTokenSource _closing = new();
        private readonly Label _status = new() { Dock = DockStyle.Top, Height = 48, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(16, 0, 16, 0) };
        private readonly Panel _browserArea = new() { Dock = DockStyle.Fill, Enabled = false };
        private readonly TextBox _report = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Dock = DockStyle.Fill };
        private readonly Button _copy = new() { Text = "复制报告", AutoSize = true, Dock = DockStyle.Bottom };

        public DiagnosticWindow(string? output)
        {
            _output = output;
            Text = "TVB 播放诊断";
            ClientSize = new Size(960, 620);
            MinimumSize = new Size(650, 360);
            StartPosition = FormStartPosition.CenterScreen;
            _status.Text = "正在检查翡翠台，请稍候…";
            _copy.Click += (_, _) =>
            {
                try { Clipboard.SetText(_report.Text); _status.Text = "报告已复制。"; }
                catch (System.Runtime.InteropServices.ExternalException) { _status.Text = "剪贴板正忙，可在报告中选中文字并复制。"; }
            };
            Controls.Add(_browserArea);
            Controls.Add(_status);
            Shown += (_, _) => _ = RunAsync();
            FormClosing += (_, _) => _closing.Cancel();
        }

        internal int ExitCode { get; private set; }

        private async Task RunAsync()
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closing.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(55));
            var cancellation = deadline.Token;
            string report;
            try
            {
                var userData = Path.Combine(_temporary, "WebView2");
                Environment.SetEnvironmentVariable("WEBVIEW2_USER_DATA_FOLDER", userData, EnvironmentVariableTarget.Process);
                var options = new CoreWebView2EnvironmentOptions
                {
                    ReleaseChannels = CoreWebView2ReleaseChannels.Beta,
                    ExclusiveUserDataFolderAccess = true
                };
                var availableRuntime = CoreWebView2Environment.GetAvailableBrowserVersionString(null, options);
                var environment = await CoreWebView2Environment.CreateAsync(null, userData, options)
                    .WaitAsync(cancellation);
                if (!string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(environment.UserDataFolder)),
                    Path.GetFullPath(userData), StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("The runtime did not select the isolated diagnostic data folder.");
                var inPrivate = Environment.GetEnvironmentVariable("TASK_TVB_LAB_INPRIVATE") == "1";
                var basic = await CheckProfileAsync(environment, inPrivate, cancellation);
                report = JsonSerializer.Serialize(new
                {
                    reportVersion = 2,
                    runtimeVersion = environment.BrowserVersionString,
                    availableRuntime,
                    cases = new[] { basic }
                }, Json);
            }
            catch (Exception error)
            {
                ExitCode = 1;
                report = JsonSerializer.Serialize(new { reportVersion = 2, error = SafeError(error) }, Json);
            }

            if (IsDisposed || _closing.IsCancellationRequested)
                return;
            _browserArea.Dispose();
            if (!string.IsNullOrEmpty(_output))
            {
                try { File.WriteAllText(_output, report); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { ExitCode = 2; }
                Close();
                return;
            }
            _status.Text = "检查结束，可复制报告。报告只包含诊断状态。";
            _report.Text = report;
            Controls.Add(_report);
            Controls.Add(_copy);
            _report.SendToBack();
        }

        private async Task<ProfileResult> CheckProfileAsync(CoreWebView2Environment environment, bool inPrivate, CancellationToken cancellation)
        {
            var result = new ProfileResult();
            try
            {
                using var view = CreateBrowser();
                var core = await InitializeBrowserAsync(view, environment, "TVB-Diagnostic-Basic", inPrivate, cancellation);
                result.IsInPrivate = core.Profile.IsInPrivateModeEnabled;
                result.EffectiveLevel = core.Profile.PreferredTrackingPreventionLevel.ToString();
                var trace = new GoogleTrace();
                result.InstrumentationReady = await trace.StartAsync(core, cancellation);

                core.NavigationStarting += (_, args) =>
                {
                    if (RouteClass(args.Uri) is { } route && result.Navigation.Count < 20)
                        result.Navigation.Add(new NavigationResult(route, args.IsRedirected));
                };
                var start = Environment.TickCount64;
                trace.BeginNavigation();
                core.Navigate(Jade);
                var provider = await InspectAsync(core, IsProvider, ProviderScript, start, 22000, cancellation);
                result.Provider = provider.Evidence;
                result.ProviderObservedMs = provider.ObservedMs;
                result.ProviderTrackerMessageSeen = provider.FirstTrackerMessageMs.HasValue;
                result.ProviderFirstTrackerMessageMs = provider.FirstTrackerMessageMs;
                result.ProviderMp020005Seen = provider.Mp020005Seen;
                result.ProviderGptApiReadySeen = provider.FirstGptApiReadyMs.HasValue;
                result.ProviderFirstGptApiReadyMs = provider.FirstGptApiReadyMs;
                result.ProviderJadeGptGlobalSeen = provider.JadeGptGlobalSeen;
                result.ProviderJadeGptApiReadySeen = provider.JadeGptApiReadySeen;
                result.ProviderJadeVideoElementsMax = provider.JadeVideoElementsMax;
                result.ProviderJadeVideoPlayingSeen = provider.FirstJadeVideoPlayingMs.HasValue;
                result.ProviderFirstJadeVideoPlayingMs = provider.FirstJadeVideoPlayingMs;
                result.ProviderGpt = trace.Snapshot();
            }
            catch (Exception error) { result.Error = SafeError(error); }

            return result;
        }

        private WebView2 CreateBrowser()
        {
            var view = new WebView2 { Dock = DockStyle.Fill, DefaultBackgroundColor = Color.White };
            _browserArea.Controls.Add(view);
            return view;
        }

        private static async Task<CoreWebView2> InitializeBrowserAsync(WebView2 view, CoreWebView2Environment environment,
            string profile, bool inPrivate, CancellationToken cancellation)
        {
            var options = environment.CreateCoreWebView2ControllerOptions();
            options.ProfileName = profile;
            options.IsInPrivateModeEnabled = inPrivate;
            await view.EnsureCoreWebView2Async(environment, options).WaitAsync(cancellation);
            var core = view.CoreWebView2;
            core.Profile.PreferredTrackingPreventionLevel = CoreWebView2TrackingPreventionLevel.Basic;
            core.IsMuted = true;
            core.Settings.IsWebMessageEnabled = false;
            core.Settings.AreHostObjectsAllowed = false;
            core.NewWindowRequested += (_, args) => args.Handled = true;
            core.BasicAuthenticationRequested += (_, args) => args.Cancel = true;
            core.PermissionRequested += (_, args) => args.Handled = true;
            core.DownloadStarting += (_, args) => args.Cancel = true;
            core.LaunchingExternalUriScheme += (_, args) => args.Cancel = true;
            return core;
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (!disposing)
                return;
            _closing.Dispose();
            for (var attempt = 0; attempt < 4; attempt++)
            {
                try { if (Directory.Exists(_temporary)) Directory.Delete(_temporary, recursive: true); return; }
                catch (IOException) { Thread.Sleep(100); }
                catch (UnauthorizedAccessException) { Thread.Sleep(100); }
            }
        }
    }

    private static async Task<PageObservation> InspectAsync(CoreWebView2 core, Func<string, bool> expectedOrigin, string script,
        long started, int durationMs, CancellationToken cancellation)
    {
        var finish = started + durationMs;
        JsonElement? evidence = null;
        long? firstTrackerMessageMs = null;
        long? firstGptApiReadyMs = null;
        long? firstJadeVideoPlayingMs = null;
        var jadeGptGlobalSeen = false;
        var jadeGptApiReadySeen = false;
        var jadeVideoElementsMax = 0;
        var mp020005Seen = false;
        do
        {
            cancellation.ThrowIfCancellationRequested();
            if (expectedOrigin(core.Source))
            {
                try
                {
                    var response = await core.ExecuteScriptAsync(script).WaitAsync(TimeSpan.FromSeconds(2), cancellation);
                    using var parsed = JsonDocument.Parse(response);
                    if (parsed.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        evidence = parsed.RootElement.Clone();
                        var elapsed = Environment.TickCount64 - started;
                        if (IsTrue(evidence.Value, "trackerMessage"))
                            firstTrackerMessageMs ??= elapsed;
                        if (IsTrue(evidence.Value, "gptApiReady"))
                            firstGptApiReadyMs ??= elapsed;
                        if (IsTrue(evidence.Value, "onJade"))
                        {
                            jadeGptGlobalSeen |= IsTrue(evidence.Value, "gptGlobal");
                            jadeGptApiReadySeen |= IsTrue(evidence.Value, "gptApiReady");
                            if (evidence.Value.TryGetProperty("videoElements", out var videos) && videos.TryGetInt32(out var count))
                                jadeVideoElementsMax = Math.Max(jadeVideoElementsMax, count);
                            if (IsTrue(evidence.Value, "playing"))
                                firstJadeVideoPlayingMs ??= elapsed;
                        }
                        mp020005Seen |= IsTrue(evidence.Value, "mp020005");

                    }
                }
                catch (Exception error) when (error is not OperationCanceledException) { }
            }
            await Task.Delay(350, cancellation);
        } while (Environment.TickCount64 < finish);
        return new PageObservation(evidence, Environment.TickCount64 - started, firstTrackerMessageMs,
            firstGptApiReadyMs, firstJadeVideoPlayingMs, jadeGptGlobalSeen, jadeGptApiReadySeen, jadeVideoElementsMax, mp020005Seen);
    }

    private static bool IsTrue(JsonElement value, string key) =>
        value.TryGetProperty(key, out var field) && field.ValueKind == JsonValueKind.True;

    internal static string SafeError(Exception error) => error is OperationCanceledException or TimeoutException ? "Timeout" : error.GetType().Name;

    private static bool IsProvider(string? address) => Uri.TryCreate(address, UriKind.Absolute, out var uri) &&
        uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort && uri.UserInfo.Length == 0 &&
        uri.Host is "mytvsuper.com" or "www.mytvsuper.com";

    private static string? RouteClass(string? address)
    {
        if (!IsProvider(address))
            return null;
        var parts = new Uri(address!).AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
            return "mytvsuper-root";
        var locale = parts[0] is "tc" or "sc" or "en" ? parts[0] : null;
        var segment = parts.ElementAtOrDefault(locale is null ? 0 : 1);
        var channel = parts.ElementAtOrDefault(locale is null ? 1 : 2);
        return segment switch
        {
            "live" when channel == "81" => "jade-live",
            "live" => "other-live",
            "home" => "home",
            "login" or "signin" or "register" or "account" => "account",
            "geo" or "geoblock" or "region" or "not-available" => "region",
            "error" or "404" or "unavailable" or "maintenance" => "site-error",
            _ => "other-provider-route"
        };
    }

    private sealed record NavigationResult(string Route, bool Redirected);
    private sealed record PageObservation(JsonElement? Evidence, long ObservedMs, long? FirstTrackerMessageMs,
        long? FirstGptApiReadyMs, long? FirstJadeVideoPlayingMs, bool JadeGptGlobalSeen, bool JadeGptApiReadySeen,
        int JadeVideoElementsMax, bool Mp020005Seen);

    private sealed class ProfileResult
    {
        public string Level { get; } = "Basic";
        public bool IsInPrivate { get; set; }
        public string? EffectiveLevel { get; set; }
        public bool InstrumentationReady { get; set; }
        public List<NavigationResult> Navigation { get; } = [];
        public JsonElement? Provider { get; set; }
        public long ProviderObservedMs { get; set; }
        public bool ProviderTrackerMessageSeen { get; set; }
        public long? ProviderFirstTrackerMessageMs { get; set; }
        public bool ProviderMp020005Seen { get; set; }
        public bool ProviderGptApiReadySeen { get; set; }
        public long? ProviderFirstGptApiReadyMs { get; set; }
        public bool ProviderJadeGptGlobalSeen { get; set; }
        public bool ProviderJadeGptApiReadySeen { get; set; }
        public int ProviderJadeVideoElementsMax { get; set; }
        public bool ProviderJadeVideoPlayingSeen { get; set; }
        public long? ProviderFirstJadeVideoPlayingMs { get; set; }
        public GoogleTraceSnapshot? ProviderGpt { get; set; }
        public string? Error { get; set; }
    }

    private const string ProviderScript = """
        (() => {
          if (location.protocol !== 'https:' || !['www.mytvsuper.com', 'mytvsuper.com'].includes(location.hostname)) return null;
          const text = document.body?.innerText ?? '';
          const videos = [...document.querySelectorAll('video')];
          const onJade = /^\/(?:tc|sc|en)\/live\/81(?:\/|$)/i.test(location.pathname);
          const playing = onJade && videos.some(video => !video.paused && video.currentTime > 2 &&
            video.readyState >= 2 && video.videoWidth > 0);
          const trackerMessage = /BLOCKS_TRACKERS-googletag/i.test(text);
          return {
            onJade,
            ready: document.readyState === 'complete',
            videoElements: videos.length,
            playing,
            trackerMessage,
            mp020005: /MP02-0005/i.test(text),
            drmUnsupported: /\bDRM_NOT_SUPPORTED\b/.test(text),
            geoMessage: /地區限制|地区限制|僅限香港|仅限香港|not available in (?:your|this) (?:location|region|country)/i.test(text),
            genericError: /未能播放|無法播放|无法播放|發生錯誤|发生错误|something went wrong|unable to play|page is not available at the moment/i.test(text),
            metaCsp: Boolean(document.querySelector('meta[http-equiv="Content-Security-Policy" i]')),
            gptGlobal: typeof window.googletag === 'object',
            gptApiReady: window.googletag?.apiReady === true
          };
        })()
        """;

}
