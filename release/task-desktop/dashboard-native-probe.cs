using System.Reflection;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;

namespace Titanyung.WebView2Preview;

internal static class Program
{
    private const BindingFlags PrivateInstance = BindingFlags.NonPublic | BindingFlags.Instance;
    private const string Workbench = "https://task.titanyung.top/";
    private const string Dashboard = "https://nav.titanyung.top/";
    private const string DashboardLink = """
        [...document.querySelectorAll('a[href]')].find(a => {
          try { return new URL(a.href).origin === 'https://nav.titanyung.top'; }
          catch { return false; }
        })
        """;

    [STAThread]
    private static int Main()
    {
        ApplicationConfiguration.Initialize();
        var reportPath = Environment.GetEnvironmentVariable("TASK_DASHBOARD_NATIVE_REPORT");
        if (string.IsNullOrWhiteSpace(reportPath) || !Path.IsPathFullyQualified(reportPath))
            return 2;

        var report = new DashboardReport();
        void Save()
        {
            var staging = reportPath + ".pending";
            File.WriteAllText(staging, JsonSerializer.Serialize(report,
                new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true }));
            File.Move(staging, reportPath, overwrite: true);
        }

        Save();
        var constructor = typeof(PreviewWindow).GetConstructor(PrivateInstance, null,
            [typeof(PreviewWindow), typeof(SmokeTest), typeof(string)], null)!;
        using var window = (PreviewWindow)constructor.Invoke([null, null, "Dashboard native test"]);
        window.Shown += async (_, _) =>
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(55));
            try { await InspectAsync(window, report, Save, timeout.Token); }
            catch (Exception exception)
            {
                report.Error = exception is OperationCanceledException ? "timeout" : exception.GetType().Name;
            }
            finally
            {
                Save();
                Environment.Exit(0);
            }
        };
        Application.Run(window);
        return 1;
    }

    private static async Task InspectAsync(PreviewWindow window, DashboardReport report, Action checkpoint, CancellationToken token)
    {
        report.Stage = "create-browser-environment";
        checkpoint();
        var profile = Path.Combine(Path.GetTempPath(), "preview-dashboard-probe-" + Guid.NewGuid());
        var options = new CoreWebView2EnvironmentOptions { ReleaseChannels = CoreWebView2ReleaseChannels.Stable };
        var environment = await CoreWebView2Environment.CreateAsync(null, profile, options).WaitAsync(token);
        report.RuntimeVersion = environment.BrowserVersionString;
        report.Stage = "initialize-browser-control";
        checkpoint();
        var initialize = typeof(PreviewWindow).GetMethod("InitializeBrowserAsync", PrivateInstance)!;
        var core = await ((Task<CoreWebView2>)initialize.Invoke(window, [environment])!).WaitAsync(token);

        report.Stage = "workbench-http-preflight";
        checkpoint();
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(4) };
        var workbenchHasLink = false;
        try
        {
            using var response = await http.GetAsync(Workbench, HttpCompletionOption.ResponseHeadersRead, token);
            report.WorkbenchHttpStatus = (int)response.StatusCode;
            report.WorkbenchRequiredAuthentication = report.WorkbenchHttpStatus == 401;
            if (response.IsSuccessStatusCode)
            {
                report.Stage = "locate-workbench-link";
                checkpoint();
                core.Navigate(Workbench);
                using var locate = CancellationTokenSource.CreateLinkedTokenSource(token);
                locate.CancelAfter(TimeSpan.FromSeconds(5));
                try { workbenchHasLink = await WaitForLinkAsync(core, true, locate.Token); }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
                report.WorkbenchRequiredAuthentication = Application.OpenForms.OfType<AuthenticationDialog>().Any();
            }
        }
        catch (HttpRequestException) { report.WorkbenchNavigationStatus = "http-preflight-failed"; }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            report.WorkbenchNavigationStatus = "http-preflight-timeout";
        }

        report.AnchorSource = workbenchHasLink ? "actual-workbench" : "synthetic-anchor";
        if (!workbenchHasLink)
        {
            report.Stage = "load-fallback-anchor";
            checkpoint();
            foreach (var dialog in Application.OpenForms.OfType<AuthenticationDialog>().ToArray())
                dialog.Close();

            core.NavigateToString("""
                <!doctype html><meta charset="utf-8"><title>Public dashboard link fixture</title>
                <a href="https://nav.titanyung.top/" target="_blank" rel="noopener">Dashboard</a>
                """);
            await WaitForLinkAsync(core, false, token);
        }
        var sourceBeforeClick = core.Source;

        report.Stage = "activate-dashboard-link";
        checkpoint();
        var activation = """
            (() => {
              const a = LINK;
              if (!a) return 'missing';
              const target = a.target === '_blank' ? 'new-window' : 'other-target';
              a.click();
              return target;
            })()
            """.Replace("LINK", DashboardLink.Trim().ReplaceLineEndings(" "));
        var activationRequest = JsonSerializer.Serialize(new { expression = activation, returnByValue = true, userGesture = true });
        using (var activationResult = JsonDocument.Parse(await core.CallDevToolsProtocolMethodAsync(
            "Runtime.evaluate", activationRequest).WaitAsync(token)))
        {
            if (activationResult.RootElement.TryGetProperty("result", out var result) &&
                result.TryGetProperty("value", out var value))
                report.LinkTarget = value.GetString();
        }

        report.Stage = "await-native-dashboard";
        checkpoint();
        CoreWebView2? dashboard = null;
        for (var attempt = 0; attempt < 80 && dashboard is null; attempt++)
        {
            var popup = window.LastOpenedWindow;
            if (popup?.CurrentCore is { } child && SameOrigin(child.Source, Dashboard))
            {
                dashboard = child;
                report.SeparateNativeWindow = popup.Handle != window.Handle && child != core;
            }
            else if (SameOrigin(core.Source, Dashboard))
            {
                dashboard = core;
            }
            if (dashboard is null)
                await Task.Delay(200, token);
        }

        report.WorkbenchPreserved = sourceBeforeClick == core.Source;
        if (dashboard is null)
        {
            report.Error = "dashboard-origin-not-reached";
            return;
        }

        report.Stage = "observe-dashboard-render";
        checkpoint();
        dashboard.NavigationCompleted += (_, args) =>
        {
            report.DashboardHttpStatus = args.HttpStatusCode;
            report.DashboardNavigationStatus = args.WebErrorStatus.ToString();
        };
        dashboard.WebResourceResponseReceived += async (_, args) =>
        {
            try
            {
                if (!Uri.TryCreate(args.Request.Uri, UriKind.Absolute, out var uri) ||
                    !SameOrigin(args.Request.Uri, Dashboard) || !uri.AbsolutePath.StartsWith("/api/", StringComparison.Ordinal))
                    return;
                var path = uri.AbsolutePath;
                var category = path.Contains("group", StringComparison.OrdinalIgnoreCase) ? "group" :
                    path.Contains("visit", StringComparison.OrdinalIgnoreCase) ||
                    path.Contains("config", StringComparison.OrdinalIgnoreCase) ? "visitor-configuration" : null;
                if (category is null)
                    return;

                var row = new ApiOutcome { HttpStatus = args.Response.StatusCode };
                report.Api[category] = row;
                using var stream = await args.Response.GetContentAsync().WaitAsync(token);
                if (stream is null)
                    return;
                var bytes = new byte[262145];
                var used = 0;
                while (used < bytes.Length)
                {
                    var count = await stream.ReadAsync(bytes.AsMemory(used), token);
                    if (count == 0)
                        break;
                    used += count;
                }
                if (used == bytes.Length)
                    return;

                using var document = JsonDocument.Parse(bytes.AsMemory(0, used));
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    return;
                if (root.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.Number &&
                    code.TryGetInt32(out var businessCode))
                    row.ResultCode = businessCode;
                ReadVisitMode(root, report);
                if (root.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Object)
                    ReadVisitMode(data, report);
            }
            catch (Exception exception) when (exception is JsonException or IOException or OperationCanceledException or InvalidOperationException) { }
        };

        // Subscribe before reloading so the first live dashboard request is observable.
        dashboard.Reload();
        for (var attempt = 0; attempt < 22; attempt++)
        {
            using var document = JsonDocument.Parse(await dashboard.ExecuteScriptAsync("""
                (() => {
                  const title = document.title;
                  const page = document.body?.innerText ?? '';
                  return {
                    providerOrigin: location.hostname === 'nav.titanyung.top',
                    readyState: document.readyState,
                    titleKind: /小錢袋|小钱袋|TitanYung/i.test(title) ? 'configured' :
                      /Sun[- ]?Panel/i.test(title) ? 'sun-panel-default' : title ? 'other' : 'empty',
                    groupLabels: ['内网地址','其他工具','个人任务管理系统','需求池'].filter(x => page.includes(x)).length,
                    loginVisible: Boolean(document.querySelector('input[type=password]')),
                    systemStatus: /系统状态|系統狀態/.test(page),
                    blockedNotice: /禁止访问|拒绝访问|維護中|维护中|access denied|checking your browser/i.test(page)
                  };
                })()
                """).WaitAsync(token));
            if (document.RootElement.ValueKind == JsonValueKind.Object)
                report.Evidence = document.RootElement.Clone();
            if (report.Evidence is { } evidence && evidence.GetProperty("groupLabels").GetInt32() >= 2 &&
                report.Api.TryGetValue("group", out var group) && group.ResultCode == 0)
                break;
            await Task.Delay(650, token);
        }
        report.Stage = "complete";
    }

    private static async Task<bool> WaitForLinkAsync(CoreWebView2 core, bool checkWorkbench, CancellationToken token)
    {
        while (true)
        {
            token.ThrowIfCancellationRequested();
            if (checkWorkbench && Application.OpenForms.OfType<AuthenticationDialog>().Any())
                return false;
            if (!checkWorkbench || SameOrigin(core.Source, Workbench))
            {
                try
                {
                    if (await core.ExecuteScriptAsync($"Boolean({DashboardLink})")
                        .WaitAsync(TimeSpan.FromMilliseconds(700), token) == "true")
                        return true;
                }
                catch (TimeoutException) { }
            }
            await Task.Delay(200, token);
        }
    }

    private static bool SameOrigin(string? address, string origin) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri) &&
        uri.GetLeftPart(UriPartial.Authority).Equals(origin.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    private static void ReadVisitMode(JsonElement element, DashboardReport report)
    {
        foreach (var name in new[] { "visitMode", "visitorMode" })
        {
            if (!element.TryGetProperty(name, out var mode))
                continue;
            if (mode.ValueKind == JsonValueKind.Number && mode.TryGetInt32(out var number) && number is >= 0 and <= 99)
                report.VisitMode = number.ToString();
            else if (mode.ValueKind is JsonValueKind.True or JsonValueKind.False)
                report.VisitMode = mode.GetBoolean() ? "true" : "false";
            else if (mode.ValueKind == JsonValueKind.String && mode.GetString()?.ToLowerInvariant() is
                     "public" or "private" or "visitor" or "guest" or "anonymous" or "true" or "false" or "0" or "1" or "2")
                report.VisitMode = mode.GetString()?.ToLowerInvariant();
        }
    }

    private sealed class DashboardReport
    {
        public string Stage { get; set; } = "initialize";
        public string? RuntimeVersion { get; set; }
        public string? AnchorSource { get; set; }
        public string? LinkTarget { get; set; }
        public bool WorkbenchRequiredAuthentication { get; set; }
        public bool WorkbenchPreserved { get; set; }
        public bool SeparateNativeWindow { get; set; }
        public int? WorkbenchHttpStatus { get; set; }
        public string? WorkbenchNavigationStatus { get; set; }
        public int? DashboardHttpStatus { get; set; }
        public string? DashboardNavigationStatus { get; set; }
        public string? VisitMode { get; set; }
        public JsonElement? Evidence { get; set; }
        public string? Error { get; set; }
        public Dictionary<string, ApiOutcome> Api { get; } = [];
    }

    private sealed class ApiOutcome
    {
        public int HttpStatus { get; init; }
        public int? ResultCode { get; set; }
    }
}
