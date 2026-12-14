using System.Text.Json;

namespace Titanyung.WebView2Preview;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();

        if (args is ["--smoke-test"])
        {
            var reportPath = Environment.GetEnvironmentVariable("TASK_WEBVIEW2_SMOKE_REPORT");
            if (string.IsNullOrWhiteSpace(reportPath) || !Path.IsPathFullyQualified(reportPath))
                return 2;

            var report = new SmokeReport();
            try
            {
                using var smoke = new SmokeTest(report);
                using var session = new BrowserSession(smoke);
                session.OpenWindow();
                Application.Run(session);
            }
            catch (Exception exception)
            {
                report.Error = SmokeReport.ErrorName(exception);
            }

            try
            {
                File.WriteAllText(reportPath, JsonSerializer.Serialize(report,
                    new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true }));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return 2;
            }

            return report.Passed ? 0 : 1;
        }

        if (args.Length != 0)
            return 2;

        using var normalSession = new BrowserSession();
        normalSession.OpenWindow();
        Application.Run(normalSession);
        return 0;
    }
}
