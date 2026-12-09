using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

static class Program
{
    private const string FixtureHost = "titanyung-fixture.test";
    private const string FixtureUrl = $"https://{FixtureHost}/index.html";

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
                core.SetVirtualHostNameToFolderMapping(FixtureHost, Path.Combine(AppContext.BaseDirectory, "fixture"),
                    CoreWebView2HostResourceAccessKind.Deny);

                var diagnostic = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
                core.WebMessageReceived += (_, e) =>
                {
                    if (e.Source != FixtureUrl) return;
                    using var message = JsonDocument.Parse(e.WebMessageAsJson);
                    diagnostic.TrySetResult(message.RootElement.Clone());
                };
                core.NavigationCompleted += (_, e) =>
                {
                    if (!e.IsSuccess)
                        diagnostic.TrySetException(new InvalidOperationException($"Navigation failed: {e.WebErrorStatus}"));
                };
                core.Navigate(FixtureUrl);
                var browser = await diagnostic.Task.WaitAsync(TimeSpan.FromSeconds(25));
                File.WriteAllText(reportFile, JsonSerializer.Serialize(new { runtimeVersion, browser }));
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
}
