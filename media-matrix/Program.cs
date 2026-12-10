using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        var address = Environment.GetEnvironmentVariable("TASK_MEDIA_PROBE_URL");
        var output = Environment.GetEnvironmentVariable("TASK_MEDIA_PROBE_OUTPUT");
        if (string.IsNullOrEmpty(output) || !Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
            uri.Scheme != "http" || uri.Host != "127.0.0.1" || uri.PathAndQuery != "/probe.html" ||
            uri.UserInfo.Length != 0 || uri.Fragment.Length != 0)
        {
            Environment.ExitCode = 1;
            return;
        }

        ApplicationConfiguration.Initialize();
        using var window = new Form { Width = 900, Height = 640, Text = "WebView2 media test" };
        using var view = new WebView2 { Dock = DockStyle.Fill };
        window.Controls.Add(view);
        window.Shown += async (_, _) =>
        {
            string? version = null;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
            try
            {
                var profile = Path.Combine(Path.GetTempPath(), "tvb-media-matrix-" + Guid.NewGuid().ToString("N"));
                var options = new CoreWebView2EnvironmentOptions { ReleaseChannels = CoreWebView2ReleaseChannels.Stable };
                var runtime = await CoreWebView2Environment.CreateAsync(null, profile, options).WaitAsync(timeout.Token);
                version = runtime.BrowserVersionString;
                var controller = runtime.CreateCoreWebView2ControllerOptions();
                controller.ProfileName = "MyTvSuper";
                await view.EnsureCoreWebView2Async(runtime, controller).WaitAsync(timeout.Token);
                var core = view.CoreWebView2;
                core.Profile.PreferredTrackingPreventionLevel = CoreWebView2TrackingPreventionLevel.Basic;
                core.Settings.IsWebMessageEnabled = false;
                core.Settings.AreHostObjectsAllowed = false;
                core.Navigate(uri.AbsoluteUri);
                while (true)
                {
                    await Task.Delay(250, timeout.Token);
                    var result = await core.ExecuteScriptAsync("window.mediaResult ?? null").WaitAsync(timeout.Token);
                    if (result == "null")
                        continue;
                    using var json = JsonDocument.Parse(result);
                    File.WriteAllText(output, JsonSerializer.Serialize(new { runtimeVersion = version, report = json.RootElement }));
                    break;
                }
            }
            catch (Exception error)
            {
                File.WriteAllText(output, JsonSerializer.Serialize(new { runtimeVersion = version, error = error.GetType().Name }));
                Environment.ExitCode = 2;
            }
            finally
            {
                window.Close();
            }
        };
        Application.Run(window);
    }
}
