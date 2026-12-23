using System.Net;
using System.Net.Sockets;
using System.Net.Http;
using System.Text;

namespace Titanyung.WebView2Preview;

// WebView2 has no per-tab proxy API. Only the workbench view uses this local
// CONNECT endpoint. Its peer is fixed, and WebView2 still validates the site's TLS.
internal sealed class WorkbenchRelay : IDisposable
{
    private const string Authority = "task.titanyung.top:443";
    private static readonly IPAddress Bwh = IPAddress.Parse("45.78.70.23");
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _slots = new(32);
    private readonly int? _fixturePort;
    internal const int FlClashPort = 7890;
    private static readonly byte[] ConnectRequest =
        "CONNECT workbench-bwh.invalid:443 HTTP/1.1\r\nHost: workbench-bwh.invalid:443\r\n\r\n"u8.ToArray();
    private readonly SemaphoreSlim _select = new(1);
    private long _checkedUntil;
    private int _port;
    private int _connections;

    public WorkbenchRelay(int? fixturePort)
    {
        _fixturePort = fixturePort;
        _listener.Start(16);
        _ = AcceptAsync(_stop.Token);
    }

    public string Arguments =>
        $"--proxy-server=http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port} --proxy-bypass-list=<-loopback> --disable-quic";
    public int Connections => Volatile.Read(ref _connections);
    public int Port => Volatile.Read(ref _port);

    private async Task AcceptAsync(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                var client = await _listener.AcceptTcpClientAsync(stop).ConfigureAwait(false);
                if (_slots.Wait(0))
                    _ = ServeAsync(client, stop);
                else
                    client.Dispose();
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                if (!stop.IsCancellationRequested)
                    await Task.Delay(100).ConfigureAwait(false);
            }
        }
    }

    private async Task ServeAsync(TcpClient browser, CancellationToken stop)
    {
        using var connection = CancellationTokenSource.CreateLinkedTokenSource(stop);
        using (browser)
        try
        {
            connection.CancelAfter(TimeSpan.FromSeconds(20));
            var token = connection.Token;
            var local = browser.GetStream();
            var header = new byte[8192];
            var length = 0;
            int headerEnd;
            while (true)
            {
                var count = await local.ReadAsync(header.AsMemory(length), token).ConfigureAwait(false);
                if (count == 0) return;
                length += count;
                headerEnd = header.AsSpan(0, length).IndexOf("\r\n\r\n"u8);
                if (headerEnd >= 0) break;
                if (length == header.Length) return;
            }

            var firstLine = Encoding.ASCII.GetString(header, 0, header.AsSpan(0, length).IndexOf("\r\n"u8));
            var authority = _fixturePort is { } fixture ? $"127.0.0.1:{fixture}" : Authority;
            if (firstLine != $"CONNECT {authority} HTTP/1.1" && firstLine != $"CONNECT {authority} HTTP/1.0")
            {
                await local.WriteAsync("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), token);
                return;
            }

            // No HTTP request body, cookies or credentials are interpreted by the tunnel.
            using var upstream = await ConnectAsync(token).ConfigureAwait(false);
            if (upstream is null)
            {
                await local.WriteAsync("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"u8.ToArray(), token);
                return;
            }
            await local.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), token).ConfigureAwait(false);
            // Preserve any TLS data that arrived in the same read as CONNECT.
            if (length > headerEnd + 4)
                await upstream.WriteAsync(header.AsMemory(headerEnd + 4, length - headerEnd - 4), token).ConfigureAwait(false);
            connection.CancelAfter(Timeout.InfiniteTimeSpan);
            Interlocked.Increment(ref _connections);
            var send = local.CopyToAsync(upstream, token);
            var receive = upstream.CopyToAsync(local, token);
            await Task.WhenAny(send, receive).ConfigureAwait(false);
            connection.Cancel();
            await Task.WhenAll(send, receive).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
        finally { _slots.Release(); }
    }

    public void Recheck() => Interlocked.Exchange(ref _checkedUntil, 0);

    // Only use the local HTTP proxy, never a network or PAC-selected remote proxy.
    private int LocalProxyPort()
    {
        try
        {
            var proxy = HttpClient.DefaultProxy.GetProxy(new Uri("https://task.titanyung.top/"));
            if (proxy is { Scheme: "http", Host: "localhost" or "127.0.0.1", Port: > 0 and not (29763 or 443) }
                && proxy.Port != ((IPEndPoint)_listener.LocalEndpoint).Port)
                return proxy.Port;
        }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or WebException) { }
        return FlClashPort;
    }

    // Both the HTTPS probe and WebView2 use precisely the same route. Only the
    // local CONNECT request uses the alias. The TLS name remains task.titanyung.top.
    private static async Task<NetworkStream> DialAsync(int port, bool fixture, CancellationToken token)
    {
        var mixed = !fixture && port is not (29763 or 443);
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(mixed || fixture ? IPAddress.Loopback : Bwh, port, token).ConfigureAwait(false);
            var stream = new NetworkStream(socket, ownsSocket: true);
            if (!mixed) return stream;

            await stream.WriteAsync(ConnectRequest, token).ConfigureAwait(false);
            var header = new byte[8192];
            var length = 0;
            while (length < header.Length)
            {
                var read = await stream.ReadAsync(header.AsMemory(length), token).ConfigureAwait(false);
                if (read == 0) break;
                length += read;
                if (header.AsSpan(0, length).IndexOf("\r\n\r\n"u8) < 0) continue;
                var status = Encoding.ASCII.GetString(header, 0, header.AsSpan(0, length).IndexOf("\r\n"u8));
                if (status.Split(' ', 3) is ["HTTP/1.1" or "HTTP/1.0", "200", ..]) return stream;
                break;
            }
            throw new IOException("The local workbench CONNECT request failed.");
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    // A local TUN adapter can accept TCP even when the upstream is unreachable.
    // Check the real origin with normal TLS validation, without any user cookies.
    internal static async Task<bool> CheckAsync(int port, CancellationToken token)
    {
        using var client = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false, UseCookies = false, AllowAutoRedirect = false,
            ConnectCallback = async (_, ct) => await DialAsync(port, false, ct).ConfigureAwait(false)
        }) { Timeout = TimeSpan.FromSeconds(5) };
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Head, "https://task.titanyung.top/");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token)
                .ConfigureAwait(false);
            return response.StatusCode == HttpStatusCode.OK &&
                response.Content.Headers.ContentType?.MediaType == "text/html";
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException)
        {
            token.ThrowIfCancellationRequested();
            return false;
        }
    }

    internal async Task<int> SelectPortAsync(CancellationToken token)
    {
        if (_fixturePort is { } fixture) return fixture;
        await _select.WaitAsync(token).ConfigureAwait(false);
        try
        {
            if (Environment.TickCount64 < Interlocked.Read(ref _checkedUntil)) return Port;
            // The desktop rule pins only this alias to the user's BWH -> DMIT hop.
            var localPort = LocalProxyPort();
            var selected = 0;
            if (await CheckAsync(localPort, token).ConfigureAwait(false))
                selected = localPort;
            else if (localPort != FlClashPort && await CheckAsync(FlClashPort, token).ConfigureAwait(false))
                selected = FlClashPort;
            else
            {
                var results = await Task.WhenAll(CheckAsync(29763, token), CheckAsync(443, token)).ConfigureAwait(false);
                selected = results[0] ? 29763 : results[1] ? 443 : 0;
            }
            Volatile.Write(ref _port, selected);
            Interlocked.Exchange(ref _checkedUntil, Environment.TickCount64 + (selected == 0 ? 2000 : 30000));
            return selected;
        }
        finally { _select.Release(); }
    }

    private async Task<NetworkStream?> ConnectAsync(CancellationToken token)
    {
        var port = await SelectPortAsync(token).ConfigureAwait(false);
        if (port == 0) return null;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            return await DialAsync(port, _fixturePort.HasValue, timeout.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or IOException or OperationCanceledException)
        {
            Recheck();
            token.ThrowIfCancellationRequested();
            return null;
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _stop.Dispose();
    }
}
