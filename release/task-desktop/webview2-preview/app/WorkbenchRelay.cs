using System.Net;
using System.Net.Sockets;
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
    private int _port = 29763;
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
            connection.CancelAfter(TimeSpan.FromSeconds(12));
            var token = connection.Token;
            var local = browser.GetStream();
            var header = new byte[8192];
            var length = 0;
            while (true)
            {
                var count = await local.ReadAsync(header.AsMemory(length), token).ConfigureAwait(false);
                if (count == 0) return;
                length += count;
                if (header.AsSpan(0, length).IndexOf("\r\n\r\n"u8) >= 0) break;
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
            using var hop = await ConnectAsync(token).ConfigureAwait(false);
            var upstream = hop.GetStream();
            await local.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), token).ConfigureAwait(false);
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

    private async Task<TcpClient> ConnectAsync(CancellationToken token)
    {
        var primary = Port;
        int[] ports = _fixturePort is { } fixture ? [fixture] : [primary, primary == 443 ? 29763 : 443];
        foreach (var port in ports)
        {
            var socket = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(4));
                await socket.ConnectAsync(_fixturePort.HasValue ? IPAddress.Loopback : Bwh, port, timeout.Token)
                    .ConfigureAwait(false);
                Volatile.Write(ref _port, port);
                return socket;
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                socket.Dispose();
                token.ThrowIfCancellationRequested();
            }
        }
        throw new IOException("No reachable workbench relay.");
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _stop.Dispose();
    }
}
