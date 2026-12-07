using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Kalkan.Tests.TestSupport;

/// <summary>
/// Çevrimiçi/çevrimdışı geçirilebilen sahte yerel clamd TCP sunucusu.
/// Çevrimdışıyken gelen bağlantıları anında RST ile kapatır; yeniden bağlanma testlerinde port çakışması yaratmaz.
/// </summary>
internal sealed class ToggleableClamdServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly byte[] _eicar = TestSamples.EicarBytes();
    private int _online;
    private int _connectionCount;

    public ToggleableClamdServer(bool initiallyOnline = true)
    {
        _online = initiallyOnline ? 1 : 0;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public int Port { get; }

    public int ConnectionCount => Volatile.Read(ref _connectionCount);

    public void SetOnline(bool online) => Volatile.Write(ref _online, online ? 1 : 0);

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                using TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token);
                Interlocked.Increment(ref _connectionCount);
                await HandleClientAsync(client);
            }
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException or OperationCanceledException)
        {
            // Normal durdurma.
        }
    }

    private async Task HandleClientAsync(TcpClient client)
    {
        try
        {
            if (Volatile.Read(ref _online) == 0)
            {
                client.LingerState = new LingerOption(enable: true, seconds: 0);
                return;
            }

            await using NetworkStream stream = client.GetStream();
            using var cmdBuffer = new MemoryStream();
            byte[] one = new byte[1];

            int first = await stream.ReadAsync(one, _cts.Token);
            if (first == 0)
            {
                return;
            }

            byte prefix = one[0];
            byte terminator;
            if (prefix == (byte)'z')
            {
                terminator = 0;
            }
            else if (prefix == (byte)'n')
            {
                terminator = (byte)'\n';
            }
            else
            {
                terminator = (byte)'\n';
                cmdBuffer.WriteByte(prefix);
            }

            while (true)
            {
                int read = await stream.ReadAsync(one, _cts.Token);
                if (read == 0 || one[0] == terminator)
                {
                    break;
                }

                cmdBuffer.WriteByte(one[0]);
            }

            string command = Encoding.ASCII.GetString(cmdBuffer.ToArray()).Trim();
            if (command.Equals("PING", StringComparison.Ordinal))
            {
                await WriteResponseAsync(stream, "PONG", terminator);
            }
            else if (command.Equals("VERSION", StringComparison.Ordinal))
            {
                await WriteResponseAsync(stream, "ClamAV 1.5.5/27000/Stub", terminator);
            }
            else if (command.Equals("INSTREAM", StringComparison.Ordinal))
            {
                using var payload = new MemoryStream();
                byte[] header = new byte[4];
                while (true)
                {
                    await stream.ReadExactlyAsync(header, _cts.Token);
                    int chunkLen = BinaryPrimitives.ReadInt32BigEndian(header);
                    if (chunkLen == 0)
                    {
                        break;
                    }

                    byte[] chunk = new byte[chunkLen];
                    await stream.ReadExactlyAsync(chunk, _cts.Token);
                    await payload.WriteAsync(chunk, _cts.Token);
                }

                string reply = payload.ToArray().AsSpan().SequenceEqual(_eicar)
                    ? "stream: Win.Test.EICAR_HDB-1 FOUND"
                    : "stream: OK";
                await WriteResponseAsync(stream, reply, terminator);
            }
        }
        catch (Exception ex) when (ex is SocketException or IOException or ObjectDisposedException or OperationCanceledException)
        {
            // İstemci veya test bağlantıyı kapattı.
        }
    }

    private async Task WriteResponseAsync(NetworkStream stream, string text, byte terminator)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(text);
        byte[] framed = new byte[bytes.Length + 1];
        bytes.CopyTo(framed, 0);
        framed[^1] = terminator;
        await stream.WriteAsync(framed, _cts.Token);
        await stream.FlushAsync(_cts.Token);
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        _listener.Stop();
        try
        {
            await _acceptLoop;
        }
        catch (OperationCanceledException)
        {
            // Normal durdurma.
        }

        _cts.Dispose();
    }
}