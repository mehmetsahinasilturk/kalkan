using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Kalkan.Tests.TestSupport;

/// <summary>
/// clamd protokolünü (zPING, zVERSION, zINSTREAM) taklit eden, yalnızca loopback'te dinleyen test sunucusu.
/// Gerçek ClamAV gerektirmeden istemcinin parça biçimini, yanıt ayrıştırmasını ve hata yollarını sınar.
/// </summary>
internal sealed class FakeClamdServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _acceptLoop;
    private readonly Func<byte[], string> _scanResponder;

    /// <param name="scanResponder">INSTREAM ile gelen içeriğe verilecek yanıt (ör. "stream: OK").</param>
    /// <param name="respond">false ise sunucu bağlantıyı kabul eder ama hiç yanıt vermez (zaman aşımı testi).</param>
    public FakeClamdServer(Func<byte[], string> scanResponder, bool respond = true)
    {
        _scanResponder = scanResponder;
        Respond = respond;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        _acceptLoop = AcceptLoopAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public bool Respond { get; }

    /// <summary>Son INSTREAM'de alınan parça uzunlukları.</summary>
    public List<int> ReceivedChunkSizes { get; } = [];

    /// <summary>Alınan INSTREAM içerikleri.</summary>
    public List<byte[]> ReceivedContents { get; } = [];

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        try
        {
            await _acceptLoop;
        }
        catch (OperationCanceledException)
        {
        }
        catch (SocketException)
        {
        }

        _stop.Dispose();
    }

    private async Task AcceptLoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_stop.Token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                return;
            }

            _ = Task.Run(() => HandleAsync(client));
        }
    }

    private async Task HandleAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                NetworkStream stream = client.GetStream();
                string command = await ReadCommandAsync(stream);
                if (!Respond)
                {
                    await Task.Delay(Timeout.Infinite, _stop.Token);
                    return;
                }

                string response = command switch
                {
                    "zPING" => "PONG",
                    "zVERSION" => "ClamAV 1.5.5/27000/Fake",
                    "zRELOAD" => "RELOADING",
                    "zINSTREAM" => _scanResponder(await ReadStreamAsync(stream)),
                    _ => "UNKNOWN COMMAND",
                };

                await stream.WriteAsync(Encoding.ASCII.GetBytes(response + "\0"), _stop.Token);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // İstemci bağlantıyı kapattı veya sunucu durduruldu.
            }
        }
    }

    private async Task<string> ReadCommandAsync(NetworkStream stream)
    {
        var bytes = new List<byte>();
        byte[] one = new byte[1];
        while (await stream.ReadAsync(one, _stop.Token) == 1 && one[0] != 0)
        {
            bytes.Add(one[0]);
        }

        return Encoding.ASCII.GetString([.. bytes]);
    }

    private async Task<byte[]> ReadStreamAsync(NetworkStream stream)
    {
        using var content = new MemoryStream();
        byte[] header = new byte[4];
        lock (ReceivedChunkSizes)
        {
            ReceivedChunkSizes.Clear();
        }

        while (true)
        {
            await stream.ReadExactlyAsync(header, _stop.Token);
            int length = (int)BinaryPrimitives.ReadUInt32BigEndian(header);
            if (length == 0)
            {
                break;
            }

            lock (ReceivedChunkSizes)
            {
                ReceivedChunkSizes.Add(length);
            }

            byte[] chunk = new byte[length];
            await stream.ReadExactlyAsync(chunk, _stop.Token);
            content.Write(chunk);
        }

        byte[] result = content.ToArray();
        lock (ReceivedContents)
        {
            ReceivedContents.Add(result);
        }

        return result;
    }
}
