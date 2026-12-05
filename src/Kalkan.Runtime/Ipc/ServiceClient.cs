using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Kalkan.Runtime.Ipc;

/// <summary>Servis ile adlandırılmış boru (named pipe) üzerinden konuşan istemci. CLI ve arayüz kullanır.</summary>
internal sealed class ServiceClient(string pipeName = ServiceClient.DefaultPipeName, TimeSpan? timeout = null)
{
    /// <summary>Servisin boru adı.</summary>
    public const string DefaultPipeName = "kalkan-service";

    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(5);

    /// <summary>İsteği gönderir ve yanıtı okur.</summary>
    /// <exception cref="ServiceUnavailableException">Servise bağlanılamadı veya yanıt alınamadı.</exception>
    public async Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        // Uzun komutlar (scan) yalnızca başlatılır; yanıt hemen döner. Zaman aşımı bağlantı + yanıt içindir.
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(_timeout);
        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(timeoutSource.Token);

            byte[] payload = [.. JsonSerializer.SerializeToUtf8Bytes(request, IpcJson.Options), (byte)'\n'];
            await pipe.WriteAsync(payload, timeoutSource.Token);
            await pipe.FlushAsync(timeoutSource.Token);

            string? line = await ReadLineAsync(pipe, timeoutSource.Token);
            if (line is null)
            {
                throw new ServiceUnavailableException("Servis yanıt vermeden bağlantıyı kapattı.");
            }

            return JsonSerializer.Deserialize<IpcResponse>(line, IpcJson.Options)
                ?? throw new ServiceUnavailableException("Servis geçersiz yanıt verdi.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ServiceUnavailableException("Kalkan servisine bağlanılamadı (zaman aşımı). Servis çalışıyor mu?");
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            throw new ServiceUnavailableException("Kalkan servisiyle konuşulamadı: " + ex.Message, ex);
        }
    }

    /// <summary>Boruyu bir '\n' görene kadar okur.</summary>
    internal static async Task<string?> ReadLineAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new List<byte>();
        byte[] one = new byte[1];
        while (true)
        {
            int read = await stream.ReadAsync(one, cancellationToken);
            if (read == 0)
            {
                return buffer.Count == 0 ? null : Encoding.UTF8.GetString([.. buffer]);
            }

            if (one[0] == (byte)'\n')
            {
                return Encoding.UTF8.GetString([.. buffer]);
            }

            buffer.Add(one[0]);
            if (buffer.Count > IpcJson.MaxMessageBytes)
            {
                throw new IOException("Mesaj çok büyük.");
            }
        }
    }
}

/// <summary>Servise ulaşılamadığında fırlatılır.</summary>
internal sealed class ServiceUnavailableException : Exception
{
    public ServiceUnavailableException()
    {
    }

    public ServiceUnavailableException(string message)
        : base(message)
    {
    }

    public ServiceUnavailableException(string message, Exception inner)
        : base(message, inner)
    {
    }
}
