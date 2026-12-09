using System.Buffers;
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
                ".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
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

    /// <summary>Boruyu bir '\n' görene kadar tamponlu olarak okur ve boyut sınırını uygular.</summary>
    internal static async Task<string?> ReadLineAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var message = new MemoryStream();
        byte[] chunk = ArrayPool<byte>.Shared.Rent(4096);
        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(chunk.AsMemory(0, 4096), cancellationToken);
                if (read == 0)
                {
                    return message.Length == 0 ? null : Encoding.UTF8.GetString(message.GetBuffer(), 0, (int)message.Length);
                }

                int newlineIndex = Array.IndexOf(chunk, (byte)'\n', 0, read);
                int toCopy = newlineIndex >= 0 ? newlineIndex : read;
                if (message.Length + toCopy > IpcJson.MaxMessageBytes)
                {
                    throw new IOException("Mesaj çok büyük.");
                }

                message.Write(chunk, 0, toCopy);
                if (newlineIndex >= 0)
                {
                    return Encoding.UTF8.GetString(message.GetBuffer(), 0, (int)message.Length);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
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
