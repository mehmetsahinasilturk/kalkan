using System.Buffers;
using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;

namespace Kalkan.Engines.ClamAV;

/// <summary>clamd tarama yanıtının türü.</summary>
public enum ClamdScanStatus
{
    /// <summary>Temiz (<c>stream: OK</c>).</summary>
    Clean,

    /// <summary>İmza eşleşti (<c>stream: &lt;ad&gt; FOUND</c>).</summary>
    Found,

    /// <summary>clamd hata bildirdi (ör. boyut sınırı).</summary>
    Error,
}

/// <summary>clamd'nin bir akış için verdiği yanıt.</summary>
/// <param name="Status">Sonuç türü.</param>
/// <param name="Signature">Eşleşen imza adı (yalnızca <see cref="ClamdScanStatus.Found"/>).</param>
/// <param name="RawResponse">clamd'nin ham yanıtı (günlük ve hata mesajı için).</param>
public sealed record ClamdScanResult(ClamdScanStatus Status, string? Signature, string RawResponse);

/// <summary>clamd'ye ulaşılamadı veya protokol hatası oluştu.</summary>
public sealed class ClamdException : Exception
{
    /// <summary>Boş oluşturucu.</summary>
    public ClamdException()
    {
    }

    /// <summary>Mesajla oluşturur.</summary>
    public ClamdException(string message)
        : base(message)
    {
    }

    /// <summary>Mesaj ve iç istisnayla oluşturur.</summary>
    public ClamdException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// clamd TCP protokolü istemcisi (<c>zPING</c>, <c>zVERSION</c>, <c>zINSTREAM</c>).
/// </summary>
/// <remarks>
/// <para>
/// Her komut ayrı bir bağlantı kullanır; clamd bağlantı başına bir iş parçacığı ayırır ve
/// <c>MaxThreads</c> (varsayılan 10) kadar paralel isteği karşılar. Bu sınıf iş parçacığı güvenlidir.
/// </para>
/// <para>
/// INSTREAM biçimi: <c>zINSTREAM\0</c>, ardından her parça için 4 baytlık büyük-sonlu (big-endian)
/// uzunluk + veri, sonda 0 uzunluklu parça. Yanıt NUL ile biter. Dosya yolu yerine içerik gönderildiği için
/// clamd'nin hangi kullanıcıyla çalıştığından bağımsızdır (kullanıcının dosyasına erişim izni gerekmez).
/// </para>
/// </remarks>
public sealed class ClamdClient
{
    private const int MaxResponseBytes = 64 * 1024;
    private static readonly byte[] s_pingCommand = "zPING\0"u8.ToArray();
    private static readonly byte[] s_versionCommand = "zVERSION\0"u8.ToArray();
    private static readonly byte[] s_instreamCommand = "zINSTREAM\0"u8.ToArray();
    private static readonly byte[] s_reloadCommand = "zRELOAD\0"u8.ToArray();

    /// <summary>Doğrulanmış ayarlarla bir istemci oluşturur.</summary>
    /// <exception cref="ArgumentException">Adres loopback değilse.</exception>
    public ClamdClient(ClamdOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        Options = options.Validate();
    }

    /// <summary>Kullanılan ayarlar.</summary>
    public ClamdOptions Options { get; }

    /// <summary>clamd ayakta mı (PONG yanıtı).</summary>
    public async Task<bool> PingAsync(CancellationToken cancellationToken = default)
    {
        string response = await SendSimpleCommandAsync(s_pingCommand, cancellationToken);
        return response == "PONG";
    }

    /// <summary>clamd'ye imza veritabanını yeniden yüklemesini söyler (güncellemeden sonra).</summary>
    /// <returns>clamd yeniden yüklemeyi kabul ettiyse <c>true</c>.</returns>
    public async Task<bool> ReloadAsync(CancellationToken cancellationToken = default)
    {
        string response = await SendSimpleCommandAsync(s_reloadCommand, cancellationToken);
        return response == "RELOADING";
    }

    /// <summary>clamd ve imza veritabanı sürümü (ör. "ClamAV 1.5.5/27840/...").</summary>
    public Task<string> GetVersionAsync(CancellationToken cancellationToken = default)
        => SendSimpleCommandAsync(s_versionCommand, cancellationToken);

    /// <summary>Akışın içeriğini clamd'ye gönderip taratır.</summary>
    /// <param name="content">Baştan okunacak içerik.</param>
    /// <param name="cancellationToken">İptal belirteci.</param>
    /// <exception cref="ClamdException">Bağlantı veya protokol hatası.</exception>
    public async Task<ClamdScanResult> ScanStreamAsync(Stream content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Options.CommandTimeout);
        CancellationToken token = timeout.Token;

        using Socket socket = await ConnectAsync(token);
        await using var network = new NetworkStream(socket, ownsSocket: false);

        byte[] buffer = ArrayPool<byte>.Shared.Rent(Options.ChunkSize + 4);
        try
        {
            await network.WriteAsync(s_instreamCommand, token);

            long sent = 0;
            while (true)
            {
                int read = await content.ReadAtLeastAsync(buffer.AsMemory(4, Options.ChunkSize), Options.ChunkSize, throwOnEndOfStream: false, token);
                if (read == 0)
                {
                    break;
                }

                sent += read;
                if (sent > Options.MaxStreamBytes)
                {
                    throw new ClamdException($"İçerik ClamAV akış sınırını ({Options.MaxStreamBytes / (1024 * 1024)} MB) aşıyor.");
                }

                BinaryPrimitives.WriteUInt32BigEndian(buffer, (uint)read);
                await network.WriteAsync(buffer.AsMemory(0, read + 4), token);
            }

            BinaryPrimitives.WriteUInt32BigEndian(buffer, 0);
            await network.WriteAsync(buffer.AsMemory(0, 4), token);
        }
        catch (IOException ex)
        {
            // clamd sınır aşımında bağlantıyı yazma sırasında kapatabilir; varsa hata yanıtını okumayı dene.
            string? partial = await TryReadResponseAsync(network, token);
            throw new ClamdException(partial is null ? $"clamd bağlantısı koptu: {ex.Message}" : $"clamd hatası: {partial}", ex);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ClamdException($"clamd {Options.CommandTimeout.TotalSeconds:0} saniyede yanıt vermedi.");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        string response;
        try
        {
            response = await ReadResponseAsync(network, token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ClamdException($"clamd {Options.CommandTimeout.TotalSeconds:0} saniyede yanıt vermedi.");
        }

        return ParseScanResponse(response);
    }

    /// <summary>
    /// INSTREAM yanıtını ayrıştırır. Örnekler: <c>stream: OK</c>, <c>stream: Win.Test.EICAR_HDB-1 FOUND</c>,
    /// <c>INSTREAM size limit exceeded. ERROR</c>.
    /// </summary>
    internal static ClamdScanResult ParseScanResponse(string response)
    {
        string body = response.Trim();
        const string streamPrefix = "stream:";
        if (body.StartsWith(streamPrefix, StringComparison.Ordinal))
        {
            body = body[streamPrefix.Length..].Trim();
        }

        if (body == "OK")
        {
            return new ClamdScanResult(ClamdScanStatus.Clean, null, response);
        }

        const string foundSuffix = " FOUND";
        if (body.EndsWith(foundSuffix, StringComparison.Ordinal))
        {
            string signature = body[..^foundSuffix.Length].Trim();
            if (signature.Length > 0)
            {
                return new ClamdScanResult(ClamdScanStatus.Found, signature, response);
            }
        }

        return new ClamdScanResult(ClamdScanStatus.Error, null, response);
    }

    private async Task<string> SendSimpleCommandAsync(byte[] command, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Options.CommandTimeout);
        try
        {
            using Socket socket = await ConnectAsync(timeout.Token);
            await using var network = new NetworkStream(socket, ownsSocket: false);
            await network.WriteAsync(command, timeout.Token);
            return await ReadResponseAsync(network, timeout.Token);
        }
        catch (IOException ex)
        {
            throw new ClamdException($"clamd ile iletişim hatası: {ex.Message}", ex);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ClamdException($"clamd {Options.CommandTimeout.TotalSeconds:0} saniyede yanıt vermedi.");
        }
    }

    private async Task<Socket> ConnectAsync(CancellationToken cancellationToken)
    {
        var socket = new Socket(Options.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectTimeout.CancelAfter(Options.ConnectTimeout);
        try
        {
            await socket.ConnectAsync(Options.EndPoint, connectTimeout.Token);
            return socket;
        }
        catch (SocketException ex)
        {
            socket.Dispose();
            throw new ClamdException($"clamd'ye bağlanılamadı ({Options}): {ex.Message}. clamd çalışıyor mu?", ex);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            socket.Dispose();
            throw new ClamdException($"clamd'ye bağlanılamadı ({Options}): {Options.ConnectTimeout.TotalSeconds:0} saniyede yanıt yok.");
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task<string> ReadResponseAsync(NetworkStream network, CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(4096);
        try
        {
            using var response = new MemoryStream();
            while (true)
            {
                int read = await network.ReadAsync(buffer, cancellationToken);
                if (read == 0)
                {
                    break;
                }

                int terminator = Array.IndexOf(buffer, (byte)0, 0, read);
                response.Write(buffer, 0, terminator >= 0 ? terminator : read);
                if (terminator >= 0)
                {
                    break;
                }

                if (response.Length > MaxResponseBytes)
                {
                    throw new ClamdException("clamd yanıtı beklenenden uzun.");
                }
            }

            if (response.Length == 0)
            {
                throw new ClamdException("clamd boş yanıt döndürdü.");
            }

            return Encoding.UTF8.GetString(response.GetBuffer(), 0, (int)response.Length).TrimEnd('\n', '\r');
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<string?> TryReadResponseAsync(NetworkStream network, CancellationToken cancellationToken)
    {
        try
        {
            using var shortTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            shortTimeout.CancelAfter(TimeSpan.FromSeconds(2));
            return await ReadResponseAsync(network, shortTimeout.Token);
        }
        catch (Exception ex) when (ex is IOException or ClamdException or OperationCanceledException or SocketException)
        {
            return null;
        }
    }
}
