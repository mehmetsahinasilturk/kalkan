using System.Buffers;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using Kalkan.Core.Hashing;

namespace Kalkan.Updater;

/// <summary>Güncelleme beklenen bir nedenle başarısız oldu (ağ, bütünlük, biçim). Önceki içerik yerinde kalır.</summary>
public sealed class UpdateException : Exception
{
    /// <summary>Boş oluşturucu.</summary>
    public UpdateException()
    {
    }

    /// <summary>Mesajla oluşturur.</summary>
    public UpdateException(string message)
        : base(message)
    {
    }

    /// <summary>Mesaj ve iç istisnayla oluşturur.</summary>
    public UpdateException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Bir indirme isteği.</summary>
/// <param name="Url">Yalnızca <c>https://</c>.</param>
/// <param name="MaxBytes">Bu boyuttan büyük yanıt reddedilir (bozuk/kötü niyetli sunucuya karşı).</param>
/// <param name="ExpectedSha256">Biliniyorsa beklenen özet; uyuşmazsa dosya silinir ve hata fırlatılır.</param>
/// <param name="IfNoneMatch">Önceki ETag; sunucu 304 dönerse indirme yapılmaz.</param>
/// <param name="DisplayName">Mesajlarda URL yerine gösterilecek ad (URL gizli anahtar içerebilir).</param>
public sealed record DownloadRequest(
    Uri Url,
    long MaxBytes,
    Sha256Hash? ExpectedSha256 = null,
    string? IfNoneMatch = null,
    string? DisplayName = null)
{
    /// <summary>Ek istek başlıkları (ör. GitHub API için Accept).</summary>
    public IReadOnlyDictionary<string, string> Headers { get; init; } = new Dictionary<string, string>();
}

/// <summary>Bir indirmenin sonucu.</summary>
/// <param name="NotModified">Sunucu 304 döndü; dosya yok.</param>
/// <param name="FilePath">İndirilen geçici dosya (çağıran siler).</param>
/// <param name="Sha256">İndirilen içeriğin özeti.</param>
/// <param name="Length">Bayt sayısı.</param>
/// <param name="ETag">Yanıtın ETag değeri.</param>
public sealed record DownloadResult(bool NotModified, string? FilePath, Sha256Hash? Sha256, long Length, string? ETag);

/// <summary>
/// Güvenli indirici: yalnızca HTTPS, boyut sınırı, akış halinde SHA-256 ve isteğe bağlı özet doğrulaması.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>İstek ve yönlendirme sonrası son adres HTTPS değilse reddedilir (.NET zaten HTTPS→HTTP yönlendirmesini izlemez; bu ikinci bir kontroldür).</item>
/// <item>Sertifika doğrulaması kapatılmaz; varsayılan Windows güven zinciri kullanılır.</item>
/// <item>User-Agent yalnızca ürün adı ve sürümüdür; kullanıcıya veya makineye ait bilgi gönderilmez.</item>
/// <item>URL'ler günlüğe ve hata mesajına yazılmaz (anahtar içerebilir); bunun yerine <see cref="DownloadRequest.DisplayName"/> kullanılır.</item>
/// </list>
/// </remarks>
public sealed class SecureDownloader : IDisposable
{
    private const int BufferSize = 128 * 1024;
    private readonly HttpClient _client;
    private readonly string _stagingDirectory;

    /// <summary>Bir indirici oluşturur.</summary>
    /// <param name="stagingDirectory">Geçici dosyaların yazılacağı klasör.</param>
    /// <param name="handler">Test için HTTP işleyicisi; <c>null</c> ise güvenli varsayılan.</param>
    public SecureDownloader(string stagingDirectory, HttpMessageHandler? handler = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingDirectory);
        _stagingDirectory = Path.GetFullPath(stagingDirectory);
        Directory.CreateDirectory(_stagingDirectory);

        handler ??= new SocketsHttpHandler
        {
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 5,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            ConnectTimeout = TimeSpan.FromSeconds(20),
        };
        _client = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromMinutes(10) };
        string version = typeof(SecureDownloader).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0";
        _client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Kalkan-Updater", version));
    }

    /// <summary>Küçük bir metin yanıtı (ör. API JSON'u) indirir.</summary>
    public async Task<string> GetStringAsync(DownloadRequest request, CancellationToken cancellationToken)
    {
        DownloadResult result = await DownloadAsync(request with { IfNoneMatch = null }, cancellationToken);
        try
        {
            return await File.ReadAllTextAsync(result.FilePath!, cancellationToken);
        }
        finally
        {
            File.Delete(result.FilePath!);
        }
    }

    /// <summary>İçeriği geçici bir dosyaya indirir.</summary>
    /// <exception cref="UpdateException">HTTPS değilse, HTTP hatası, boyut aşımı veya özet uyuşmazlığı.</exception>
    public async Task<DownloadResult> DownloadAsync(DownloadRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        string name = request.DisplayName ?? request.Url.Host;
        RequireHttps(request.Url, name);

        using var message = new HttpRequestMessage(HttpMethod.Get, request.Url);
        foreach ((string header, string value) in request.Headers)
        {
            message.Headers.TryAddWithoutValidation(header, value);
        }

        if (request.IfNoneMatch is { Length: > 0 } etag)
        {
            message.Headers.TryAddWithoutValidation("If-None-Match", etag);
        }

        HttpResponseMessage response;
        try
        {
            response = await _client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        }
        catch (HttpRequestException ex)
        {
            throw new UpdateException($"{name}: bağlantı hatası ({ex.HttpRequestError}).", ex);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new UpdateException($"{name}: zaman aşımı.", ex);
        }

        using (response)
        {
            if (response.RequestMessage?.RequestUri is { } finalUri)
            {
                RequireHttps(finalUri, name);
            }

            if (response.StatusCode == HttpStatusCode.NotModified)
            {
                return new DownloadResult(true, null, null, 0, request.IfNoneMatch);
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new UpdateException($"{name}: sunucu {(int)response.StatusCode} ({response.ReasonPhrase}) döndürdü.");
            }

            if (response.Content.Headers.ContentLength is long declared && declared > request.MaxBytes)
            {
                throw new UpdateException($"{name}: içerik çok büyük ({declared} bayt > {request.MaxBytes}).");
            }

            string path = Path.Combine(_stagingDirectory, $"download-{Guid.NewGuid():N}.tmp");
            try
            {
                (Sha256Hash hash, long length) = await CopyWithHashAsync(response, path, request.MaxBytes, name, cancellationToken);
                if (request.ExpectedSha256 is { } expected && expected != hash)
                {
                    throw new UpdateException($"{name}: SHA-256 uyuşmuyor (beklenen {expected}, gelen {hash}). Dosya kullanılmadı.");
                }

                return new DownloadResult(false, path, hash, length, response.Headers.ETag?.ToString());
            }
            catch
            {
                TryDelete(path);
                throw;
            }
        }
    }

    /// <inheritdoc/>
    public void Dispose() => _client.Dispose();

    private static async Task<(Sha256Hash Hash, long Length)> CopyWithHashAsync(
        HttpResponseMessage response, string path, long maxBytes, string name, CancellationToken cancellationToken)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        long total = 0;
        try
        {
            await using Stream input = await response.Content.ReadAsStreamAsync(cancellationToken);
            await using var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.SequentialScan);
            int read;
            while ((read = await input.ReadAsync(buffer, cancellationToken)) > 0)
            {
                total += read;
                if (total > maxBytes)
                {
                    throw new UpdateException($"{name}: içerik izin verilen boyutu ({maxBytes} bayt) aşıyor.");
                }

                hasher.AppendData(buffer, 0, read);
                await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }
        }
        catch (IOException ex)
        {
            throw new UpdateException($"{name}: indirme yarıda kesildi ({ex.Message}).", ex);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        Span<byte> digest = stackalloc byte[Sha256Hash.ByteLength];
        hasher.GetHashAndReset(digest);
        return (Sha256Hash.FromBytes(digest), total);
    }

    private static void RequireHttps(Uri uri, string name)
    {
        if (!uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new UpdateException($"{name}: yalnızca HTTPS kabul edilir.");
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Geçici dosya; bir sonraki çalışmada temizlenir.
        }
    }
}
