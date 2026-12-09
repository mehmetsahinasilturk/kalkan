using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Kalkan.Core.Hashing;

namespace Kalkan.Storage.Quarantine;

/// <summary>
/// Şifreli karantina kasası: tespit edilen dosyaları etkisizleştirerek saklar, geri yükler ve
/// yalnızca açık kullanıcı isteğiyle kalıcı olarak siler.
/// </summary>
/// <remarks>
/// <para><b>Veri kaybı olmaması için işlem sırası (karantinaya alma):</b></para>
/// <list type="number">
/// <item>Özgün dosya yazmaya kapalı açılır, şifrelenerek geçici kasa dosyasına kopyalanır ve diske zorlanır.</item>
/// <item>Okunan içeriğin SHA-256'sı tarama anındakiyle karşılaştırılır; dosya değişmişse işlem iptal edilir.</item>
/// <item>Kasa dosyası kalıcı adına taşınır ve dizine (SQLite) kaydedilir.</item>
/// <item>Ancak bundan sonra özgün dosya silinir. Silinemezse kasa kopyası ve kayıt geri alınır.</item>
/// </list>
/// <para>
/// Herhangi bir adımda çökme olursa en kötü durumda dosya iki yerde birden bulunur; hiçbir durumda kaybolmaz.
/// </para>
/// <para>
/// Kasa dosyası biçimi: 8 baytlık sihirli başlık (<c>KALKANQ1</c>) + AES-256-CTR ile şifrelenmiş içerik.
/// Anahtar ve sayaç dizinde tutulur. 5. Aşamada kasa, yalnızca SYSTEM ve Yöneticilerin erişebildiği
/// <c>%ProgramData%\Kalkan</c> altına taşınacak.
/// </para>
/// </remarks>
public sealed class QuarantineVault
{
    /// <summary>Kasa dosyası uzantısı.</summary>
    public const string VaultFileExtension = ".kq";

    private const int BufferSize = 1024 * 1024;
    private const int GcmChunkSize = 64 * 1024;
    private const int GcmNonceSize = 12;
    private const int GcmTagSize = 16;
    private static readonly byte[] s_magicV1 = Encoding.ASCII.GetBytes("KALKANQ1");
    private static readonly byte[] s_magicV2 = Encoding.ASCII.GetBytes("KALKANQ2");

    private readonly QuarantineIndex _index;
    private readonly ProtectedPaths _protectedPaths;
    private readonly ProtectedPaths _selfPaths;
    private readonly TimeProvider _time;

    /// <summary>Bir kasa oluşturur.</summary>
    /// <param name="directory">Kasa dosyalarının klasörü (yoksa oluşturulur).</param>
    /// <param name="database">Dizin kayıtlarının tutulduğu veritabanı.</param>
    /// <param name="timeProvider">Saat (testler için).</param>
    public QuarantineVault(string directory, KalkanDatabase database, TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentNullException.ThrowIfNull(database);

        Directory = Path.GetFullPath(directory);
        System.IO.Directory.CreateDirectory(Directory);
        _index = new QuarantineIndex(database);
        _time = timeProvider ?? TimeProvider.System;

        // Windows klasörü: --force ile aşılabilir. Kalkan'ın kendi kasası ve veritabanı: asla.
        _protectedPaths = new ProtectedPaths();
        string? databaseDirectory = Path.GetDirectoryName(database.FilePath);
        _selfPaths = new ProtectedPaths(
            databaseDirectory is null ? [Directory] : [Directory, databaseDirectory],
            includeWindowsDirectory: false);
    }

    /// <summary>Kasa klasörü.</summary>
    public string Directory { get; }

    /// <summary>Korumalı sistem yolları (Windows klasörü).</summary>
    public ProtectedPaths ProtectedPaths => _protectedPaths;

    /// <summary>Kasadaki öğeleri listeler.</summary>
    /// <param name="includeInactive">Geri yüklenmiş ve silinmiş kayıtları da göster.</param>
    public IReadOnlyList<QuarantineItem> List(bool includeInactive = false) => _index.List(includeInactive);

    /// <summary>Tam kimlik veya benzersiz önekle öğeyi bulur.</summary>
    public QuarantineItem? Find(string idOrPrefix)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(idOrPrefix);
        return _index.Find(idOrPrefix);
    }

    /// <summary>Dosyayı karantinaya alır.</summary>
    /// <param name="request">İstek.</param>
    /// <param name="allowProtectedPath">Windows klasöründeki dosyalara izin ver (yalnızca açık kullanıcı isteğiyle).</param>
    /// <param name="cancellationToken">İptal belirteci.</param>
    /// <exception cref="QuarantineException">Dosya korumalı, kilitli, değişmiş veya silinemiyorsa. Bu durumda özgün dosya yerinde kalır.</exception>
    public async Task<QuarantineItem> QuarantineAsync(
        QuarantineRequest request,
        bool allowProtectedPath = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        string sourcePath = Path.GetFullPath(request.Path);

        if (_selfPaths.IsProtected(sourcePath))
        {
            throw new QuarantineException($"Kalkan'ın kendi veri klasöründeki dosyalar karantinaya alınamaz: {sourcePath}");
        }

        if (_protectedPaths.IsProtected(sourcePath) && !allowProtectedPath)
        {
            throw new QuarantineException(
                $"Korumalı sistem yolu, otomatik karantinaya alınmadı: {sourcePath} (yanlış pozitif sistemi bozabilir; emin iseniz --force kullanın).");
        }

        FileInfo source = new(sourcePath);
        if (!source.Exists)
        {
            throw new QuarantineException($"Dosya bulunamadı: {sourcePath}");
        }

        if (source.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new QuarantineException($"Sembolik bağlantılar karantinaya alınmaz (hedefi ayrıca taranır): {sourcePath}");
        }

        string id = Guid.NewGuid().ToString("N");
        byte[] key = RandomNumberGenerator.GetBytes(AesCtrTransform.KeySize);
        byte[] iv = RandomNumberGenerator.GetBytes(AesCtrTransform.IvSize);
        string vaultPath = GetVaultPath(id);
        string tempPath = vaultPath + ".tmp";

        var secrets = new QuarantineSecrets(key, iv, source.Attributes, source.CreationTimeUtc, source.LastWriteTimeUtc);
        Sha256Hash hash;
        long length;

        try
        {
            FileStream input;
            try
            {
                // FileShare.Read: kopyalama sırasında içerik değiştirilemesin.
                input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.SequentialScan);
            }
            catch (IOException ex)
            {
                throw new QuarantineException($"Dosya kullanımda, karantinaya alınamadı: {sourcePath} ({ex.Message})", ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw new QuarantineException($"Dosyaya erişim reddedildi: {sourcePath} (yönetici olarak çalıştırmak gerekebilir).", ex);
            }

            await using (input)
            {
                length = input.Length;
                hash = await EncryptV2ToAsync(input, tempPath, id, key, cancellationToken);
            }

            if (request.ExpectedSha256 is { } expected && expected != hash)
            {
                throw new QuarantineException($"Dosya taramadan sonra değişmiş; karantina iptal edildi, dosyayı yeniden tarayın: {sourcePath}");
            }

            File.Move(tempPath, vaultPath);
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }

        var item = new QuarantineItem(
            id, sourcePath, hash, length, request.ThreatName, request.Engine, _time.GetUtcNow(), QuarantineStatus.Active, null);

        try
        {
            _index.Insert(item, secrets);
        }
        catch
        {
            TryDelete(vaultPath);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        // Kasa kopyası ve kayıt hazır; artık özgün dosya silinebilir.
        try
        {
            if (source.Attributes.HasFlag(FileAttributes.ReadOnly))
            {
                File.SetAttributes(sourcePath, source.Attributes & ~FileAttributes.ReadOnly);
            }

            File.Delete(sourcePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Geri al: dosya yerinde kaldı, kasa kopyasına gerek yok.
            _index.Remove(id);
            TryDelete(vaultPath);
            TryRestoreAttributes(sourcePath, source.Attributes);
            throw new QuarantineException($"Özgün dosya silinemedi, karantina geri alındı: {sourcePath} ({ex.Message})", ex);
        }

        return item;
    }

    /// <summary>Öğeyi özgün konumuna (veya verilen yola) geri yükler.</summary>
    /// <param name="idOrPrefix">Öğe kimliği veya benzersiz öneki.</param>
    /// <param name="destinationPath">Hedef yol; <c>null</c> ise özgün konum.</param>
    /// <param name="overwrite">Hedefte dosya varsa üzerine yaz.</param>
    /// <param name="cancellationToken">İptal belirteci.</param>
    /// <returns>Dosyanın geri yüklendiği yol.</returns>
    /// <exception cref="QuarantineException">Öğe yoksa, hedef doluysa veya kasa dosyası bozuksa.</exception>
    public async Task<string> RestoreAsync(
        string idOrPrefix,
        string? destinationPath = null,
        bool overwrite = false,
        CancellationToken cancellationToken = default)
    {
        QuarantineItem item = GetActive(idOrPrefix);
        string destination = Path.GetFullPath(destinationPath ?? item.OriginalPath);

        if (File.Exists(destination) && !overwrite)
        {
            throw new QuarantineException($"Hedefte zaten bir dosya var: {destination} (üzerine yazmak için --overwrite veya başka bir hedef verin).");
        }

        string vaultPath = GetVaultPath(item.Id);
        if (!File.Exists(vaultPath))
        {
            throw new QuarantineException($"Kasa dosyası bulunamadı: {vaultPath}");
        }

        QuarantineSecrets secrets = _index.GetSecrets(item.Id);
        string? parent = Path.GetDirectoryName(destination);
        if (!string.IsNullOrEmpty(parent))
        {
            System.IO.Directory.CreateDirectory(parent);
        }

        // Doğrulanmamış veri hedef dizine hiç yazılmaz; önce kasa içinde çözülüp doğrulanır.
        string tempPath = Path.Combine(Directory, $".restore-{item.ShortId}-{Guid.NewGuid():N}.tmp");
        try
        {
            Sha256Hash hash = await DecryptToAsync(vaultPath, tempPath, item.Id, secrets.Key, secrets.Iv, cancellationToken);
            if (hash != item.Sha256)
            {
                throw new QuarantineException("Kasa dosyası bozulmuş (SHA-256 uyuşmuyor); geri yükleme iptal edildi.");
            }

            File.Move(tempPath, destination, overwrite);
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secrets.Key);
        }

        TryRestoreMetadata(destination, secrets);
        _index.SetStatus(item.Id, QuarantineStatus.Restored, _time.GetUtcNow());
        TryDelete(vaultPath);
        return destination;
    }

    /// <summary>
    /// Öğeyi kalıcı olarak siler. Geri alınamaz; çağıran taraf kullanıcı onayını almış olmalıdır.
    /// </summary>
    /// <exception cref="QuarantineException">Öğe yoksa veya etkin değilse.</exception>
    public QuarantineItem Delete(string idOrPrefix)
    {
        QuarantineItem item = GetActive(idOrPrefix);
        string vaultPath = GetVaultPath(item.Id);
        try
        {
            File.Delete(vaultPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new QuarantineException($"Kasa dosyası silinemedi: {ex.Message}", ex);
        }

        _index.SetStatus(item.Id, QuarantineStatus.Deleted, _time.GetUtcNow());
        return item with { Status = QuarantineStatus.Deleted };
    }

    private QuarantineItem GetActive(string idOrPrefix)
    {
        QuarantineItem item = Find(idOrPrefix)
            ?? throw new QuarantineException($"Karantina öğesi bulunamadı: {idOrPrefix}");
        if (item.Status != QuarantineStatus.Active)
        {
            throw new QuarantineException($"Öğe artık karantinada değil (durum: {item.Status}): {item.ShortId}");
        }

        return item;
    }

    private string GetVaultPath(string id) => Path.Combine(Directory, id + VaultFileExtension);

    private static async Task<Sha256Hash> EncryptV2ToAsync(Stream input, string outputPath, string itemId, byte[] key, CancellationToken cancellationToken)
    {
        using var aesGcm = new AesGcm(key, GcmTagSize);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] plainBuffer = ArrayPool<byte>.Shared.Rent(GcmChunkSize);
        byte[] cipherBuffer = ArrayPool<byte>.Shared.Rent(GcmChunkSize);
        byte[] chunkHeader = new byte[4 + 1 + GcmNonceSize + GcmTagSize];
        byte[] chunkSizeBytes = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(chunkSizeBytes, GcmChunkSize);

        try
        {
            await using var output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.SequentialScan);
            await output.WriteAsync(s_magicV2, cancellationToken);
            await output.WriteAsync(chunkSizeBytes, cancellationToken);

            long remaining = input.Length;
            int chunkIndex = 0;
            do
            {
                int toRead = (int)Math.Min(GcmChunkSize, remaining);
                int read = 0;
                while (read < toRead)
                {
                    int n = await input.ReadAsync(plainBuffer.AsMemory(read, toRead - read), cancellationToken);
                    if (n == 0)
                    {
                        break;
                    }

                    read += n;
                }

                remaining -= read;
                bool isFinal = remaining <= 0;
                if (read > 0)
                {
                    hasher.AppendData(plainBuffer, 0, read);
                }

                Span<byte> nonce = chunkHeader.AsSpan(5, GcmNonceSize);
                Span<byte> tag = chunkHeader.AsSpan(5 + GcmNonceSize, GcmTagSize);
                RandomNumberGenerator.Fill(nonce);
                BinaryPrimitives.WriteInt32LittleEndian(chunkHeader.AsSpan(0, 4), read);
                chunkHeader[4] = isFinal ? (byte)1 : (byte)0;

                byte[] aad = BuildChunkAad(itemId, chunkIndex, isFinal, read);
                aesGcm.Encrypt(nonce, plainBuffer.AsSpan(0, read), cipherBuffer.AsSpan(0, read), tag, aad);

                await output.WriteAsync(chunkHeader, cancellationToken);
                if (read > 0)
                {
                    await output.WriteAsync(cipherBuffer.AsMemory(0, read), cancellationToken);
                }

                chunkIndex++;
            }
            while (remaining > 0);

            // Özgün dosya silinmeden önce kasa kopyasının gerçekten diske yazıldığından emin ol.
            output.Flush(flushToDisk: true);
            return HashFrom(hasher);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(plainBuffer, clearArray: true);
            ArrayPool<byte>.Shared.Return(cipherBuffer, clearArray: true);
        }
    }

    private static async Task<Sha256Hash> DecryptToAsync(
        string vaultPath,
        string outputPath,
        string itemId,
        byte[] key,
        byte[] iv,
        CancellationToken cancellationToken)
    {
        await using var input = new FileStream(vaultPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.SequentialScan);
        byte[] header = new byte[s_magicV1.Length];
        try
        {
            await input.ReadExactlyAsync(header, cancellationToken);
        }
        catch (EndOfStreamException ex)
        {
            throw new QuarantineException("Kasa dosyası bozuk veya eksik.", ex);
        }

        if (header.AsSpan().SequenceEqual(s_magicV2))
        {
            return await DecryptV2FromStreamAsync(input, outputPath, itemId, key, cancellationToken);
        }

        if (header.AsSpan().SequenceEqual(s_magicV1))
        {
            return await DecryptV1FromStreamAsync(input, outputPath, key, iv, cancellationToken);
        }

        throw new QuarantineException("Kasa dosyası tanınmayan biçimde.");
    }

    private static async Task<Sha256Hash> DecryptV2FromStreamAsync(
        Stream input,
        string outputPath,
        string itemId,
        byte[] key,
        CancellationToken cancellationToken)
    {
        byte[] chunkSizeBytes = new byte[4];
        try
        {
            await input.ReadExactlyAsync(chunkSizeBytes, cancellationToken);
        }
        catch (EndOfStreamException ex)
        {
            throw new QuarantineException("Kasa başlığı eksik (KALKANQ2).", ex);
        }

        int chunkSize = BinaryPrimitives.ReadInt32LittleEndian(chunkSizeBytes);
        if (chunkSize is <= 0 or > 4 * 1024 * 1024)
        {
            throw new QuarantineException("Kasa parça boyutu geçersiz (KALKANQ2).");
        }

        using var aesGcm = new AesGcm(key, GcmTagSize);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] cipherBuffer = ArrayPool<byte>.Shared.Rent(chunkSize);
        byte[] plainBuffer = ArrayPool<byte>.Shared.Rent(chunkSize);
        byte[] chunkHeader = new byte[4 + 1 + GcmNonceSize + GcmTagSize];

        try
        {
            await using var output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.SequentialScan);
            int chunkIndex = 0;
            bool sawFinal = false;

            while (!sawFinal)
            {
                try
                {
                    await input.ReadExactlyAsync(chunkHeader, cancellationToken);
                }
                catch (EndOfStreamException ex)
                {
                    throw new QuarantineException("Kasa dosyası kesilmiş veya eksik (KALKANQ2).", ex);
                }

                int plainLen = BinaryPrimitives.ReadInt32LittleEndian(chunkHeader.AsSpan(0, 4));
                byte isFinalByte = chunkHeader[4];
                if (plainLen < 0 || plainLen > chunkSize || (isFinalByte != 0 && isFinalByte != 1))
                {
                    throw new QuarantineException("Kasa parça başlığı bozuk (KALKANQ2).");
                }

                bool isFinal = isFinalByte == 1;
                if (plainLen > 0)
                {
                    try
                    {
                        await input.ReadExactlyAsync(cipherBuffer.AsMemory(0, plainLen), cancellationToken);
                    }
                    catch (EndOfStreamException ex)
                    {
                        throw new QuarantineException("Kasa parça verisi eksik (KALKANQ2).", ex);
                    }
                }

                ReadOnlySpan<byte> nonce = chunkHeader.AsSpan(5, GcmNonceSize);
                ReadOnlySpan<byte> tag = chunkHeader.AsSpan(5 + GcmNonceSize, GcmTagSize);
                byte[] aad = BuildChunkAad(itemId, chunkIndex, isFinal, plainLen);

                try
                {
                    aesGcm.Decrypt(nonce, cipherBuffer.AsSpan(0, plainLen), tag, plainBuffer.AsSpan(0, plainLen), aad);
                }
                catch (AuthenticationTagMismatchException ex)
                {
                    throw new QuarantineException("Kasa dosyası bozulmuş veya bütünlük doğrulamasından geçemedi (AES-GCM); geri yükleme iptal edildi.", ex);
                }

                if (plainLen > 0)
                {
                    hasher.AppendData(plainBuffer, 0, plainLen);
                    await output.WriteAsync(plainBuffer.AsMemory(0, plainLen), cancellationToken);
                }

                sawFinal = isFinal;
                chunkIndex++;
            }

            if (input.Position != input.Length)
            {
                throw new QuarantineException("Kasa dosyası sonunda beklenmeyen artık veri bulundu (KALKANQ2).");
            }

            output.Flush(flushToDisk: true);
            return HashFrom(hasher);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(cipherBuffer, clearArray: true);
            ArrayPool<byte>.Shared.Return(plainBuffer, clearArray: true);
        }
    }

    private static async Task<Sha256Hash> DecryptV1FromStreamAsync(
        Stream input,
        string outputPath,
        byte[] key,
        byte[] iv,
        CancellationToken cancellationToken)
    {
        using var transform = new AesCtrTransform(key, iv);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            await using var output = new FileStream(outputPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.SequentialScan);
            int read;
            while ((read = await input.ReadAsync(buffer.AsMemory(0, BufferSize), cancellationToken)) > 0)
            {
                transform.Transform(buffer.AsSpan(0, read));
                hasher.AppendData(buffer, 0, read);
                await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }

            output.Flush(flushToDisk: true);
            return HashFrom(hasher);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static byte[] BuildChunkAad(string itemId, int chunkIndex, bool isFinal, int plainLength)
        => Encoding.UTF8.GetBytes($"KALKANQ2:{itemId}:{chunkIndex}:{(isFinal ? 1 : 0)}:{plainLength}");

    private static Sha256Hash HashFrom(IncrementalHash hasher)
    {
        Span<byte> digest = stackalloc byte[Sha256Hash.ByteLength];
        hasher.GetHashAndReset(digest);
        return Sha256Hash.FromBytes(digest);
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // En iyi çaba: artık geçici dosya, veri kaybı değildir.
        }
    }

    private static void TryRestoreAttributes(string path, FileAttributes attributes)
    {
        try
        {
            File.SetAttributes(path, attributes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // En iyi çaba.
        }
    }

    private static void TryRestoreMetadata(string path, QuarantineSecrets secrets)
    {
        try
        {
            File.SetCreationTimeUtc(path, secrets.CreationTimeUtc);
            File.SetLastWriteTimeUtc(path, secrets.LastWriteTimeUtc);
            File.SetAttributes(path, secrets.Attributes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Zaman damgaları ve öznitelikler en iyi çabayla geri yüklenir; içerik zaten doğrulandı.
        }
    }
}
