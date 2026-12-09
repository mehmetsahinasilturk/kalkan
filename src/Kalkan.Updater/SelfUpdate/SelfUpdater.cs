using System.Buffers;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kalkan.Core.Hashing;

namespace Kalkan.Updater.SelfUpdate;

/// <summary>Sunucunun duyurduğu yeni sürüm.</summary>
/// <param name="Version">Yeni sürüm.</param>
/// <param name="PackageUrl">Paket (zip) adresi; yalnızca HTTPS.</param>
/// <param name="Sha256">Paketin beklenen SHA-256 özeti.</param>
/// <param name="Size">Paketin bayt cinsinden boyutu.</param>
/// <param name="Notes">Sürüm notu (isteğe bağlı).</param>
public sealed record SelfUpdateOffer(Version Version, Uri PackageUrl, Sha256Hash Sha256, long Size, string? Notes);

/// <summary>İndirilmiş, açılmış ve doğrulanmış güncelleme.</summary>
/// <param name="Version">Sürüm.</param>
/// <param name="Directory">Açılmış paketin klasörü.</param>
/// <param name="InstallScript"><c>Install-Kalkan.ps1</c> yolu.</param>
public sealed record StagedUpdate(Version Version, string Directory, string InstallScript);

/// <summary>
/// Kalkan'ın kendi güncellemesi: sürüm bildirimini (manifest) HTTPS ile alır, paketi indirir, SHA-256'yı ve
/// paket içindeki <c>SHA256SUMS.txt</c> listesini doğrular, güvenli biçimde açar. <b>Kurulumu kendisi yapmaz</b>:
/// kullanıcı, doğrulanmış klasördeki <c>Install-Kalkan.ps1</c>'i yönetici olarak çalıştırır.
/// </summary>
/// <remarks>
/// Yalnızca daha yüksek sürüm sunulur (sürüm düşürme saldırısına karşı). Manifest ve paket aynı güven
/// kaynağından (HTTPS + sunucu sertifikası) gelir; paket imzası (Authenticode) ayrıca kontrol edilebilir
/// (CLI bunu bildirir). Kullanıcıya veya makineye ait hiçbir bilgi gönderilmez.
/// </remarks>
public sealed class SelfUpdater
{
    /// <summary>Varsayılan manifest adresi (GitHub sürümlerinin son sürüm eki).</summary>
    public const string DefaultManifestUrl = "https://github.com/mehmetsahinasilturk/kalkan/releases/latest/download/kalkan-update.json";

    /// <summary>Kurulum betiğinin paket içindeki adı.</summary>
    public const string InstallScriptName = "Install-Kalkan.ps1";

    /// <summary>Doğrulama listesinin paket içindeki adı.</summary>
    public const string ChecksumFileName = "SHA256SUMS.txt";

    private const long MaxManifestBytes = 64 * 1024;
    private const long MaxPackageBytes = 600L * 1024 * 1024;
    private const long MaxExtractedBytes = 2L * 1024 * 1024 * 1024;
    private const int MaxEntries = 10_000;

    private readonly SecureDownloader _downloader;
    private readonly string? _pinnedPublicKeyPem;

    /// <param name="downloader">Güvenli indirici.</param>
    /// <param name="pinnedPublicKeyPem">Sabitlenmiş ECDSA-P256 açık anahtarı (PEM); verilirse manifest imzası zorunlu doğrulanır.</param>
    public SelfUpdater(SecureDownloader downloader, string? pinnedPublicKeyPem = null)
    {
        ArgumentNullException.ThrowIfNull(downloader);
        _downloader = downloader;
        _pinnedPublicKeyPem = string.IsNullOrWhiteSpace(pinnedPublicKeyPem) ? null : pinnedPublicKeyPem;
    }

    /// <summary>Çalışan Kalkan'ın sürümü.</summary>
    public static Version CurrentVersion()
    {
        string text = typeof(SelfUpdater).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        return ParseVersion(text) ?? new Version(0, 0, 0);
    }

    /// <summary>"1.2.3", "1.2.3-beta" veya "1.2.3+abc" biçimlerini sürüme çevirir.</summary>
    public static Version? ParseVersion(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string core = text.Trim().TrimStart('v', 'V').Split('+')[0].Split('-')[0];
        return Version.TryParse(core, out Version? version) ? version : null;
    }

    /// <summary>Manifesti okur ve geçerli sürümden yüksek bir sürüm varsa döndürür.</summary>
    /// <exception cref="UpdateException">Manifest alınamadı veya biçimi geçersiz.</exception>
    public async Task<SelfUpdateOffer?> CheckAsync(Uri manifestUrl, Version current, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(manifestUrl);
        ArgumentNullException.ThrowIfNull(current);
        string json = await _downloader.GetStringAsync(new DownloadRequest(manifestUrl, MaxManifestBytes, DisplayName: "sürüm bildirimi"), cancellationToken);
        SelfUpdateOffer offer = ParseManifest(json, _pinnedPublicKeyPem);
        return offer.Version > current ? offer : null;
    }

    internal static SelfUpdateOffer ParseManifest(string json, string? pinnedPublicKeyPem = null)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(json.TrimStart((char)0xFEFF));
            JsonElement root = document.RootElement;
            Version version = ParseVersion(root.GetProperty("version").GetString())
                ?? throw new UpdateException("Sürüm bildirimi: sürüm numarası geçersiz.");
            var url = new Uri(root.GetProperty("url").GetString() ?? string.Empty, UriKind.Absolute);
            if (url.Scheme != Uri.UriSchemeHttps)
            {
                throw new UpdateException("Sürüm bildirimi: paket adresi HTTPS değil.");
            }

            if (!Sha256Hash.TryParse(root.GetProperty("sha256").GetString(), out Sha256Hash hash))
            {
                throw new UpdateException("Sürüm bildirimi: SHA-256 geçersiz.");
            }

            long size = root.GetProperty("size").GetInt64();
            if (size is <= 0 or > MaxPackageBytes)
            {
                throw new UpdateException("Sürüm bildirimi: paket boyutu geçersiz.");
            }

            if (!string.IsNullOrWhiteSpace(pinnedPublicKeyPem))
            {
                string? signatureBase64 = root.TryGetProperty("signature", out JsonElement sigElem) ? sigElem.GetString() : null;
                VerifyManifestSignature(pinnedPublicKeyPem, signatureBase64, version, url, hash, size);
            }

            string? notes = root.TryGetProperty("notes", out JsonElement n) ? n.GetString() : null;
            return new SelfUpdateOffer(version, url, hash, size, notes);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or UriFormatException or FormatException)
        {
            throw new UpdateException("Sürüm bildirimi okunamadı: biçim geçersiz.", ex);
        }
    }

    internal static byte[] BuildManifestSigningPayload(Version version, Uri packageUrl, Sha256Hash sha256, long size)
        => Encoding.UTF8.GetBytes($"{version}|{packageUrl.AbsoluteUri}|{sha256}|{size}");

    private static void VerifyManifestSignature(
        string publicKeyPem,
        string? signatureBase64,
        Version version,
        Uri packageUrl,
        Sha256Hash sha256,
        long size)
    {
        if (string.IsNullOrWhiteSpace(signatureBase64))
        {
            throw new UpdateException("Sürüm bildirimi: zorunlu dijital imza eksik.");
        }

        byte[] signatureBytes;
        try
        {
            signatureBytes = Convert.FromBase64String(signatureBase64);
        }
        catch (FormatException ex)
        {
            throw new UpdateException("Sürüm bildirimi: dijital imza Base64 biçiminde değil.", ex);
        }

        byte[] payload = BuildManifestSigningPayload(version, packageUrl, sha256, size);
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            if (!ecdsa.VerifyData(payload, signatureBytes, HashAlgorithmName.SHA256))
            {
                throw new UpdateException("Sürüm bildirimi: dijital imza doğrulanamadı.");
            }
        }
        catch (CryptographicException ex)
        {
            throw new UpdateException($"Sürüm bildirimi: imza anahtarı geçersiz ({ex.Message}).", ex);
        }
    }

    /// <summary>Paketi indirir, doğrular ve <paramref name="stagingRoot"/>\&lt;sürüm&gt; klasörüne açar.</summary>
    /// <exception cref="UpdateException">İndirme, özet, arşiv veya dosya listesi doğrulaması başarısız.</exception>
    public async Task<StagedUpdate> DownloadAndStageAsync(SelfUpdateOffer offer, string stagingRoot, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(offer);
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingRoot);
        DownloadResult download = await _downloader.DownloadAsync(
            new DownloadRequest(offer.PackageUrl, Math.Min(offer.Size, MaxPackageBytes), offer.Sha256, DisplayName: "Kalkan paketi"), cancellationToken);
        string target = Path.Combine(Path.GetFullPath(stagingRoot), offer.Version.ToString());
        try
        {
            if (Directory.Exists(target))
            {
                Directory.Delete(target, recursive: true);
            }

            Directory.CreateDirectory(target);
            try
            {
                Extract(download.FilePath!, target);
                Verify(target);
            }
            catch
            {
                Directory.Delete(target, recursive: true);
                throw;
            }
        }
        finally
        {
            File.Delete(download.FilePath!);
        }

        return new StagedUpdate(offer.Version, target, Path.Combine(target, InstallScriptName));
    }

    internal static void Extract(string zipPath, string target, long maxExtractedBytes = MaxExtractedBytes)
    {
        string root = Path.GetFullPath(target) + Path.DirectorySeparatorChar;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(81_920);
        try
        {
            using ZipArchive archive = ZipFile.OpenRead(zipPath);
            if (archive.Entries.Count > MaxEntries)
            {
                throw new UpdateException("Paket çok fazla dosya içeriyor.");
            }

            long totalWritten = 0;
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string destination = Path.GetFullPath(Path.Combine(target, entry.FullName));
                if (!destination.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                {
                    throw new UpdateException("Paket geçersiz bir yol içeriyor (klasör dışına yazma denemesi).");
                }

                if (entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\'))
                {
                    Directory.CreateDirectory(destination);
                    continue;
                }

                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                using Stream entryStream = entry.Open();
                using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                int read;
                while ((read = entryStream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    totalWritten += read;
                    if (totalWritten > maxExtractedBytes)
                    {
                        throw new UpdateException("Paket açılınca çok büyük.");
                    }

                    output.Write(buffer, 0, read);
                }
            }
        }
        catch (InvalidDataException ex)
        {
            throw new UpdateException("Paket geçerli bir zip arşivi değil.", ex);
        }
        catch (IOException ex)
        {
            throw new UpdateException($"Paket açılamadı: {ex.Message}", ex);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static void Verify(string target)
    {
        string listPath = Path.Combine(target, ChecksumFileName);
        if (!File.Exists(listPath) || !File.Exists(Path.Combine(target, InstallScriptName)))
        {
            throw new UpdateException($"Paket eksik: {ChecksumFileName} ve {InstallScriptName} gerekli.");
        }

        var expected = new Dictionary<string, Sha256Hash>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in File.ReadLines(listPath))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            int split = line.IndexOf(' ', StringComparison.Ordinal);
            string relative = split < 0 ? string.Empty : line[(split + 1)..].TrimStart('*', ' ').Replace('/', '\\');
            if (split < 0 || !Sha256Hash.TryParse(line[..split], out Sha256Hash hash) || relative.Length == 0)
            {
                throw new UpdateException($"{ChecksumFileName} satırı geçersiz.");
            }

            expected[relative] = hash;
        }

        string root = Path.GetFullPath(target) + Path.DirectorySeparatorChar;
        foreach ((string relative, Sha256Hash hash) in expected)
        {
            string full = Path.GetFullPath(Path.Combine(target, relative));
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase) || !File.Exists(full))
            {
                throw new UpdateException($"Paket doğrulanamadı: {relative} yok veya geçersiz.");
            }

            using FileStream stream = File.OpenRead(full);
            if (Sha256Hash.FromBytes(System.Security.Cryptography.SHA256.HashData(stream)) != hash)
            {
                throw new UpdateException($"Paket doğrulanamadı: {relative} özeti uyuşmuyor.");
            }
        }

        foreach (string file in Directory.EnumerateFiles(target, "*", SearchOption.AllDirectories))
        {
            string relative = Path.GetRelativePath(target, file);
            if (!string.Equals(relative, ChecksumFileName, StringComparison.OrdinalIgnoreCase) && !expected.ContainsKey(relative))
            {
                throw new UpdateException($"Paket doğrulanamadı: {relative} listede yok.");
            }
        }
    }
}
