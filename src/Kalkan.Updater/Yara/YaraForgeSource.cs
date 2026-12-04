using System.IO.Compression;
using System.Text.Json;
using Kalkan.Core.Hashing;
using Kalkan.Engines.Yara;
using Kalkan.Storage.Updates;

namespace Kalkan.Updater.Yara;

/// <summary>YARA Forge paket seçimi.</summary>
public enum YaraForgePackage
{
    /// <summary>Yüksek doğruluk, düşük yanlış pozitif (önerilen).</summary>
    Core,

    /// <summary>Daha geniş kapsam, biraz daha yüksek yanlış pozitif riski.</summary>
    Extended,

    /// <summary>Tüm kurallar; avcılık kuralları dahil. Kişisel kullanımda önerilmez.</summary>
    Full,
}

/// <summary>
/// YARA Forge (github.com/YARAHQ/yara-forge) kural paketlerini günceller.
/// </summary>
/// <remarks>
/// <para><b>Bütünlük:</b> Sürüm bilgisi GitHub API'sinden HTTPS ile alınır. GitHub her sürüm dosyası için bir SHA-256
/// özeti (<c>digest</c>) yayımlar; özet yoksa güncelleme reddedilir, varsa indirilen dosya onunla doğrulanır.</para>
/// <para><b>Doğrulamadan etkinleştirmeme:</b> Paket yalnızca <c>.yar</c> dosyalarıyla, boyut ve sayı sınırları içinde
/// açılır; ardından YARA-X ile derlenir. Tek bir dosya bile derlenemezse veya kural sayısı beklenenin altındaysa
/// yeni sürüm etkinleştirilmez, önceki kurallar kullanılmaya devam eder.</para>
/// <para><b>Geri alma:</b> Önceki sürüm <c>.previous</c> klasöründe saklanır (<see cref="RuleDirectorySwitcher"/>).</para>
/// </remarks>
public sealed class YaraForgeSource : IUpdateSource
{
    /// <summary>Durum tablosundaki kaynak adı.</summary>
    public const string SourceName = "yara-forge";

    /// <summary>Son sürüm bilgisinin alındığı GitHub API adresi.</summary>
    public static readonly Uri LatestReleaseUrl = new("https://api.github.com/repos/YARAHQ/yara-forge/releases/latest");

    private const long MaxPackageBytes = 100L * 1024 * 1024;
    private const long MaxExtractedBytes = 400L * 1024 * 1024;
    private const int MaxRuleFiles = 64;
    private const int MinimumRuleCount = 100;

    private readonly SecureDownloader _downloader;
    private readonly RuleDirectorySwitcher _switcher;
    private readonly YaraForgePackage _package;

    /// <summary>Bir kaynak oluşturur.</summary>
    public YaraForgeSource(SecureDownloader downloader, RuleDirectorySwitcher switcher, YaraForgePackage package = YaraForgePackage.Core)
    {
        ArgumentNullException.ThrowIfNull(downloader);
        ArgumentNullException.ThrowIfNull(switcher);
        _downloader = downloader;
        _switcher = switcher;
        _package = package;
    }

    /// <inheritdoc/>
    public string Name => SourceName;

    /// <summary>YARA Forge haftalık yayımlanır; günde bir kontrol yeterli.</summary>
    public TimeSpan MinimumInterval => TimeSpan.FromHours(6);

    /// <inheritdoc/>
    public bool AllowForce => true;

    /// <summary>Paket dosyasının adı (ör. yara-forge-rules-core.zip).</summary>
    public string AssetName => $"yara-forge-rules-{_package.ToString().ToLowerInvariant()}.zip";

    /// <inheritdoc/>
    public async Task<UpdateOutcome> UpdateAsync(UpdateState? previous, CancellationToken cancellationToken)
    {
        _switcher.CleanupStaging();

        string json = await _downloader.GetStringAsync(
            new DownloadRequest(LatestReleaseUrl, 2 * 1024 * 1024, DisplayName: "YARA Forge sürüm bilgisi")
            {
                Headers = new Dictionary<string, string> { ["Accept"] = "application/vnd.github+json" },
            },
            cancellationToken);

        (string tag, Uri assetUrl, Sha256Hash digest) = ParseRelease(json, AssetName);
        string version = $"{tag} ({_package.ToString().ToLowerInvariant()})";

        if (_switcher.ActiveVersion == version)
        {
            return new UpdateOutcome(UpdateStatus.UpToDate, $"Güncel: {version}.", version, previous?.ItemCount);
        }

        DownloadResult download = await _downloader.DownloadAsync(
            new DownloadRequest(assetUrl, MaxPackageBytes, digest, DisplayName: $"YARA Forge {AssetName}"),
            cancellationToken);

        string staging = _switcher.CreateStagingDirectory();
        try
        {
            ExtractRuleFiles(download.FilePath!, staging);
            int ruleCount = Validate(staging);
            _switcher.Activate(staging, version);
            return new UpdateOutcome(UpdateStatus.Updated, $"{version} etkinleştirildi ({ruleCount} kural, SHA-256 doğrulandı).", version, ruleCount);
        }
        catch
        {
            TryDeleteDirectory(staging);
            throw;
        }
        finally
        {
            File.Delete(download.FilePath!);
        }
    }

    /// <summary>GitHub sürüm JSON'undan etiketi, paket adresini ve özeti çıkarır.</summary>
    /// <exception cref="UpdateException">Paket veya geçerli bir SHA-256 özeti yoksa.</exception>
    internal static (string Tag, Uri AssetUrl, Sha256Hash Digest) ParseRelease(string json, string assetName)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(json);
            JsonElement root = document.RootElement;
            string tag = root.GetProperty("tag_name").GetString() ?? throw new UpdateException("YARA Forge: sürüm etiketi yok.");

            foreach (JsonElement asset in root.GetProperty("assets").EnumerateArray())
            {
                if (asset.GetProperty("name").GetString() != assetName)
                {
                    continue;
                }

                string? url = asset.GetProperty("browser_download_url").GetString();
                string? digest = asset.TryGetProperty("digest", out JsonElement d) ? d.GetString() : null;
                if (url is null || !Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps)
                {
                    throw new UpdateException("YARA Forge: paket adresi geçersiz veya HTTPS değil.");
                }

                const string prefix = "sha256:";
                if (digest is null || !digest.StartsWith(prefix, StringComparison.Ordinal) || !Sha256Hash.TryParse(digest[prefix.Length..], out Sha256Hash hash))
                {
                    throw new UpdateException("YARA Forge: paket için SHA-256 özeti yayımlanmamış; doğrulanamayan içerik kurulmaz.");
                }

                return (tag, uri, hash);
            }

            throw new UpdateException($"YARA Forge: {tag} sürümünde {assetName} bulunamadı.");
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new UpdateException("YARA Forge: sürüm bilgisi tanınmayan biçimde.", ex);
        }
    }

    /// <summary>Zip içindeki yalnızca <c>.yar</c>/<c>.yara</c> dosyalarını, yol bilgisi olmadan ve sınırlar içinde açar.</summary>
    internal static void ExtractRuleFiles(string zipPath, string destination)
    {
        long total = 0;
        int count = 0;
        try
        {
            using ZipArchive archive = ZipFile.OpenRead(zipPath);
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string fileName = Path.GetFileName(entry.FullName);
                bool isRule = fileName.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || fileName.EndsWith(".yara", StringComparison.OrdinalIgnoreCase);
                if (!isRule || fileName.Length == 0)
                {
                    continue;
                }

                if (++count > MaxRuleFiles)
                {
                    throw new UpdateException("YARA Forge: pakette beklenenden fazla dosya var.");
                }

                // Sıkıştırma bombasına karşı: bildirilen boyut değil, gerçekten okunan bayt sayılır.
                string target = Path.Combine(destination, $"{count:D2}-{YaraRuleSource.ToNamespace(Path.GetFileNameWithoutExtension(fileName))}.yar");
                using Stream input = entry.Open();
                using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write);
                byte[] buffer = new byte[81920];
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    total += read;
                    if (total > MaxExtractedBytes)
                    {
                        throw new UpdateException("YARA Forge: açılmış içerik boyut sınırını aşıyor.");
                    }

                    output.Write(buffer, 0, read);
                }
            }
        }
        catch (InvalidDataException ex)
        {
            throw new UpdateException("YARA Forge: paket bozuk (zip açılamadı).", ex);
        }

        if (count == 0)
        {
            throw new UpdateException("YARA Forge: pakette kural dosyası yok.");
        }
    }

    /// <summary>Kuralları YARA-X ile derleyerek doğrular.</summary>
    /// <returns>Kural sayısı.</returns>
    internal static int Validate(string directory)
    {
        YaraRuleSource[] sources = [.. Directory.EnumerateFiles(directory, "*.yar").Order(StringComparer.Ordinal).Select(YaraRuleSource.FromFile)];
        YaraRuleSet rules;
        try
        {
            rules = YaraRuleSet.Compile(sources);
        }
        catch (DllNotFoundException ex)
        {
            throw new UpdateException("YARA-X kitaplığı yok; yeni kurallar doğrulanamadığı için kurulmadı (build/Get-NativeDeps.ps1).", ex);
        }

        using (rules)
        {
            if (rules.Issues.Count > 0)
            {
                YaraCompileIssue first = rules.Issues[0];
                throw new UpdateException($"YARA Forge: {rules.Issues.Count} dosya derlenemedi ({Path.GetFileName(first.Origin)}: {first.Message}).");
            }

            if (rules.RuleCount < MinimumRuleCount)
            {
                throw new UpdateException($"YARA Forge: yalnızca {rules.RuleCount} kural derlendi (en az {MinimumRuleCount} bekleniyor).");
            }

            return rules.RuleCount;
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Bir sonraki çalışmada CleanupStaging temizler.
        }
    }
}
