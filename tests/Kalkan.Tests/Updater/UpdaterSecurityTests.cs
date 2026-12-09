using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kalkan.Core.Hashing;
using Kalkan.Tests.TestSupport;
using Kalkan.Updater;
using Kalkan.Updater.AbuseCh;
using Kalkan.Updater.SelfUpdate;

namespace Kalkan.Tests.Updater;

/// <summary>
/// FAZ 8: SelfUpdater asimetrik imza / key pinning, gerçek bayt sayımlı zip-bomb ve MalwareBazaar boyut/satır sınırı testleri.
/// </summary>
public sealed class UpdaterSecurityTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void Signed_manifest_with_pinned_ecdsa_key_is_accepted()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pubPem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var version = new Version(1, 2, 0);
        var url = new Uri("https://example.com/kalkan-1.2.0.zip");
        Sha256Hash sha = Sha256Hash.FromBytes(SHA256.HashData("paket"u8));
        const long size = 1024;

        byte[] payload = SelfUpdater.BuildManifestSigningPayload(version, url, sha, size);
        string sig = Convert.ToBase64String(ecdsa.SignData(payload, HashAlgorithmName.SHA256));

        string json = JsonSerializer.Serialize(new { version = version.ToString(), url = url.AbsoluteUri, sha256 = sha.ToString(), size, signature = sig });

        SelfUpdateOffer offer = SelfUpdater.ParseManifest(json, pubPem);
        offer.Version.ShouldBe(version);
        offer.Sha256.ShouldBe(sha);
    }

    [Fact]
    public void Tampered_manifest_is_rejected_when_public_key_is_pinned()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pubPem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var version = new Version(1, 2, 0);
        var url = new Uri("https://example.com/kalkan-1.2.0.zip");
        Sha256Hash sha = Sha256Hash.FromBytes(SHA256.HashData("paket"u8));
        const long size = 1024;

        byte[] payload = SelfUpdater.BuildManifestSigningPayload(version, url, sha, size);
        string sig = Convert.ToBase64String(ecdsa.SignData(payload, HashAlgorithmName.SHA256));

        // Saldırgan paket URL'sini değiştiriyor.
        string tamperedJson = JsonSerializer.Serialize(new { version = version.ToString(), url = "https://evil.example/kalkan.zip", sha256 = sha.ToString(), size, signature = sig });

        UpdateException ex = Should.Throw<UpdateException>(() => SelfUpdater.ParseManifest(tamperedJson, pubPem));
        ex.Message.ShouldContain("imza doğrulanamadı");
    }

    [Fact]
    public void Unsigned_manifest_is_rejected_when_public_key_is_pinned()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string pubPem = ecdsa.ExportSubjectPublicKeyInfoPem();

        Sha256Hash sha = Sha256Hash.FromBytes(SHA256.HashData("paket"u8));
        string json = JsonSerializer.Serialize(new { version = "1.2.0", url = "https://example.com/kalkan.zip", sha256 = sha.ToString(), size = 1024 });

        UpdateException ex = Should.Throw<UpdateException>(() => SelfUpdater.ParseManifest(json, pubPem));
        ex.Message.ShouldContain("imza eksik");
    }

    [Fact]
    public void SelfUpdater_extract_rejects_zip_exceeding_actual_extracted_byte_limit()
    {
        string zipPath = Path.Combine(_temp.Path, "bomb.zip");
        using (ZipArchive archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            ZipArchiveEntry entry = archive.CreateEntry("payload.bin", CompressionLevel.SmallestSize);
            using Stream s = entry.Open();
            byte[] zeros = new byte[4096];
            s.Write(zeros, 0, zeros.Length);
        }

        string target = Path.Combine(_temp.Path, "out");
        Directory.CreateDirectory(target);

        UpdateException ex = Should.Throw<UpdateException>(() => SelfUpdater.Extract(zipPath, target, maxExtractedBytes: 1024));
        ex.Message.ShouldContain("çok büyük");
    }

    [Fact]
    public async Task MalwareBazaar_rejects_zip_exceeding_uncompressed_byte_limit()
    {
        string zipPath = Path.Combine(_temp.Path, "mb.zip");
        using (ZipArchive archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            ZipArchiveEntry entry = archive.CreateEntry("recent.csv", CompressionLevel.SmallestSize);
            using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
            for (int i = 0; i < 100; i++)
            {
                await writer.WriteLineAsync(new string('a', 64));
            }
        }

        UpdateException ex = await Should.ThrowAsync<UpdateException>(() => MalwareBazaarSource.ReadLinesAsync(zipPath, Ct, maxUncompressedBytes: 512));
        ex.Message.ShouldContain("boyut sınırını aşıyor");
    }

    [Fact]
    public async Task MalwareBazaar_rejects_csv_exceeding_max_line_limit()
    {
        string csvPath = _temp.WriteFile("many.csv", string.Join('\n', Enumerable.Repeat("a", 50)));

        UpdateException ex = await Should.ThrowAsync<UpdateException>(() => MalwareBazaarSource.ReadLinesAsync(csvPath, Ct, maxLines: 10));
        ex.Message.ShouldContain("satır sayısı");
    }
}