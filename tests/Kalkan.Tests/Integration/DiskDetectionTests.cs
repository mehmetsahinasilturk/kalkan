using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Engines.Hash;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Integration;

/// <summary>Gerçek dosyalarla uçtan uca tespit testleri (hash motoru + orkestratör + disk).</summary>
public sealed class DiskDetectionTests
{
    /// <summary>EICAR'ı diske yazmak için Defender istisnası verilmiş klasörü gösteren ortam değişkeni.</summary>
    public const string EicarDirVariable = "KALKAN_EICAR_DIR";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ScanOrchestrator CreateOrchestrator()
        => new([new HashEngine(new HashDatabaseBuilder().AddBuiltIns().Build())], new StreamingSha256Hasher());

    [Fact]
    public async Task Harmless_test_file_on_disk_is_found_among_clean_files()
    {
        using var temp = new TempDirectory();
        for (int i = 0; i < 20; i++)
        {
            temp.WriteFile($@"belgeler\dosya{i}.txt", TestSamples.RandomBytes(1000, seed: i));
        }

        string planted = temp.WriteFile(@"indirilenler\ic\ice\kalkan-test.txt", BuiltInSignatures.HarmlessTestBytes);

        ScanSummary summary = await CreateOrchestrator().ScanPathsAsync([temp.Path], new ScanOptions(), cancellationToken: Ct);

        summary.FilesScanned.ShouldBe(21);
        FileScanResult threat = summary.Threats.ShouldHaveSingleItem();
        threat.Path.ShouldBe(planted);
        threat.ThreatName.ShouldBe(BuiltInSignatures.HarmlessTestThreatName);
        File.Exists(planted).ShouldBeTrue("1. Aşamada Kalkan dosyaları taşımaz veya silmez.");
    }

    [Fact]
    public async Task Eicar_file_on_disk_is_detected_when_opt_in_folder_is_configured()
    {
        string? folder = Environment.GetEnvironmentVariable(EicarDirVariable);
        Assert.SkipWhen(
            string.IsNullOrWhiteSpace(folder),
            $"{EicarDirVariable} tanımlı değil. Defender'da istisna verilmiş bir klasör ayarlayarak bu testi etkinleştirebilirsiniz (README > Testler).");

        Directory.CreateDirectory(folder!);
        string path = Path.Combine(folder!, $"eicar-{Guid.NewGuid():N}.com");
        try
        {
            try
            {
                await File.WriteAllBytesAsync(path, TestSamples.EicarBytes(), Ct);
                await Task.Delay(500, Ct); // Defender'a tepki verme fırsatı.
            }
            catch (IOException)
            {
                Assert.Skip("Windows Defender EICAR dosyasının yazılmasını engelledi; klasör istisnasını kontrol edin.");
            }

            Assert.SkipUnless(File.Exists(path), "Windows Defender EICAR dosyasını kaldırdı; klasör istisnasını kontrol edin.");

            FileScanResult result = await CreateOrchestrator().ScanFileAsync(path, new ScanOptions(), Ct);

            result.ThreatName.ShouldBe(BuiltInSignatures.EicarThreatName);
        }
        finally
        {
            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
