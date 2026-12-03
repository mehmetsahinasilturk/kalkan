using System.Security.Cryptography;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Engines.Hash;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Engines;

public sealed class HashEngineTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ScanOrchestrator CreateOrchestrator()
        => new([new HashEngine(new HashDatabaseBuilder().AddBuiltIns().Build())], new StreamingSha256Hasher());

    [Fact]
    public void Runtime_assembled_eicar_matches_published_sha256()
    {
        // Hem test örneğinin doğru birleştirildiğini hem de yerleşik sabitin doğru olduğunu kanıtlar.
        byte[] eicar = TestSamples.EicarBytes();

        eicar.Length.ShouldBe(68);
        Sha256Hash.FromBytes(SHA256.HashData(eicar)).ShouldBe(BuiltInSignatures.EicarSha256);
    }

    [Fact]
    public async Task Detects_eicar_from_memory_through_full_pipeline()
    {
        FileScanResult result = await CreateOrchestrator().ScanBytesAsync("bellek:eicar.com", TestSamples.EicarBytes(), new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Malicious);
        result.ThreatName.ShouldBe(BuiltInSignatures.EicarThreatName);
        result.PrimaryDetection!.EngineName.ShouldBe("Hash");
        result.MaxSeverity.ShouldBe(Severity.Low);
    }

    [Fact]
    public async Task Detects_harmless_test_signature()
    {
        FileScanResult result = await CreateOrchestrator().ScanBytesAsync("test.txt", BuiltInSignatures.HarmlessTestBytes, new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Malicious);
        result.ThreatName.ShouldBe(BuiltInSignatures.HarmlessTestThreatName);
    }

    [Fact]
    public async Task Unknown_content_is_clean()
    {
        FileScanResult result = await CreateOrchestrator().ScanBytesAsync("temiz.bin", TestSamples.RandomBytes(4096), new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Clean);
        result.Findings.ShouldHaveSingleItem().Result.ShouldBe(EngineResult.Clean);
    }

    [Fact]
    public async Task Known_limitation_eicar_variant_with_trailing_whitespace_is_not_caught_by_hash_alone()
    {
        // EICAR standardı sonda 128 bayta kadar boşluğa izin verir. Hash eşleşmesi tek bayt farkında bozulur.
        // Bu sınırlama bilerek belgelenmiştir; 2. Aşamada ClamAV motoru bu varyantı yakalayacak.
        byte[] variant = [.. TestSamples.EicarBytes(), .. " \r\n"u8];

        FileScanResult result = await CreateOrchestrator().ScanBytesAsync("eicar-varyant.com", variant, new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Clean);
    }
}
