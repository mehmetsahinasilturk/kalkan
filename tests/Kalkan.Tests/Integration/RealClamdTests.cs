using Kalkan.Core.Engines;
using Kalkan.Engines.ClamAV;
using Kalkan.Engines.Hash;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Integration;

/// <summary>
/// Gerçek clamd ile uçtan uca test. <c>KALKAN_CLAMD</c> tanımlı değilse atlanır.
/// </summary>
/// <remarks>
/// CI, resmi ClamAV paketini indirip clamd'yi yalnızca test imzalarından oluşan küçük bir veritabanıyla başlatır
/// (EICAR ve Kalkan'ın zararsız test dosyası). Gerçek zararlı yazılım kullanılmaz; EICAR yalnızca bellekte
/// birleştirilir ve loopback soketinden gönderilir, diske yazılmaz.
/// </remarks>
public sealed class RealClamdTests
{
    private static ClamAvEngine CreateEngine()
    {
        string? endpoint = Environment.GetEnvironmentVariable(TestTargets.ClamdVariable);
        Assert.SkipWhen(string.IsNullOrWhiteSpace(endpoint), "KALKAN_CLAMD tanımlı değil; gerçek clamd testi atlandı.");
        return new ClamAvEngine(new ClamdClient(ClamdOptions.Parse(endpoint!)));
    }

    [Fact]
    public async Task Real_clamd_detects_eicar_in_memory()
    {
        ClamAvEngine engine = CreateEngine();
        await engine.InitializeAsync(TestContext.Current.CancellationToken);

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(TestSamples.EicarBytes()), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Detected, result.Message);
        result.ThreatName!.ShouldContain("Eicar", Case.Insensitive);
    }

    [Fact]
    public async Task Real_clamd_detects_harmless_test_signature_and_passes_clean_content()
    {
        ClamAvEngine engine = CreateEngine();
        await engine.InitializeAsync(TestContext.Current.CancellationToken);

        EngineResult harmless = await engine.ScanAsync(TestTargets.FromBytes(BuiltInSignatures.HarmlessTestBytes), TestContext.Current.CancellationToken);
        EngineResult clean = await engine.ScanAsync(TestTargets.FromBytes(TestSamples.RandomBytes(4096)), TestContext.Current.CancellationToken);

        harmless.Kind.ShouldBe(EngineResultKind.Detected, harmless.Message);
        clean.Kind.ShouldBe(EngineResultKind.Clean, clean.Message);
    }
}
