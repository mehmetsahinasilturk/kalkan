using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Core.Trust;
using Kalkan.Engines.Trust;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Engines;

/// <summary>Güven katmanı: karar düzeltme kuralları, gerçek Windows imza doğrulaması ve orkestratör entegrasyonu.</summary>
public sealed class TrustTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Theory]
    [InlineData(Verdict.Suspicious, TrustLevel.MicrosoftSigned, Verdict.Clean)]
    [InlineData(Verdict.Suspicious, TrustLevel.TrustedPublisher, Verdict.Clean)]
    [InlineData(Verdict.Suspicious, TrustLevel.NotSigned, Verdict.Suspicious)]
    [InlineData(Verdict.Suspicious, TrustLevel.InvalidSignature, Verdict.Suspicious)]
    [InlineData(Verdict.Malicious, TrustLevel.MicrosoftSigned, Verdict.Suspicious)]
    [InlineData(Verdict.Malicious, TrustLevel.TrustedPublisher, Verdict.Malicious)]
    [InlineData(Verdict.Malicious, TrustLevel.NotSigned, Verdict.Malicious)]
    [InlineData(Verdict.Malicious, TrustLevel.Unknown, Verdict.Malicious)]
    public void Trust_adjustment_rules(Verdict input, TrustLevel level, Verdict expected)
    {
        (Verdict verdict, string? note) = VerdictAggregator.ApplyTrust(input, new FileTrust(level, "Yayıncı"));

        verdict.ShouldBe(expected);
        (note is not null).ShouldBe(verdict != input);
    }

    [Fact]
    public void Microsoft_runtime_file_is_microsoft_signed()
    {
        string path = typeof(object).Assembly.Location; // System.Private.CoreLib.dll, Microsoft tarafından gömülü imzalı.

        FileTrust trust = new AuthenticodeTrustProvider().Evaluate(path);

        trust.Level.ShouldBe(TrustLevel.MicrosoftSigned, trust.Publisher);
        trust.Publisher.ShouldBe("Microsoft Corporation");
        trust.ViaCatalog.ShouldBeFalse();
    }

    [Fact]
    public void Windows_system_file_is_microsoft_signed_via_embedded_or_catalog()
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "kernel32.dll");

        FileTrust trust = new AuthenticodeTrustProvider().Evaluate(path);

        trust.Level.ShouldBe(TrustLevel.MicrosoftSigned, $"{trust.Publisher} katalog={trust.ViaCatalog}");
    }

    [Fact]
    public void Tampered_signed_file_has_invalid_signature()
    {
        string copy = Path.Combine(_temp.Path, "kopya.dll");
        File.Copy(typeof(object).Assembly.Location, copy);
        new AuthenticodeTrustProvider().Evaluate(copy).Level.ShouldBe(TrustLevel.MicrosoftSigned, "kopya hâlâ geçerli imzalı olmalı");

        using (var stream = new FileStream(copy, FileMode.Open, FileAccess.ReadWrite))
        {
            stream.Position = stream.Length / 2;
            int original = stream.ReadByte();
            stream.Position--;
            stream.WriteByte((byte)(original ^ 0xFF));
        }

        new AuthenticodeTrustProvider().Evaluate(copy).Level.ShouldBe(TrustLevel.InvalidSignature);
    }

    [Fact]
    public void Unsigned_files_are_reported_as_not_signed()
    {
        string pe = _temp.WriteFile("imzasiz.exe", new TestPeBuilder().Section(".text", TestPeBuilder.Code, TestPeBuilder.PlainCode(4096)).Build());
        string text = _temp.WriteFile("metin.txt", "imza yok");

        var provider = new AuthenticodeTrustProvider();
        provider.Evaluate(pe).Level.ShouldBe(TrustLevel.NotSigned);
        provider.Evaluate(text).Level.ShouldBe(TrustLevel.NotSigned);
        provider.Evaluate(Path.Combine(_temp.Path, "yok.exe")).Level.ShouldBe(TrustLevel.Unknown);
    }

    private sealed class FixedTrust(FileTrust trust) : IFileTrustProvider
    {
        public int Calls { get; private set; }

        public FileTrust Evaluate(string filePath)
        {
            Calls++;
            return trust;
        }
    }

    private static async Task<FileScanResult> ScanWithAsync(string path, EngineResult engineResult, FixedTrust trust)
    {
        var orchestrator = new ScanOrchestrator([new FakeEngine("Test", scan: (_, _) => ValueTask.FromResult(engineResult))], new StreamingSha256Hasher(), trustProvider: trust);
        return await orchestrator.ScanFileAsync(path, new ScanOptions(), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Orchestrator_suppresses_heuristic_alarm_on_signed_file()
    {
        string path = _temp.WriteFile("imzali.exe", "x");
        var trust = new FixedTrust(new FileTrust(TrustLevel.TrustedPublisher, "Örnek Yazılım A.Ş."));

        FileScanResult result = await ScanWithAsync(path, EngineResult.Suspicious(80, ["test"]), trust);

        result.Verdict.ShouldBe(Verdict.Clean);
        result.Note!.ShouldContain("Örnek Yazılım");
        result.Trust!.Level.ShouldBe(TrustLevel.TrustedPublisher);
    }

    [Fact]
    public async Task Orchestrator_downgrades_detection_on_microsoft_signed_file_but_keeps_name()
    {
        string path = _temp.WriteFile("sistem.dll", "x");
        var trust = new FixedTrust(new FileTrust(TrustLevel.MicrosoftSigned, "Microsoft Corporation", ViaCatalog: true));

        FileScanResult result = await ScanWithAsync(path, EngineResult.Detected("YARA.Bir.Kural", Severity.High), trust);

        result.Verdict.ShouldBe(Verdict.Suspicious);
        result.ThreatName.ShouldBe("YARA.Bir.Kural");
        result.Note!.ShouldContain("otomatik işlem yapılmaz");
    }

    [Fact]
    public async Task Clean_files_never_pay_for_signature_verification()
    {
        string path = _temp.WriteFile("temiz.txt", "x");
        var trust = new FixedTrust(new FileTrust(TrustLevel.NotSigned));

        FileScanResult result = await ScanWithAsync(path, EngineResult.Clean, trust);

        result.Verdict.ShouldBe(Verdict.Clean);
        trust.Calls.ShouldBe(0);
    }
}
