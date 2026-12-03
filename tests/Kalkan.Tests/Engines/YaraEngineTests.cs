using System.Text;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Engines.Hash;
using Kalkan.Engines.Yara;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Engines;

/// <summary>
/// YARA-X motoru testleri. Yerel kitaplık yoksa atlanır; CI'da <c>KALKAN_REQUIRE_NATIVE=1</c> ile zorunludur.
/// </summary>
public sealed class YaraEngineTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private static async Task<YaraEngine> CreateAsync(params YaraRuleSource[] sources)
    {
        TestTargets.RequireYara();
        var engine = new YaraEngine(sources.Length == 0 ? BuiltInYaraRules.All : sources);
        await engine.InitializeAsync(TestContext.Current.CancellationToken);
        return engine;
    }

    /// <summary>EICAR kuralı çalışma anında, onaltılık (hex) dizge olarak üretilir; EICAR metni kaynakta bütün halde yer almaz.</summary>
    private static YaraRuleSource EicarRule()
    {
        string hex = Convert.ToHexString(TestSamples.EicarBytes());
        string pattern = string.Join(' ', Enumerable.Range(0, hex.Length / 2).Select(i => hex.Substring(i * 2, 2)));
        return new YaraRuleSource("test:eicar", "test", $$"""
            rule Test_EICAR
            {
                meta:
                    severity = "low"
                    threat_name = "Test.EICAR.Yara"
                strings:
                    $eicar = { {{pattern}} }
                condition:
                    $eicar at 0
            }
            """);
    }

    [Fact]
    public async Task Builtin_rule_detects_harmless_test_signature()
    {
        using YaraEngine engine = await CreateAsync();

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(BuiltInSignatures.HarmlessTestBytes), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Detected);
        result.ThreatName.ShouldBe(BuiltInYaraRules.HarmlessTestThreatName);
        result.Severity.ShouldBe(Severity.Low);
    }

    [Fact]
    public async Task Yara_catches_modified_variant_that_hash_engine_misses()
    {
        // Sonuna metin eklenmiş kopya: SHA-256 değişir (hash motoru kaçırır) ama içerik kuralı yakalar.
        byte[] variant = [.. BuiltInSignatures.HarmlessTestBytes, .. "ek satir\r\n"u8.ToArray()];
        var hashEngine = new HashEngine(new HashDatabaseBuilder().AddBuiltIns().Build());
        using YaraEngine yara = await CreateAsync();

        EngineResult hashResult = await hashEngine.ScanAsync(TestTargets.FromBytes(variant), TestContext.Current.CancellationToken);
        EngineResult yaraResult = await yara.ScanAsync(TestTargets.FromBytes(variant), TestContext.Current.CancellationToken);

        hashResult.Kind.ShouldBe(EngineResultKind.Clean);
        yaraResult.Kind.ShouldBe(EngineResultKind.Detected);
    }

    [Fact]
    public async Task Builtin_rule_does_not_match_when_marker_is_not_at_start()
    {
        // Kalkan'ın kendi DLL'i bu metni sabit olarak içerir; "at 0" koşulu kendini tespit etmeyi önler.
        byte[] embedded = [.. "MZ başlık"u8.ToArray(), .. BuiltInSignatures.HarmlessTestBytes];
        using YaraEngine engine = await CreateAsync();

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(embedded), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Clean);
    }

    [Fact]
    public async Task Runtime_built_rule_detects_eicar_in_memory()
    {
        using YaraEngine engine = await CreateAsync(EicarRule());

        EngineResult eicar = await engine.ScanAsync(TestTargets.FromBytes(TestSamples.EicarBytes()), TestContext.Current.CancellationToken);
        EngineResult clean = await engine.ScanAsync(TestTargets.FromBytes(TestSamples.RandomBytes(1024)), TestContext.Current.CancellationToken);

        eicar.Kind.ShouldBe(EngineResultKind.Detected);
        eicar.ThreatName.ShouldBe("Test.EICAR.Yara");
        clean.Kind.ShouldBe(EngineResultKind.Clean);
    }

    [Fact]
    public async Task Disk_file_with_unicode_path_is_scanned_by_path()
    {
        string path = _temp.WriteFile(@"klasör şğü\test dosyası.txt", BuiltInSignatures.HarmlessTestBytes);
        using YaraEngine engine = await CreateAsync();

        EngineResult result = await engine.ScanAsync(TestTargets.FromFile(path), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Detected, result.Message);
    }

    [Fact]
    public async Task Broken_rule_file_does_not_prevent_other_rules_from_loading()
    {
        TestTargets.RequireYara();
        var broken = new YaraRuleSource("test:bozuk", "bozuk", "rule Bozuk { condition: tanimsiz_degisken }");
        using var engine = new YaraEngine([broken, .. BuiltInYaraRules.All]);
        await engine.InitializeAsync(TestContext.Current.CancellationToken);

        engine.CompileIssues.ShouldHaveSingleItem().Origin.ShouldBe("test:bozuk");
        engine.RuleCount.ShouldBe(1);
        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(BuiltInSignatures.HarmlessTestBytes), TestContext.Current.CancellationToken);
        result.Kind.ShouldBe(EngineResultKind.Detected);
    }

    [Fact]
    public async Task Initialization_fails_when_no_rule_compiles()
    {
        TestTargets.RequireYara();
        using var engine = new YaraEngine([new YaraRuleSource("test:bozuk", "bozuk", "bu bir kural değil")]);

        var ex = await Should.ThrowAsync<InvalidOperationException>(() => engine.InitializeAsync(TestContext.Current.CancellationToken));
        ex.Message.ShouldContain("Derlenebilen YARA kuralı yok");
    }

    [Fact]
    public async Task Low_score_rules_are_suspicious_not_detections()
    {
        var hunting = new YaraRuleSource("test:hunting", "hunting", """
            rule Hunting_Generic
            {
                meta:
                    score = 40
                strings:
                    $a = "KALKAN-HARMLESS"
                condition:
                    $a
            }
            """);
        using YaraEngine engine = await CreateAsync(hunting);

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(BuiltInSignatures.HarmlessTestBytes), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Suspicious);
        result.Score.ShouldBe(40);
    }

    [Fact]
    public async Task Same_rule_name_in_different_files_does_not_conflict()
    {
        const string rule = "rule Ayni_Ad { strings: $a = \"KALKAN-HARMLESS\" condition: $a }";
        using YaraEngine engine = await CreateAsync(
            new YaraRuleSource("a.yar", "a", rule),
            new YaraRuleSource("b.yar", "b", rule));

        engine.RuleCount.ShouldBe(2);
        engine.CompileIssues.ShouldBeEmpty();
    }

    [Fact]
    public async Task Includes_are_disabled_for_safety()
    {
        string secret = _temp.WriteFile("gizli.yar", "rule Gizli { condition: true }");
        var including = new YaraRuleSource("test:include", "inc", $"include \"{secret.Replace("\\", "\\\\", StringComparison.Ordinal)}\"\nrule X {{ condition: true }}");
        TestTargets.RequireYara();
        using var engine = new YaraEngine([including, .. BuiltInYaraRules.All]);
        await engine.InitializeAsync(TestContext.Current.CancellationToken);

        engine.CompileIssues.ShouldHaveSingleItem().Origin.ShouldBe("test:include");
    }

    [Fact]
    public async Task Parallel_scans_share_rules_with_pooled_scanners()
    {
        using YaraEngine engine = await CreateAsync();
        byte[] harmless = BuiltInSignatures.HarmlessTestBytes;
        byte[] clean = Encoding.ASCII.GetBytes("temiz içerik");

        EngineResult[] results = await Task.WhenAll(Enumerable.Range(0, 200).Select(i => Task.Run(async () =>
            await engine.ScanAsync(TestTargets.FromBytes(i % 2 == 0 ? harmless : clean), TestContext.Current.CancellationToken))));

        for (int i = 0; i < results.Length; i++)
        {
            results[i].Kind.ShouldBe(i % 2 == 0 ? EngineResultKind.Detected : EngineResultKind.Clean);
        }
    }

    [Fact]
    public async Task Oversized_target_is_not_scanned()
    {
        TestTargets.RequireYara();
        using var engine = new YaraEngine(BuiltInYaraRules.All, new YaraOptions { MaxFileBytes = 10 });
        await engine.InitializeAsync(TestContext.Current.CancellationToken);

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(BuiltInSignatures.HarmlessTestBytes), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.NotScanned);
    }

    [Fact]
    public void Namespace_names_are_sanitized()
    {
        YaraRuleSource.ToNamespace("signature-base v2.yar").ShouldBe("signature_base_v2_yar");
        YaraRuleSource.ToNamespace("2024_rules").ShouldBe("ns_2024_rules");
    }

    [Fact]
    public void Match_mapping_prefers_metadata_and_threshold()
    {
        var options = new YaraOptions();
        YaraEngine.ToEngineResult([], options).Kind.ShouldBe(EngineResultKind.Clean);

        EngineResult noScore = YaraEngine.ToEngineResult([new YaraMatch("ns", "Kural", null, null, null)], options);
        noScore.Kind.ShouldBe(EngineResultKind.Detected);
        noScore.ThreatName.ShouldBe("YARA.Kural");
        noScore.Severity.ShouldBe(Severity.High);

        EngineResult mixed = YaraEngine.ToEngineResult(
            [new YaraMatch("ns", "Dusuk", 30, null, null), new YaraMatch("ns", "Kritik", 90, Severity.Critical, "Fam.X")],
            options);
        mixed.Kind.ShouldBe(EngineResultKind.Detected);
        mixed.ThreatName.ShouldBe("Fam.X");
        mixed.Severity.ShouldBe(Severity.Critical);

        EngineResult suspicious = YaraEngine.ToEngineResult(
            [new YaraMatch("ns", "A", 50, null, null), new YaraMatch("ns", "B", 60, null, null)], options);
        suspicious.Kind.ShouldBe(EngineResultKind.Suspicious);
        suspicious.Score.ShouldBe(100);
    }
}
