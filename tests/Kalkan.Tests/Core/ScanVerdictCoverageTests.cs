using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Engines.ClamAV;
using Kalkan.Storage;
using Kalkan.Storage.Cache;
using Kalkan.Tests.TestSupport;
using Microsoft.Extensions.Time.Testing;

namespace Kalkan.Tests.Core;

/// <summary>
/// FAZ 2: Tarama kararı (Verdict) ve tarama kapsamı (ScanCoverage) bütünlüğü testleri.
/// </summary>
public sealed class ScanVerdictCoverageTests : IDisposable
{
    private readonly TempDirectory _temp = new();
    private readonly KalkanDatabase _database;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 8, 20, 0, 0, TimeSpan.Zero));

    public ScanVerdictCoverageTests()
    {
        _database = KalkanDatabase.Open(Path.Combine(_temp.Path, "kalkan.db"));
    }

    public void Dispose()
    {
        _database.ReleasePooledConnections();
        _temp.Dispose();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Scenario1_All_engines_succeed_clean_produces_Clean_and_Complete()
    {
        var orchestrator = new ScanOrchestrator(
            [new FakeEngine("Hash", EngineCost.Cheap), new FakeEngine("YARA", EngineCost.Expensive)],
            new StreamingSha256Hasher());

        FileScanResult result = await orchestrator.ScanBytesAsync("temiz.txt", "merhaba"u8.ToArray(), new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Clean);
        result.Coverage.ShouldBe(ScanCoverage.Complete);
    }

    [Fact]
    public async Task Scenario2_Yara_detection_produces_Malicious()
    {
        var orchestrator = new ScanOrchestrator(
            [new FakeEngine("Hash", EngineCost.Cheap), FakeEngine.Detecting("YARA", "YARA.Test.Rule", EngineCost.Expensive)],
            new StreamingSha256Hasher());

        FileScanResult result = await orchestrator.ScanBytesAsync("a.bin", [1, 2, 3], new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Malicious);
        result.ThreatName.ShouldBe("YARA.Test.Rule");
    }

    [Fact]
    public async Task Scenario3_ClamAv_detection_produces_Malicious()
    {
        var orchestrator = new ScanOrchestrator(
            [new FakeEngine("Hash", EngineCost.Cheap), FakeEngine.Detecting("ClamAV", "ClamAV.Test.Sig", EngineCost.Expensive)],
            new StreamingSha256Hasher());

        FileScanResult result = await orchestrator.ScanBytesAsync("a.bin", [1, 2, 3], new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Malicious);
        result.ThreatName.ShouldBe("ClamAV.Test.Sig");
    }

    [Fact]
    public async Task Scenario4_Hash_clean_while_all_content_engines_fail_returns_Error_not_Clean()
    {
        var orchestrator = new ScanOrchestrator(
            [
                new FakeEngine("Hash", EngineCost.Cheap),
                FakeEngine.Throwing("YARA", EngineCost.Expensive),
                FakeEngine.Throwing("ClamAV", EngineCost.Expensive),
            ],
            new StreamingSha256Hasher());

        FileScanResult result = await orchestrator.ScanBytesAsync("supheli.bin", [9, 8, 7], new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Error);
        result.Coverage.ShouldBe(ScanCoverage.Failed);
    }

    [Fact]
    public async Task Scenario5_All_content_engines_fail_returns_Error_and_Failed()
    {
        var orchestrator = new ScanOrchestrator(
            [FakeEngine.Throwing("YARA", EngineCost.Expensive), FakeEngine.Throwing("ClamAV", EngineCost.Expensive)],
            new StreamingSha256Hasher());

        FileScanResult result = await orchestrator.ScanBytesAsync("x.bin", [1], new ScanOptions(), Ct);

        result.Verdict.ShouldBe(Verdict.Error);
        result.Coverage.ShouldBe(ScanCoverage.Failed);
    }

    [Fact]
    public async Task Scenario6_Content_engine_timeout_with_only_Hash_clean_returns_Error_not_Clean()
    {
        var slowYara = new FakeEngine("YARA", EngineCost.Expensive, scan: async (_, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return EngineResult.Clean;
        });
        var orchestrator = new ScanOrchestrator([new FakeEngine("Hash", EngineCost.Cheap), slowYara], new StreamingSha256Hasher());

        FileScanResult result = await orchestrator.ScanBytesAsync(
            "x.bin", [1, 2], new ScanOptions { PerEngineTimeout = TimeSpan.FromMilliseconds(80) }, Ct);

        result.Verdict.ShouldBe(Verdict.Error);
        result.Coverage.ShouldBe(ScanCoverage.Failed);
    }

    [Fact]
    public async Task Scenario7_One_content_engine_not_scanned_others_clean_is_Partial_and_not_cached()
    {
        string file = _temp.WriteFile("kismi.txt", "icerik");
        var notScanned = new FakeEngine("ClamAV", EngineCost.Expensive, scan: (_, _) => ValueTask.FromResult(EngineResult.NotScanned("devre disi")));
        var yara = new FakeEngine("YARA", EngineCost.Expensive);
        var orchestrator = new ScanOrchestrator([new FakeEngine("Hash", EngineCost.Cheap), yara, notScanned], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(Ct);
        var cache = new SqliteScanCache(_database, "damga-1", _time);
        orchestrator.UseCache(cache);

        FileScanResult first = await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        cache.Flush();

        first.Verdict.ShouldBe(Verdict.Clean);
        first.Coverage.ShouldBe(ScanCoverage.Partial);
        cache.IsKnownClean(file, new FileInfo(file).Length, File.GetLastWriteTimeUtc(file).Ticks, out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Scenario8_Degraded_clamav_recovers_to_Healthy_and_coverage_becomes_Complete()
    {
        string file = _temp.WriteFile("kurtarma.txt", "temiz veri");
        await using var server = new ToggleableClamdServer(initiallyOnline: false);
        var clam = new ClamAvEngine(new ClamdClient(new ClamdOptions { Port = server.Port, CommandTimeout = TimeSpan.FromSeconds(5) }), allowDeferredConnect: true);
        var orchestrator = new ScanOrchestrator([new FakeEngine("Hash", EngineCost.Cheap), new FakeEngine("YARA", EngineCost.Expensive), clam], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(Ct);
        var cache = new SqliteScanCache(_database, "damga-r", _time);
        orchestrator.UseCache(cache);

        FileScanResult degraded = await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        cache.Flush();
        degraded.Coverage.ShouldBe(ScanCoverage.Partial);
        cache.IsKnownClean(file, new FileInfo(file).Length, File.GetLastWriteTimeUtc(file).Ticks, out _).ShouldBeFalse();

        server.SetOnline(true);
        (await clam.ProbeHealthAsync(Ct)).ShouldBeTrue();

        FileScanResult recovered = await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        cache.Flush();
        recovered.Verdict.ShouldBe(Verdict.Clean);
        recovered.Coverage.ShouldBe(ScanCoverage.Complete);
        cache.IsKnownClean(file, new FileInfo(file).Length, File.GetLastWriteTimeUtc(file).Ticks, out _).ShouldBeTrue();
    }

    [Fact]
    public async Task Scenario9_Signature_stamp_update_invalidates_previous_clean_cache()
    {
        string file = _temp.WriteFile("imza.txt", "veri");
        var yara = new FakeEngine("YARA", EngineCost.Expensive);
        var orchestrator = new ScanOrchestrator([new FakeEngine("Hash", EngineCost.Cheap), yara], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(Ct);

        var cacheV1 = new SqliteScanCache(_database, "damga-v1", _time);
        orchestrator.UseCache(cacheV1);
        await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        cacheV1.Flush();
        yara.CallCount.ShouldBe(1);

        var cacheV2 = new SqliteScanCache(_database, "damga-v2", _time);
        orchestrator.UseCache(cacheV2);
        await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        yara.CallCount.ShouldBe(2);
    }

    [Fact]
    public async Task Scenario10_Modified_file_invalidates_previous_scan_result()
    {
        string file = _temp.WriteFile("degisen.txt", "ilk");
        var yara = new FakeEngine("YARA", EngineCost.Expensive);
        var orchestrator = new ScanOrchestrator([new FakeEngine("Hash", EngineCost.Cheap), yara], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(Ct);
        var cache = new SqliteScanCache(_database, "damga-m", _time);
        orchestrator.UseCache(cache);

        await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        cache.Flush();
        yara.CallCount.ShouldBe(1);

        await File.WriteAllTextAsync(file, "degistirilmis-icerik", Ct);
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddMinutes(2));
        await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        yara.CallCount.ShouldBe(2);
    }
}