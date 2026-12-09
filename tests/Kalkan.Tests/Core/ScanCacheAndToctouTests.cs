using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Storage;
using Kalkan.Storage.Cache;
using Kalkan.Tests.TestSupport;
using Microsoft.Extensions.Time.Testing;

namespace Kalkan.Tests.Core;

/// <summary>
/// FAZ 5: Tarama önbelleği sahteciliği (timestomping), BypassCache ve TOCTOU dosya değişim tespiti testleri.
/// </summary>
public sealed class ScanCacheAndToctouTests : IDisposable
{
    private readonly TempDirectory _temp = new();
    private readonly KalkanDatabase _database;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 8, 21, 0, 0, TimeSpan.Zero));

    public ScanCacheAndToctouTests()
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
    public async Task Timestomped_file_with_same_size_and_timestamp_is_not_served_from_cache()
    {
        string file = _temp.WriteFile("belge.bin", "AAAAAAAA");
        DateTime fixedUtc = new(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(file, fixedUtc);

        var engine = new FakeEngine("YARA", EngineCost.Expensive);
        var orchestrator = new ScanOrchestrator([engine], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(Ct);
        var cache = new SqliteScanCache(_database, "damga-ts", _time);
        orchestrator.UseCache(cache);

        FileScanResult first = await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        cache.Flush();
        first.Verdict.ShouldBe(Verdict.Clean);
        engine.CallCount.ShouldBe(1);

        // Saldırgan aynı boyutta farklı içerik yazıp LastWriteTimeUtc'yi eski değere geri alır (timestomping).
        await File.WriteAllTextAsync(file, "BBBBBBBB", Ct);
        File.SetLastWriteTimeUtc(file, fixedUtc);

        FileScanResult second = await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        second.Verdict.ShouldBe(Verdict.Clean);
        engine.CallCount.ShouldBe(2, "Aynı boyut ve zaman damgasıyla değiştirilmiş dosya önbelleği atlatmamalı.");
    }

    [Fact]
    public async Task BypassCache_forces_full_rescan_for_unchanged_file()
    {
        string file = _temp.WriteFile("sabit.txt", "icerik");
        var engine = new FakeEngine("YARA", EngineCost.Expensive);
        var orchestrator = new ScanOrchestrator([engine], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(Ct);
        var cache = new SqliteScanCache(_database, "damga-bp", _time);
        orchestrator.UseCache(cache);

        await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        cache.Flush();
        engine.CallCount.ShouldBe(1);

        await orchestrator.ScanFileAsync(file, new ScanOptions { BypassCache = true }, Ct);
        engine.CallCount.ShouldBe(2);
    }

    [Fact]
    public async Task File_modified_mid_scan_is_detected_as_toctou_error_and_not_cached()
    {
        string file = _temp.WriteFile("yaris.bin", "ilk-icerik");
        var mutatingEngine = new FakeEngine("YARA", EngineCost.Expensive, scan: async (target, ct) =>
        {
            await File.WriteAllTextAsync(target.FilePath!, "degisen-icerik", ct);
            return EngineResult.Clean;
        });

        var orchestrator = new ScanOrchestrator([mutatingEngine], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(Ct);
        var cache = new SqliteScanCache(_database, "damga-toctou", _time);
        orchestrator.UseCache(cache);

        FileScanResult result = await orchestrator.ScanFileAsync(file, new ScanOptions(), Ct);
        cache.Flush();

        result.Verdict.ShouldBe(Verdict.Error);
        result.Coverage.ShouldBe(ScanCoverage.Failed);
        result.Note!.ShouldContain("TOCTOU");
        cache.IsKnownClean(file, new FileInfo(file).Length, File.GetLastWriteTimeUtc(file).Ticks, out _).ShouldBeFalse();
    }
}