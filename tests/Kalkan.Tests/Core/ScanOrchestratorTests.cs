using System.Collections.Concurrent;
using System.Security.Cryptography;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Core;

public sealed class ScanOrchestratorTests
{
    private static readonly ScanOptions s_defaults = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ScanOrchestrator Create(params IScanEngine[] engines) => new(engines, new StreamingSha256Hasher());

    [Fact]
    public void Requires_at_least_one_engine_and_unique_names()
    {
        Should.Throw<ArgumentException>(() => Create());
        Should.Throw<ArgumentException>(() => Create(new FakeEngine("A"), new FakeEngine("a")));
    }

    [Fact]
    public async Task Engines_run_from_cheap_to_expensive()
    {
        var log = new ConcurrentQueue<string>();
        ScanOrchestrator orchestrator = Create(
            new FakeEngine("Pahali", EngineCost.Expensive, callLog: log),
            new FakeEngine("Ucuz", EngineCost.Cheap, callLog: log),
            new FakeEngine("Orta", EngineCost.Medium, callLog: log));

        await orchestrator.ScanBytesAsync("x", [1, 2, 3], s_defaults, Ct);

        log.ShouldBe(["Ucuz", "Orta", "Pahali"]);
    }

    [Fact]
    public async Task Detection_short_circuits_more_expensive_engines_by_default()
    {
        var expensive = new FakeEngine("Pahali", EngineCost.Expensive);
        ScanOrchestrator orchestrator = Create(FakeEngine.Detecting("Hash", "Test.Bad"), expensive);

        FileScanResult result = await orchestrator.ScanBytesAsync("x", [1], s_defaults, Ct);

        result.Verdict.ShouldBe(Verdict.Malicious);
        result.ThreatName.ShouldBe("Test.Bad");
        result.PrimaryDetection!.EngineName.ShouldBe("Hash");
        expensive.CallCount.ShouldBe(0);
    }

    [Fact]
    public async Task All_engines_run_when_short_circuit_is_disabled()
    {
        var expensive = new FakeEngine("Pahali", EngineCost.Expensive);
        ScanOrchestrator orchestrator = Create(FakeEngine.Detecting("Hash", "Test.Bad"), expensive);

        FileScanResult result = await orchestrator.ScanBytesAsync("x", [1], new ScanOptions { StopOnFirstDetection = false }, Ct);

        result.Findings.Count.ShouldBe(2);
        expensive.CallCount.ShouldBe(1);
    }

    [Fact]
    public async Task Engine_exception_is_isolated_and_reported_as_failure()
    {
        ScanOrchestrator orchestrator = Create(FakeEngine.Throwing("Bozuk"), new FakeEngine("Saglam", EngineCost.Medium));

        FileScanResult result = await orchestrator.ScanBytesAsync("x", [1], s_defaults, Ct);

        result.Verdict.ShouldBe(Verdict.Clean);
        result.Findings[0].Result.Kind.ShouldBe(EngineResultKind.Failed);
        result.Findings[0].Result.Message!.ShouldContain("motor çöktü");
        result.Findings[1].Result.Kind.ShouldBe(EngineResultKind.Clean);
    }

    [Fact]
    public async Task Slow_engine_times_out_without_stopping_the_scan()
    {
        var slow = new FakeEngine("Yavas", scan: async (_, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return EngineResult.Clean;
        });
        ScanOrchestrator orchestrator = Create(slow);

        FileScanResult result = await orchestrator.ScanBytesAsync(
            "x", [1], new ScanOptions { PerEngineTimeout = TimeSpan.FromMilliseconds(100) }, Ct);

        result.Verdict.ShouldBe(Verdict.Error);
        result.Findings.ShouldHaveSingleItem().Result.Message!.ShouldContain("Zaman aşımı");
    }

    [Fact]
    public async Task Engine_that_fails_to_initialize_is_disabled_and_others_continue()
    {
        var healthy = new FakeEngine("Saglam");
        ScanOrchestrator orchestrator = Create(new FakeEngine("ClamAV", initError: new IOException("clamd yok")), healthy);

        await orchestrator.InitializeAsync(Ct);

        orchestrator.ActiveEngines.ShouldBe([healthy]);
        orchestrator.DisabledEngines.ShouldHaveSingleItem().Engine.ShouldBe("ClamAV");
    }

    [Fact]
    public async Task Throws_when_no_engine_can_initialize()
    {
        ScanOrchestrator orchestrator = Create(new FakeEngine("A", initError: new IOException("yok")));

        await Should.ThrowAsync<InvalidOperationException>(() => orchestrator.InitializeAsync(Ct));
    }

    [Fact]
    public async Task Engines_receive_precomputed_sha256_and_readable_content()
    {
        using var temp = new TempDirectory();
        byte[] content = TestSamples.RandomBytes(5000);
        string file = temp.WriteFile("a.bin", content);
        byte[]? readBack = null;
        var engine = new FakeEngine("Okuyucu", scan: async (target, ct) =>
        {
            await using Stream s = target.OpenRead();
            using var ms = new MemoryStream();
            await s.CopyToAsync(ms, ct);
            readBack = ms.ToArray();
            return EngineResult.Clean;
        });

        FileScanResult result = await Create(engine).ScanFileAsync(file, s_defaults, Ct);

        engine.Targets.ShouldHaveSingleItem().Sha256.ShouldBe(Sha256Hash.FromBytes(SHA256.HashData(content)));
        result.Sha256.ShouldBe(Sha256Hash.FromBytes(SHA256.HashData(content)));
        readBack.ShouldBe(content);
    }

    [Fact]
    public async Task Scans_every_file_exactly_once_in_parallel()
    {
        using var temp = new TempDirectory();
        for (int i = 0; i < 500; i++)
        {
            temp.WriteFile($@"d{i % 10}\f{i}.bin", TestSamples.RandomBytes(64, seed: i));
        }

        var engine = new FakeEngine("Sayac");
        var progressReports = 0;
        var progress = new SynchronousProgress<ScanProgress>(_ => Interlocked.Increment(ref progressReports));

        ScanSummary summary = await Create(engine).ScanPathsAsync([temp.Path], new ScanOptions { MaxDegreeOfParallelism = 8 }, progress, Ct);

        summary.FilesScanned.ShouldBe(500);
        summary.BytesScanned.ShouldBe(500 * 64);
        summary.Threats.ShouldBeEmpty();
        summary.WasCancelled.ShouldBeFalse();
        engine.CallCount.ShouldBe(500);
        engine.Targets.Select(t => t.FilePath).Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(500);
        progressReports.ShouldBe(500);
    }

    [Fact]
    public async Task Files_over_size_limit_are_skipped_without_running_engines()
    {
        using var temp = new TempDirectory();
        temp.WriteFile("kucuk.bin", new byte[100]);
        temp.WriteFile("buyuk.bin", new byte[2 * 1024 * 1024]);
        var engine = new FakeEngine("E");

        ScanSummary summary = await Create(engine).ScanPathsAsync([temp.Path], new ScanOptions { MaxFileSizeBytes = 1024 * 1024 }, cancellationToken: Ct);

        summary.FilesScanned.ShouldBe(1);
        summary.FilesSkipped.ShouldBe(1);
        summary.Issues.ShouldHaveSingleItem().Message.ShouldContain("Boyut sınırı");
        engine.CallCount.ShouldBe(1);
    }

    [Fact]
    public async Task Exclusively_locked_file_is_skipped_not_failed()
    {
        using var temp = new TempDirectory();
        string file = temp.WriteFile("kilitli.bin", "x");
        await using var lockHandle = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        FileScanResult result = await Create(new FakeEngine("E")).ScanFileAsync(file, s_defaults, Ct);

        result.Verdict.ShouldBe(Verdict.Skipped);
        result.Note!.ShouldContain("açılamadı");
    }

    [Fact]
    public async Task Cancellation_returns_partial_summary()
    {
        using var temp = new TempDirectory();
        for (int i = 0; i < 200; i++)
        {
            temp.WriteFile($"f{i}.bin", [(byte)i]);
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var engine = new FakeEngine("Yavas", scan: async (_, ct) =>
        {
            await Task.Delay(10, ct);
            return EngineResult.Clean;
        });
        cts.CancelAfter(TimeSpan.FromMilliseconds(150));

        ScanSummary summary = await Create(engine).ScanPathsAsync([temp.Path], new ScanOptions { MaxDegreeOfParallelism = 2 }, cancellationToken: cts.Token);

        summary.WasCancelled.ShouldBeTrue();
        summary.FilesScanned.ShouldBeLessThan(200);
    }

    [Fact]
    public async Task Invalid_options_are_rejected()
    {
        await Should.ThrowAsync<ArgumentOutOfRangeException>(() =>
            Create(new FakeEngine("E")).ScanPathsAsync(["."], new ScanOptions { MaxDegreeOfParallelism = 0 }, cancellationToken: Ct));
    }

    /// <summary><see cref="Progress{T}"/> senkronizasyon bağlamına gönderir; testte anında çağrı gerekiyor.</summary>
    private sealed class SynchronousProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }
}
