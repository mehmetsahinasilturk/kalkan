using Kalkan.Core.Detection;
using Kalkan.Core.Scanning;
using Kalkan.Engines.Hash;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Service;
using Kalkan.Tests.TestSupport;
using Kalkan.UI.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace Kalkan.Tests.Service;

/// <summary>
/// FAZ 4: Servis merkezli Scan Job API, sahip/yol yetkilendirmesi ve ServiceScanRunner uçtan uca testleri.
/// </summary>
public sealed class UnifiedScanJobTests : IDisposable
{
    private readonly TempDirectory _home = new();
    private readonly TempDirectory _work = new();

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        _home.Dispose();
        _work.Dispose();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<ProtectionCore> CreateInitializedCoreAsync()
    {
        var core = new ProtectionCore(new AppPaths(_home.Path), new KalkanSettings(), NullLoggerFactory.Instance, time: new FakeTimeProvider());
        await core.InitializeAsync(Ct);
        return core;
    }

    [Fact]
    public async Task ServiceScanRunner_scans_through_pipe_and_detects_harmless_test_file()
    {
        string threatFile = _work.WriteFile("ornek.txt", BuiltInSignatures.HarmlessTestBytes);
        _work.WriteFile("temiz.txt", "merhaba");

        string pipeName = "kalkan-job-" + Guid.NewGuid().ToString("N");
        using ProtectionCore core = await CreateInitializedCoreAsync();
        using var jobs = new ScanJobManager(core);
        using var server = new PipeServer(
            core, _ => true, () => true, _ => Task.CompletedTask, NullLogger.Instance, pipeName,
            isAdministrator: _ => false,
            scanJobs: jobs,
            getCallerId: _ => "S-1-5-21-USER-A",
            canCallerReadPaths: (_, _) => true);
        server.Start();

        var gateway = new PipeServiceGateway(new ServiceClient(pipeName, TimeSpan.FromSeconds(5)));
        var fallback = new ThrowingScanRunner();
        var runner = new ServiceScanRunner(gateway, fallback, TimeSpan.FromMilliseconds(20));

        ScanSummary summary = await runner.RunAsync([_work.Path], new Progress<ScanProgress>(), Ct);

        summary.FilesScanned.ShouldBe(2);
        summary.Threats.ShouldHaveSingleItem().Path.ShouldBe(threatFile);
        summary.Threats[0].Verdict.ShouldBe(Verdict.Malicious);
        summary.Threats[0].ThreatName.ShouldBe(BuiltInSignatures.HarmlessTestThreatName);
    }

    [Fact]
    public async Task StartScanJob_denies_caller_without_read_access_to_path()
    {
        string pipeName = "kalkan-job-acl-" + Guid.NewGuid().ToString("N");
        using ProtectionCore core = await CreateInitializedCoreAsync();
        using var jobs = new ScanJobManager(core);
        using var server = new PipeServer(
            core, _ => true, () => true, _ => Task.CompletedTask, NullLogger.Instance, pipeName,
            isAdministrator: _ => false,
            scanJobs: jobs,
            getCallerId: _ => "S-1-5-21-USER-A",
            canCallerReadPaths: (_, _) => false);
        server.Start();

        var client = new ServiceClient(pipeName, TimeSpan.FromSeconds(5));
        IpcResponse res = await client.SendAsync(new IpcRequest { Command = IpcCommands.StartScanJob, Paths = [_work.Path] }, Ct);

        res.Ok.ShouldBeFalse();
        res.Error!.ShouldContain("yetkiniz yok");
    }

    [Fact]
    public async Task Other_non_admin_user_cannot_read_or_cancel_someone_elses_scan_job()
    {
        _work.WriteFile("a.txt", "temiz");
        using ProtectionCore core = await CreateInitializedCoreAsync();
        using var jobs = new ScanJobManager(core);

        (ScanJobSnapshot? job, string? err) = jobs.Start([_work.Path], "S-1-5-21-USER-A");
        err.ShouldBeNull();
        job.ShouldNotBeNull();

        (ScanJobSnapshot? otherRead, string? readErr) = jobs.Get(job.JobId, "S-1-5-21-USER-B", isAdmin: false);
        otherRead.ShouldBeNull();
        readErr!.ShouldContain("yetkiniz yok");

        (ScanJobSnapshot? otherCancel, string? cancelErr) = jobs.Cancel(job.JobId, "S-1-5-21-USER-B", isAdmin: false);
        otherCancel.ShouldBeNull();
        cancelErr!.ShouldContain("yetkiniz yok");

        (ScanJobSnapshot? adminRead, string? adminErr) = jobs.Get(job.JobId, "S-1-5-21-ADMIN", isAdmin: true);
        adminErr.ShouldBeNull();
        adminRead.ShouldNotBeNull();
    }

    [Fact]
    public async Task ServiceScanRunner_falls_back_when_service_is_unavailable()
    {
        string unusedPipe = "kalkan-down-" + Guid.NewGuid().ToString("N");
        var gateway = new PipeServiceGateway(new ServiceClient(unusedPipe, TimeSpan.FromMilliseconds(200)));
        var fallback = new FixedScanRunner();
        var runner = new ServiceScanRunner(gateway, fallback, TimeSpan.FromMilliseconds(20));

        ScanSummary summary = await runner.RunAsync([_work.Path], new Progress<ScanProgress>(), Ct);

        fallback.Called.ShouldBeTrue();
        summary.FilesScanned.ShouldBe(7);
    }

    private sealed class ThrowingScanRunner : IScanRunner
    {
        public Task<ScanSummary> RunAsync(IReadOnlyList<string> paths, IProgress<ScanProgress> progress, CancellationToken cancellationToken)
            => throw new InvalidOperationException("Servis ayaktayken fallback çalışmamalı.");
    }

    private sealed class FixedScanRunner : IScanRunner
    {
        public bool Called { get; private set; }

        public Task<ScanSummary> RunAsync(IReadOnlyList<string> paths, IProgress<ScanProgress> progress, CancellationToken cancellationToken)
        {
            Called = true;
            return Task.FromResult(new ScanSummary(DateTimeOffset.UtcNow, TimeSpan.Zero, 7, 0, 100, 0, [], [], 0, false));
        }
    }
}