using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Core.Trust;
using Kalkan.Engines.Trust;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage;
using Kalkan.Storage.Quarantine;
using Microsoft.Extensions.Logging.Abstractions;

namespace Kalkan.UI.Services;

/// <summary>Arayüzden başlatılan, kullanıcı hesabıyla çalışan tarama (servis gerektirmez).</summary>
internal interface IScanRunner
{
    Task<ScanSummary> RunAsync(IReadOnlyList<string> paths, IProgress<ScanProgress> progress, CancellationToken cancellationToken);
}

/// <summary>CLI ile aynı motorları ve güven katmanını işlem içinde kurar.</summary>
internal sealed class InProcessScanRunner(AppPaths paths) : IScanRunner
{
    public async Task<ScanSummary> RunAsync(IReadOnlyList<string> scanPaths, IProgress<ScanProgress> progress, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(paths.Root);
        KalkanDatabase database = KalkanDatabase.Open(paths.DatabasePath);
        using EngineSetup engines = EngineSetup.Create(paths, Environment.GetEnvironmentVariable, database, new EngineSelection());
        var orchestrator = new ScanOrchestrator(
            engines.Engines,
            new StreamingSha256Hasher(),
            NullLogger<ScanOrchestrator>.Instance,
            new AuthenticodeTrustProvider());
        await orchestrator.InitializeAsync(cancellationToken);
        return await orchestrator.ScanPathsAsync(scanPaths, new ScanOptions(), progress, cancellationToken);
    }
}

/// <summary>
/// Taramayı birincil olarak Kalkan servisi (güncel YARA Forge + MalwareBazaar + ClamAV) üzerinden yürütür;
/// servis çalışmıyorsa süreç içi tarayıcıya düşer.
/// </summary>
internal sealed class ServiceScanRunner(IServiceGateway gateway, IScanRunner fallback, TimeSpan? pollInterval = null) : IScanRunner
{
    private readonly TimeSpan _pollInterval = pollInterval ?? TimeSpan.FromMilliseconds(250);

    public async Task<ScanSummary> RunAsync(IReadOnlyList<string> paths, IProgress<ScanProgress> progress, CancellationToken cancellationToken)
    {
        IpcResponse start;
        try
        {
            start = await gateway.SendAsync(new IpcRequest { Command = IpcCommands.StartScanJob, Paths = [.. paths.Select(Path.GetFullPath)] }, cancellationToken);
        }
        catch (ServiceUnavailableException)
        {
            return await fallback.RunAsync(paths, progress, cancellationToken);
        }

        if (!start.Ok || start.ScanJob is null)
        {
            throw new InvalidOperationException(start.Error ?? "Servis taraması başlatılamadı.");
        }

        string jobId = start.ScanJob.JobId;
        ScanJobSnapshot latest = start.ScanJob;

        while (latest.State == "Running")
        {
            if (cancellationToken.IsCancellationRequested)
            {
                try
                {
                    await gateway.SendAsync(new IpcRequest { Command = IpcCommands.CancelScanJob, JobId = jobId }, CancellationToken.None);
                }
                catch (ServiceUnavailableException)
                {
                }

                break;
            }

            await Task.Delay(_pollInterval, cancellationToken);
            IpcResponse poll = await gateway.SendAsync(new IpcRequest { Command = IpcCommands.GetScanJob, JobId = jobId }, CancellationToken.None);
            if (!poll.Ok || poll.ScanJob is null)
            {
                throw new InvalidOperationException(poll.Error ?? "Tarama durumu alınamadı.");
            }

            latest = poll.ScanJob;
            progress.Report(new ScanProgress(
                latest.FilesScanned,
                latest.FilesSkipped,
                latest.ThreatsFound,
                latest.BytesScanned,
                latest.CurrentPath,
                TimeSpan.FromMilliseconds(latest.DurationMs)));
        }

        if (latest.State == "Failed")
        {
            throw new InvalidOperationException(latest.Error ?? "Servis taraması başarısız oldu.");
        }

        return ToSummary(latest);
    }

    private static ScanSummary ToSummary(ScanJobSnapshot job)
    {
        FileScanResult[] threats = [.. job.Threats.Select(t =>
        {
            Verdict verdict = Enum.TryParse(t.Verdict, ignoreCase: true, out Verdict v) ? v : Verdict.Suspicious;
            Severity severity = Enum.TryParse(t.Severity, ignoreCase: true, out Severity s) ? s : Severity.Medium;
            ScanCoverage coverage = Enum.TryParse(t.Coverage, ignoreCase: true, out ScanCoverage c) ? c : ScanCoverage.Complete;
            Sha256Hash? sha = Sha256Hash.TryParse(t.Sha256, out Sha256Hash parsedHash) ? parsedHash : null;
            FileTrust? trust = Enum.TryParse(t.TrustLevel, ignoreCase: true, out TrustLevel tl) ? new FileTrust(tl, t.Publisher) : null;
            EngineFinding[] findings = !string.IsNullOrWhiteSpace(t.Engine) && !string.IsNullOrWhiteSpace(t.ThreatName)
                ? [new EngineFinding(t.Engine, EngineResult.Detected(t.ThreatName, severity))]
                : [];
            return new FileScanResult(t.Path, t.Length, sha, verdict, findings, t.Note, trust, coverage);
        })];

        return new ScanSummary(
            job.StartedAt,
            TimeSpan.FromMilliseconds(job.DurationMs),
            job.FilesScanned,
            job.FilesSkipped,
            job.BytesScanned,
            job.EngineErrors,
            threats,
            [],
            job.EngineErrors + job.FailedScans,
            job.WasCancelled,
            job.PartialScans,
            job.FailedScans);
    }
}

/// <summary>Karantina işlemleri (kasa üzerinde ince bir katman; testte sahte uygulanır).</summary>
internal interface IQuarantineService
{
    IReadOnlyList<QuarantineItem> List();

    Task<QuarantineItem> QuarantineAsync(FileScanResult threat, CancellationToken cancellationToken);

    Task<string> RestoreAsync(string id, CancellationToken cancellationToken);

    void Delete(string id);
}

/// <summary>Şifreli <see cref="QuarantineVault"/> üzerinde çalışır.</summary>
internal sealed class VaultQuarantineService(AppPaths paths) : IQuarantineService
{
    private QuarantineVault OpenVault()
    {
        Directory.CreateDirectory(paths.Root);
        return new QuarantineVault(paths.QuarantineDirectory, KalkanDatabase.Open(paths.DatabasePath));
    }

    public IReadOnlyList<QuarantineItem> List() => OpenVault().List();

    public async Task<QuarantineItem> QuarantineAsync(FileScanResult threat, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(threat);

        // Aynı politika CLI ve servisle: yalnızca kesin zararlı ve Microsoft imzalı olmayan dosya taşınır.
        string? skip = QuarantinePolicy.SkipReason(threat);
        if (skip is not null)
        {
            throw new QuarantineException($"Bu dosya karantinaya alınmaz: {skip}.");
        }

        return await OpenVault().QuarantineAsync(
            new QuarantineRequest(threat.Path, threat.ThreatName ?? "Kalkan.Unknown", threat.PrimaryDetection?.EngineName, threat.Sha256),
            allowProtectedPath: false,
            cancellationToken);
    }

    public Task<string> RestoreAsync(string id, CancellationToken cancellationToken)
        => OpenVault().RestoreAsync(id, destinationPath: null, overwrite: false, cancellationToken);

    public void Delete(string id) => OpenVault().Delete(id);
}
