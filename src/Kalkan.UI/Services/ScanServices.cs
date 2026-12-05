using Kalkan.Core.Detection;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Engines.Trust;
using Kalkan.Runtime;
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
