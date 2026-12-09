using System.Diagnostics;
using System.Threading.Channels;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.IO;
using Kalkan.Core.Trust;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Kalkan.Core.Scanning;

/// <summary>
/// Tarama hattının merkezi: dosyaları listeler, her birini bir kez hash'ler,
/// motorları ucuzdan pahalıya sırayla çalıştırır ve sonuçları birleştirir.
/// </summary>
/// <remarks>
/// Paralellik modeli: tek bir üretici (dosya gezgini) sınırlı kapasiteli bir <see cref="Channel{T}"/>'a
/// yol yazar, N tüketici bu kanaldan okuyup tarar. Kanal sınırlı olduğu için gezgin, tarayıcılardan
/// çok öne geçip belleği doldurmaz (geri basınç).
///
/// Hata yalıtımı: bir motorun istisnası yalnızca o motorun o dosya için sonucunu "Failed" yapar.
/// Bir dosyanın beklenmedik hatası yalnızca o dosyayı "Error" yapar. Tarama asla tek bir dosya
/// yüzünden durmaz.
/// </remarks>
public sealed partial class ScanOrchestrator
{
    private readonly IScanEngine[] _allEngines;
    private readonly IFileHasher _hasher;
    private readonly IFileTrustProvider? _trustProvider;
    private volatile IScanCache? _cache;
    private readonly ILogger<ScanOrchestrator> _logger;
    private readonly Lock _initGate = new();
    private readonly List<(string Engine, string Reason)> _disabledEngines = [];
    private IScanEngine[] _activeEngines = [];
    private Task? _initialization;

    /// <summary>Yeni bir orkestratör oluşturur.</summary>
    /// <param name="engines">Kullanılacak motorlar (en az bir tane).</param>
    /// <param name="hasher">SHA-256 hesaplayıcı.</param>
    /// <param name="logger">İsteğe bağlı günlükleyici.</param>
    /// <param name="trustProvider">
    /// İsteğe bağlı güven katmanı. Yalnızca tehdit adayı (zararlı/şüpheli) disk dosyalarında çağrılır;
    /// temiz dosyalar için imza doğrulamasının maliyeti ödenmez.
    /// </param>
    public ScanOrchestrator(
        IEnumerable<IScanEngine> engines,
        IFileHasher hasher,
        ILogger<ScanOrchestrator>? logger = null,
        IFileTrustProvider? trustProvider = null)
    {
        ArgumentNullException.ThrowIfNull(engines);
        ArgumentNullException.ThrowIfNull(hasher);

        // OrderBy kararlıdır: aynı maliyetteki motorlar verildikleri sırayı korur.
        _allEngines = [.. engines.OrderBy(e => e.Cost)];
        if (_allEngines.Length == 0)
        {
            throw new ArgumentException("En az bir tarama motoru gereklidir.", nameof(engines));
        }

        string? duplicate = _allEngines.GroupBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault(g => g.Count() > 1)?.Key;
        if (duplicate is not null)
        {
            throw new ArgumentException($"Aynı adla birden fazla motor kaydedilmiş: {duplicate}", nameof(engines));
        }

        _hasher = hasher;
        _trustProvider = trustProvider;
        _logger = logger ?? NullLogger<ScanOrchestrator>.Instance;
    }

    /// <summary>
    /// "Temiz" önbelleğini açar veya kapatır. Önbelleğin damgası etkin motor kümesine bağlı olduğundan
    /// motorlar başlatıldıktan sonra (<see cref="InitializeAsync"/>) verilir.
    /// </summary>
    public void UseCache(IScanCache? cache) => _cache = cache;

    /// <summary>Başarıyla başlatılmış ve taramada kullanılan motorlar.</summary>
    public IReadOnlyList<IScanEngine> ActiveEngines => _activeEngines;

    /// <summary>Başlatılamadığı için devre dışı kalan motorlar ve nedenleri.</summary>
    public IReadOnlyList<(string Engine, string Reason)> DisabledEngines => _disabledEngines;

    /// <summary>
    /// Motorları başlatır. Birden çok kez çağrılabilir; iş yalnızca bir kez yapılır.
    /// Başlatılamayan motor devre dışı bırakılır ve tarama diğerleriyle devam eder
    /// (ör. clamd çalışmıyorsa hash ve YARA yine de çalışır). Hiçbir motor başlamazsa istisna fırlatılır.
    /// </summary>
    public Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        lock (_initGate)
        {
            _initialization ??= InitializeCoreAsync(cancellationToken);
            return _initialization;
        }
    }

    /// <summary>Verilen kök yollardaki tüm dosyaları tarar.</summary>
    /// <param name="roots">Dosya veya klasör yolları.</param>
    /// <param name="options">Tarama ayarları.</param>
    /// <param name="progress">İsteğe bağlı ilerleme bildirimi (her dosyadan sonra çağrılır).</param>
    /// <param name="cancellationToken">İptal edilirse tarama durur ve o ana kadarki özet döner.</param>
    public async Task<ScanSummary> ScanPathsAsync(
        IReadOnlyList<string> roots,
        ScanOptions options,
        IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        await InitializeAsync(cancellationToken);

        DateTimeOffset startedAt = DateTimeOffset.Now;
        var stopwatch = Stopwatch.StartNew();
        var collector = new ScanResultCollector(options.MaxRecordedIssues);
        var enumerator = new FileEnumerator(options.Exclusions, options.FollowDirectoryLinks);

        // Herhangi bir tüketici beklenmedik şekilde çökerse üreticinin dolu kanalda sonsuza dek
        // beklememesi için bağlı bir iptal kaynağı kullanılır.
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        CancellationToken token = linkedCts.Token;

        Channel<string> channel = Channel.CreateBounded<string>(new BoundedChannelOptions(options.MaxDegreeOfParallelism * 16)
        {
            SingleWriter = true,
            SingleReader = false,
            FullMode = BoundedChannelFullMode.Wait,
        });

        Task producer = Task.Run(
            async () =>
            {
                try
                {
                    foreach (string path in enumerator.Enumerate(roots, collector.Record, token))
                    {
                        await channel.Writer.WriteAsync(path, token);
                    }
                }
                finally
                {
                    channel.Writer.TryComplete();
                }
            },
            token);

        Task[] consumers = new Task[options.MaxDegreeOfParallelism];
        for (int i = 0; i < consumers.Length; i++)
        {
            consumers[i] = Task.Run(
                async () =>
                {
                    try
                    {
                        await foreach (string path in channel.Reader.ReadAllAsync(token))
                        {
                            FileScanResult result = await ScanFileSafelyAsync(path, options, token);
                            collector.Record(result);
                            progress?.Report(collector.Snapshot(path, stopwatch.Elapsed));
                        }
                    }
                    catch
                    {
                        await linkedCts.CancelAsync();
                        throw;
                    }
                },
                token);
        }

        bool cancelled = false;
        try
        {
            await Task.WhenAll([producer, .. consumers]);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            cancelled = true;
        }

        stopwatch.Stop();
        ScanSummary summary = collector.ToSummary(startedAt, stopwatch.Elapsed, cancelled);
        LogScanCompleted(_logger, summary.FilesScanned, summary.Threats.Count, summary.FilesSkipped, summary.Duration, cancelled);
        return summary;
    }

    /// <summary>Disk üzerindeki tek bir dosyayı tarar (gerçek zamanlı koruma ve sağ tık menüsü için).</summary>
    public async Task<FileScanResult> ScanFileAsync(string path, ScanOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        await InitializeAsync(cancellationToken);
        return await ScanFileSafelyAsync(Path.GetFullPath(path), options, cancellationToken);
    }

    /// <summary>
    /// Bellekteki bir içeriği tarar. Diske hiç yazılmadığı için testlerde (EICAR) ve
    /// ileride arşiv içeriklerinde kullanılır.
    /// </summary>
    public async Task<FileScanResult> ScanBytesAsync(
        string displayName,
        byte[] content,
        ScanOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(displayName);
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        await InitializeAsync(cancellationToken);

        Sha256Hash hash;
        using (var stream = new MemoryStream(content, writable: false))
        {
            hash = await _hasher.ComputeSha256Async(stream, cancellationToken);
        }

        var target = new ScanTarget(displayName, null, content.Length, hash, () => new MemoryStream(content, writable: false));
        return await ScanTargetAsync(target, options, cancellationToken);
    }

    /// <summary>Hash'i hesaplanmış bir hedefi tüm etkin motorlardan geçirir.</summary>
    public async Task<FileScanResult> ScanTargetAsync(ScanTarget target, ScanOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(options);
        await InitializeAsync(cancellationToken);

        var findings = new List<EngineFinding>(_activeEngines.Length);

        foreach (IScanEngine engine in _activeEngines)
        {
            cancellationToken.ThrowIfCancellationRequested();
            EngineResult result = await RunEngineAsync(engine, target, options.PerEngineTimeout, cancellationToken);
            findings.Add(new EngineFinding(engine.Name, result, engine.Cost));

            if (result.Kind == EngineResultKind.Detected && options.StopOnFirstDetection)
            {
                break;
            }
        }

        (Verdict verdict, ScanCoverage coverage) = VerdictAggregator.Evaluate(findings, options.SuspiciousScoreThreshold);
        FileTrust? trust = null;
        string? note = null;
        if (verdict is Verdict.Malicious or Verdict.Suspicious && _trustProvider is not null && target.FilePath is not null)
        {
            trust = _trustProvider.Evaluate(target.FilePath);
            (verdict, note) = VerdictAggregator.ApplyTrust(verdict, trust);
            if (note is not null)
            {
                LogTrustAdjusted(_logger, target.DisplayPath, verdict, note);
            }
        }
        else if (verdict == Verdict.Error)
        {
            note = "İçerik tarama motorları tamamlanamadığı için dosya temiz ilan edilmedi.";
        }
        else if (coverage == ScanCoverage.Partial)
        {
            note = "Kısmi tarama: en az bir motor hata verdi veya kapsam dışı kaldı.";
        }

        var fileResult = new FileScanResult(target.DisplayPath, target.Length, target.Sha256, verdict, findings, note, trust, coverage);

        if (verdict is Verdict.Malicious or Verdict.Suspicious)
        {
            LogThreatFound(_logger, target.DisplayPath, fileResult.ThreatName, fileResult.PrimaryDetection?.EngineName, target.Sha256.ToString());
        }

        return fileResult;
    }

    private async Task InitializeCoreAsync(CancellationToken cancellationToken)
    {
        var active = new List<IScanEngine>(_allEngines.Length);
        foreach (IScanEngine engine in _allEngines)
        {
            try
            {
                await engine.InitializeAsync(cancellationToken);
                active.Add(engine);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogEngineInitFailed(_logger, engine.Name, ex);
                _disabledEngines.Add((engine.Name, ex.Message));
            }
        }

        if (active.Count == 0)
        {
            throw new InvalidOperationException(
                "Hiçbir tarama motoru başlatılamadı: " + string.Join("; ", _disabledEngines.Select(d => $"{d.Engine}: {d.Reason}")));
        }

        _activeEngines = [.. active];
    }

    private async Task<FileScanResult> ScanFileSafelyAsync(string path, ScanOptions options, CancellationToken cancellationToken)
    {
        try
        {
            return await ScanFileCoreAsync(path, options, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Beklenmeyen bir hata tek dosyayla sınırlı kalır; tarama devam eder.
            LogUnexpectedFileError(_logger, path, ex);
            return new FileScanResult(path, -1, null, Verdict.Error, [], $"Beklenmeyen hata: {ex.Message}", Coverage: ScanCoverage.Failed);
        }
    }

    private async Task<FileScanResult> ScanFileCoreAsync(string path, ScanOptions options, CancellationToken cancellationToken)
    {
        FileStream stream;
        try
        {
            stream = OpenShared(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return FileScanResult.Skipped(path, -1, "Dosya bulunamadı (tarama sırasında silinmiş olabilir).");
        }
        catch (UnauthorizedAccessException)
        {
            return FileScanResult.Skipped(path, -1, "Erişim reddedildi.");
        }
        catch (IOException ex)
        {
            // Çoğunlukla başka bir süreç tarafından paylaşımsız açılmış dosyalar (pagefile.sys, kayıt defteri kovanları).
            return FileScanResult.Skipped(path, -1, $"Dosya açılamadı: {ex.Message}");
        }

        IScanCache? cache = _cache;
        long length;
        Sha256Hash hash;
        long writeTicks;
        await using (stream)
        {
            length = stream.Length;
            if (options.MaxFileSizeBytes > 0 && length > options.MaxFileSizeBytes)
            {
                return FileScanResult.Skipped(path, length, $"Boyut sınırını aşıyor ({length / (1024 * 1024)} MB).");
            }

            // Zaman damgası okumadan ÖNCE alınır; ardından tam SHA-256 hesaplanarak timestomping / aynı boyutlu içerik değişimi engellenir.
            writeTicks = File.GetLastWriteTimeUtc(path).Ticks;

            try
            {
                hash = await _hasher.ComputeSha256Async(stream, cancellationToken);
            }
            catch (IOException ex)
            {
                return FileScanResult.Skipped(path, length, $"Dosya okunamadı: {ex.Message}");
            }

            if (!options.BypassCache
                && cache is not null
                && cache.IsKnownClean(path, length, writeTicks, out Sha256Hash cachedHash)
                && cachedHash == hash)
            {
                return new FileScanResult(path, length, cachedHash, Verdict.Clean, [], "Önbellekten: SHA-256 doğrulandı ve önceden temiz.");
            }
        }

        var target = new ScanTarget(path, path, length, hash, () => OpenShared(path));
        FileScanResult scanned = await ScanTargetAsync(target, options, cancellationToken);

        // TOCTOU koruması: motorlar çalışırken dosya değiştirildiyse sonuç güvenilir değildir; Clean ilan edilmez ve önbelleğe alınmaz.
        if (scanned.Verdict == Verdict.Clean && await HasFileChangedAsync(path, length, hash, cancellationToken))
        {
            return new FileScanResult(
                path,
                length,
                hash,
                Verdict.Error,
                scanned.Findings,
                "Tarama sırasında dosya değişti (TOCTOU); sonuç güvenilir değil ve önbelleğe alınmadı.",
                scanned.Trust,
                ScanCoverage.Failed);
        }

        bool allEnginesHealthy = _activeEngines.All(e => e is not IHealthAwareEngine h || h.GetHealthSnapshot().State == EngineHealthState.Healthy);
        if (!options.BypassCache
            && cache is not null
            && allEnginesHealthy
            && scanned.Verdict == Verdict.Clean
            && scanned.Coverage == ScanCoverage.Complete
            && scanned.Findings.All(f => f.Result.Kind != EngineResultKind.Failed && f.Result.Kind != EngineResultKind.NotScanned))
        {
            cache.RecordClean(path, length, writeTicks, hash);
        }

        return scanned;
    }

    private async Task<EngineResult> RunEngineAsync(IScanEngine engine, ScanTarget target, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        try
        {
            EngineResult result = await engine.ScanAsync(target, timeoutCts.Token);
            if (result.Kind == EngineResultKind.Failed)
            {
                LogEngineFailed(_logger, engine.Name, target.DisplayPath, result.Message ?? "?", null);
            }

            return result;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            string message = $"Zaman aşımı ({timeout.TotalSeconds:0} sn).";
            LogEngineFailed(_logger, engine.Name, target.DisplayPath, message, null);
            return EngineResult.Failed(message);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogEngineFailed(_logger, engine.Name, target.DisplayPath, ex.Message, ex);
            return EngineResult.Failed(ex.Message);
        }
    }

    /// <summary>
    /// Dosyayı, başka süreçlerin yazmasını/silmesini engellemeden açar. Tarayıcı kullanıcının
    /// çalışmasını kilitlememelidir. bufferSize: 0, kendi 1 MB'lık tamponumuz olduğu için çift tamponlamayı kapatır.
    /// </summary>
    private async Task<bool> HasFileChangedAsync(string path, long expectedLength, Sha256Hash expectedHash, CancellationToken cancellationToken)
    {
        try
        {
            await using FileStream verifyStream = OpenShared(path);
            if (verifyStream.Length != expectedLength)
            {
                return true;
            }

            Sha256Hash afterHash = await _hasher.ComputeSha256Async(verifyStream, cancellationToken);
            return afterHash != expectedHash;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static FileStream OpenShared(string path) => new(path, new FileStreamOptions
    {
        Mode = FileMode.Open,
        Access = FileAccess.Read,
        Share = FileShare.ReadWrite | FileShare.Delete,
        BufferSize = 0,
        Options = FileOptions.SequentialScan,
    });

    [LoggerMessage(EventId = 1001, Level = LogLevel.Warning, Message = "Tehdit bulundu: {Path} -> {ThreatName} (motor: {Engine}, sha256: {Sha256})")]
    private static partial void LogThreatFound(ILogger logger, string path, string? threatName, string? engine, string sha256);

    [LoggerMessage(EventId = 1002, Level = LogLevel.Warning, Message = "{Engine} motoru '{Path}' için hata verdi: {Error}")]
    private static partial void LogEngineFailed(ILogger logger, string engine, string path, string error, Exception? exception);

    [LoggerMessage(EventId = 1003, Level = LogLevel.Error, Message = "{Engine} motoru başlatılamadı; devre dışı bırakıldı.")]
    private static partial void LogEngineInitFailed(ILogger logger, string engine, Exception exception);

    [LoggerMessage(EventId = 1004, Level = LogLevel.Error, Message = "'{Path}' taranırken beklenmeyen hata.")]
    private static partial void LogUnexpectedFileError(ILogger logger, string path, Exception exception);

    [LoggerMessage(EventId = 1005, Level = LogLevel.Information, Message = "Tarama bitti: {Files} dosya, {Threats} tehdit, {Skipped} atlanan, süre {Duration}, iptal: {Cancelled}")]
    private static partial void LogScanCompleted(ILogger logger, long files, int threats, long skipped, TimeSpan duration, bool cancelled);

    [LoggerMessage(EventId = 1006, Level = LogLevel.Information, Message = "Güven katmanı kararı düzeltti: {Path} -> {Verdict} ({Note})")]
    private static partial void LogTrustAdjusted(ILogger logger, string path, Verdict verdict, string note);
}
