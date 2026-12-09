using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.IO;
using Kalkan.Core.Scanning;
using Kalkan.Engines.Trust;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage;
using Kalkan.Storage.Cache;
using Kalkan.Storage.History;
using Kalkan.Storage.Quarantine;
using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>
/// Servisin çekirdeği: motorları, veritabanını ve karantina kasasını tutar; gerçek zamanlı ve zamanlanmış taramaları
/// aynı kurallarla yürütür. Duraklatma süreli olup kendiliğinden biter (unutulan kapalı koruma olmasın).
/// </summary>
internal sealed partial class ProtectionCore : IFileProtector, IDisposable
{
    /// <summary>Bir duraklatmanın izin verilen en uzun süresi (dakika).</summary>
    public const int MaxPauseMinutes = 24 * 60;

    /// <summary>Duraklatma süresi verilmezse kullanılan varsayılan (dakika).</summary>
    public const int DefaultPauseMinutes = 15;

    private static readonly TimeSpan EngineDisposeDelay = TimeSpan.FromSeconds(90);

    private readonly AppPaths _paths;
    private readonly Func<string, string?> _environment;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;
    private readonly bool _allowDeferredClamAv;
    private readonly SemaphoreSlim _quarantineGate = new(1, 1);
    private readonly SemaphoreSlim _scanGate = new(1, 1);
    private readonly Lock _stateGate = new();
    private KalkanDatabase? _database;
    private QuarantineVault? _vault;
    private EngineBundle? _engines;
    private DateTimeOffset? _pausedUntil;
    private long _filesScanned;
    private long _threats;
    private long _quarantined;

    public ProtectionCore(AppPaths paths, KalkanSettings settings, ILoggerFactory loggerFactory, Func<string, string?>? environment = null, TimeProvider? time = null, bool allowDeferredClamAv = false)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(loggerFactory);
        _paths = paths;
        Settings = settings;
        _loggerFactory = loggerFactory;
        _logger = loggerFactory.CreateLogger("Kalkan.Service.Core");
        _environment = environment ?? Environment.GetEnvironmentVariable;
        _time = time ?? TimeProvider.System;
        _allowDeferredClamAv = allowDeferredClamAv;
    }

    /// <summary>Geçerli ayarlar.</summary>
    public KalkanSettings Settings { get; private set; }

    /// <summary>Son olaylar.</summary>
    public EventLog Events { get; } = new();

    /// <summary>Başlangıç zamanı.</summary>
    public DateTimeOffset StartedAt { get; private set; }

    /// <summary>Bir tam tarama sürüyor mu.</summary>
    public bool ScanRunning => _scanGate.CurrentCount == 0;

    /// <summary>Etkin motorların açıklamaları.</summary>
    public IReadOnlyList<string> EngineDescriptions => _engines?.Descriptions ?? [];

    /// <summary>Sağlık izlemesi destekleyen etkin motorlar.</summary>
    public IReadOnlyList<IHealthAwareEngine> HealthAwareEngines => _engines?.HealthAware ?? [];

    /// <summary>Sağlık izlemeli bir motorun durumu değiştiğinde (ör. ClamAV kopma veya yeniden bağlanma) tetiklenir.</summary>
    public event EventHandler<EngineHealthSnapshot>? EngineHealthChanged;

    /// <summary>İzleyicinin atılan olay sayısını bildirmesi için kanca.</summary>
    public Func<long> DroppedEvents { get; set; } = () => 0;

    /// <summary>İzlenen klasörleri bildirmek için kanca.</summary>
    public Func<IReadOnlyList<string>> WatchedPaths { get; set; } = () => [];

    /// <summary>Sonraki zamanlanmış tarama / güncelleme (zamanlayıcı doldurur).</summary>
    public DateTimeOffset? NextScan { get; set; }

    /// <inheritdoc cref="NextScan"/>
    public DateTimeOffset? NextUpdate { get; set; }

    /// <summary>Veritabanını açar ve motorları kurar.</summary>
    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        StartedAt = _time.GetUtcNow();
        Directory.CreateDirectory(_paths.Root);
        EnsureProtectedDirectory(_paths.RollbackVaultDirectory);
        _database = KalkanDatabase.Open(_paths.DatabasePath);
        _vault = new QuarantineVault(_paths.QuarantineDirectory, _database);
        _engines = await BuildEnginesAsync(cancellationToken);
    }

    internal static void EnsureProtectedDirectory(string directoryPath)
    {
        Directory.CreateDirectory(directoryPath);
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var dirInfo = new DirectoryInfo(directoryPath);
            System.Security.AccessControl.DirectorySecurity security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var systemSid = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                systemSid,
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None,
                System.Security.AccessControl.AccessControlType.Allow));
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                adminsSid,
                System.Security.AccessControl.FileSystemRights.FullControl,
                System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                System.Security.AccessControl.PropagationFlags.None,
                System.Security.AccessControl.AccessControlType.Allow));
            System.Security.Principal.SecurityIdentifier? currentUser = System.Security.Principal.WindowsIdentity.GetCurrent().User;
            if (currentUser is not null && currentUser != systemSid)
            {
                security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    currentUser,
                    System.Security.AccessControl.FileSystemRights.FullControl,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Allow));
            }

            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or System.Security.Principal.IdentityNotMappedException)
        {
            // Sınırlı test ortamlarında ACL yazılamazsa dizin yine de oluşturulmuş olur.
        }
    }

    /// <summary>Güncellemeden sonra kural/imzaları yeniden yükler. Eski motorlar uçuştaki taramalar bitince atılır.</summary>
    public async Task ReloadEnginesAsync(CancellationToken cancellationToken)
    {
        EngineBundle fresh = await BuildEnginesAsync(cancellationToken);
        EngineBundle? old = Interlocked.Exchange(ref _engines, fresh);
        if (old is not null)
        {
            _ = Task.Delay(EngineDisposeDelay, _time, CancellationToken.None).ContinueWith(_ => old.Dispose(), TaskScheduler.Default);
        }
    }

    /// <summary>Ayarları uygular (kalıcılaştırmayı çağıran yapar).</summary>
    public void ApplySettings(KalkanSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        Settings = settings;
    }

    /// <summary>Koruma duraklatıldı mı.</summary>
    public bool IsPaused => PausedUntil is not null;

    /// <summary>Duraklatma bitiş zamanı; duraklatılmamışsa <c>null</c>. Süre dolmuşsa kendiliğinden temizlenir.</summary>
    public DateTimeOffset? PausedUntil
    {
        get
        {
            lock (_stateGate)
            {
                if (_pausedUntil is { } until && until <= _time.GetUtcNow())
                {
                    _pausedUntil = null;
                    Events.Add(new ProtectionEvent(_time.GetUtcNow(), "pause", Detail: "Duraklatma süresi doldu; koruma yeniden açıldı."));
                }

                return _pausedUntil;
            }
        }
    }

    /// <summary>Gerçek zamanlı korumayı belirli süre duraklatır.</summary>
    public DateTimeOffset Pause(int? minutes)
    {
        int length = Math.Clamp(minutes ?? DefaultPauseMinutes, 1, MaxPauseMinutes);
        DateTimeOffset until = _time.GetUtcNow().AddMinutes(length);
        lock (_stateGate)
        {
            _pausedUntil = until;
        }

        Events.Add(new ProtectionEvent(_time.GetUtcNow(), "pause", Detail: $"Koruma {length} dakika duraklatıldı."));
        LogPaused(_logger, length);
        return until;
    }

    /// <summary>Duraklatmayı kaldırır.</summary>
    public void Resume()
    {
        lock (_stateGate)
        {
            _pausedUntil = null;
        }

        Events.Add(new ProtectionEvent(_time.GetUtcNow(), "pause", Detail: "Koruma yeniden açıldı."));
        LogResumed(_logger);
    }

    /// <summary>Anlık durum.</summary>
    public ServiceStatus GetStatus()
    {
        DateTimeOffset? paused = PausedUntil;
        return new ServiceStatus
        {
            Version = typeof(ProtectionCore).Assembly.GetName().Version?.ToString(3) ?? "0",
            StartedAt = StartedAt,
            RealtimeEnabled = Settings.Realtime.Enabled,
            Paused = paused is not null,
            PausedUntil = paused,
            WatchedPaths = WatchedPaths(),
            FilesScanned = Interlocked.Read(ref _filesScanned),
            ThreatsFound = Interlocked.Read(ref _threats),
            Quarantined = Interlocked.Read(ref _quarantined),
            DroppedEvents = DroppedEvents(),
            ScanRunning = ScanRunning,
            NextScheduledScan = NextScan,
            NextUpdate = NextUpdate,
            Engines = EngineDescriptions,
        };
    }

    /// <summary>Taramanın dışında kalan yol mu (kendi veri klasörümüz ve kullanıcı istisnaları).</summary>
    public bool IsExcluded(string path)
    {
        if (path.StartsWith(_paths.Root, StringComparison.OrdinalIgnoreCase))
        {
            return true; // Karantina, veritabanı, günlükler: kendi yazdıklarımızı tarayıp döngüye girme.
        }

        return BuildExclusions().IsExcluded(path);
    }

    /// <inheritdoc/>
    public async Task ProtectAsync(string path, CancellationToken cancellationToken)
    {
        EngineBundle? engines = _engines;
        if (engines is null || !Settings.Realtime.Enabled || IsPaused)
        {
            return;
        }

        var options = new ScanOptions
        {
            MaxFileSizeBytes = Settings.Realtime.MaxFileSizeMegabytes * 1024L * 1024L,
            Exclusions = BuildExclusions(),
        };

        FileScanResult result = await engines.Orchestrator.ScanFileAsync(path, options, cancellationToken);
        engines.Cache?.Flush();
        Interlocked.Increment(ref _filesScanned);
        if (result.Verdict is Verdict.Malicious or Verdict.Suspicious)
        {
            Interlocked.Increment(ref _threats);
            await RespondAsync(result, Settings.Realtime.AutoQuarantine, cancellationToken);
        }
    }

    /// <summary>Fidye yazılımı davranışı uyarısını olay günlüğüne yazar. Uyarı yalnızca bilgidir; hiçbir dosyaya dokunulmaz.</summary>
    public void ReportRansomware(RansomwareAlert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (IsPaused)
        {
            return;
        }

        string samples = string.Join("; ", alert.Samples);
        Events.Add(new ProtectionEvent(_time.GetUtcNow(), "ransomware", alert.Folder, "Kalkan.Behavior.RansomwareSuspect", "alert", $"{alert.Reason} Örnekler: {samples}"));
    }

    /// <summary>Takılan çıkarılabilir sürücüyü tarar.</summary>
    /// <returns>Tarama başlatıldıysa (veya bilerek atlandıysa) <c>true</c>; başka bir tarama sürdüğü için başlatılamadıysa <c>false</c>.</returns>
    public async Task<bool> HandleUsbInsertedAsync(string root, CancellationToken cancellationToken)
    {
        if (!Settings.Usb.ScanOnInsert || IsPaused)
        {
            return true;
        }

        Events.Add(new ProtectionEvent(_time.GetUtcNow(), "usb", root, Action: "inserted", Detail: "Çıkarılabilir sürücü takıldı; taranıyor."));
        try
        {
            if (File.Exists(Path.Combine(root, "autorun.inf")))
            {
                Events.Add(new ProtectionEvent(_time.GetUtcNow(), "suspicious", Path.Combine(root, "autorun.inf"), "Kalkan.Usb.Autorun", "reported", "Sürücü kökünde autorun.inf var."));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Okunamayan sürücü taramada da raporlanır.
        }

        ScanSummary? summary = await RunScanAsync([root], "usb", cancellationToken);
        return summary is not null;
    }

    /// <summary>
    /// İsteğe bağlı (UI/IPC) taramayı servisin güncel motorlarıyla çalıştırır; otomatik karantina uygulamaz.
    /// Başka bir tarama sürüyorsa <c>null</c> döner.
    /// </summary>
    public async Task<ScanSummary?> RunOnDemandScanAsync(
        IReadOnlyList<string> roots,
        IProgress<ScanProgress>? progress,
        CancellationToken cancellationToken)
    {
        EngineBundle? engines = _engines;
        if (engines is null || !await _scanGate.WaitAsync(0, cancellationToken))
        {
            return null;
        }

        try
        {
            LogScanStarted(_logger, "ipc-job", roots.Count);
            var options = Settings.Performance.ScanThreads > 0
                ? new ScanOptions { Exclusions = BuildExclusions(), MaxDegreeOfParallelism = Settings.Performance.ScanThreads }
                : new ScanOptions { Exclusions = BuildExclusions() };
            ScanSummary summary = await engines.Orchestrator.ScanPathsAsync(roots, options, progress, cancellationToken);
            engines.Cache?.Flush();
            Interlocked.Add(ref _filesScanned, summary.FilesScanned);
            Interlocked.Add(ref _threats, summary.Threats.Count);
            return summary;
        }
        finally
        {
            _scanGate.Release();
        }
    }

    /// <summary>Verilen yolları tarar (zamanlanmış veya elle). Aynı anda yalnızca bir tarama çalışır.</summary>
    /// <returns>Tarama özeti; başka bir tarama sürüyorsa <c>null</c>.</returns>
    public async Task<ScanSummary?> RunScanAsync(IReadOnlyList<string> roots, string trigger, CancellationToken cancellationToken)
    {
        EngineBundle? engines = _engines;
        if (engines is null || !await _scanGate.WaitAsync(0, cancellationToken))
        {
            return null;
        }

        try
        {
            LogScanStarted(_logger, trigger, roots.Count);
            var options = Settings.Performance.ScanThreads > 0
                ? new ScanOptions { Exclusions = BuildExclusions(), MaxDegreeOfParallelism = Settings.Performance.ScanThreads }
                : new ScanOptions { Exclusions = BuildExclusions() };
            ScanSummary summary = await engines.Orchestrator.ScanPathsAsync(roots, options, null, cancellationToken);
            engines.Cache?.Flush();
            Interlocked.Add(ref _filesScanned, summary.FilesScanned);
            Interlocked.Add(ref _threats, summary.Threats.Count);

            var actions = new Dictionary<string, ThreatAction>(StringComparer.OrdinalIgnoreCase);
            foreach (FileScanResult threat in summary.Threats)
            {
                ThreatAction action = await RespondAsync(threat, Settings.Realtime.AutoQuarantine, CancellationToken.None);
                actions[threat.Path] = action;
            }

            try
            {
                new ScanHistoryStore(_database!).Record(summary, roots.Select(Path.GetFullPath), engines.Descriptions, actions);
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex)
            {
                LogHistoryFailed(_logger, ex.Message);
            }

            Events.Add(new ProtectionEvent(
                _time.GetUtcNow(), "scan", Detail: $"{trigger}: {summary.FilesScanned} dosya, {summary.Threats.Count} tehdit, {summary.Duration.TotalSeconds:F0} sn."));
            return summary;
        }
        finally
        {
            _scanGate.Release();
        }
    }

    /// <summary>Sonucu raporlar ve (açıksa, kurallar elverirse) karantinaya alır.</summary>
    private async Task<ThreatAction> RespondAsync(FileScanResult result, bool autoQuarantine, CancellationToken cancellationToken)
    {
        string kind = result.Verdict == Verdict.Malicious ? "threat" : "suspicious";
        string? skip = QuarantinePolicy.SkipReason(result);
        if (!autoQuarantine || skip is not null || _vault is null)
        {
            string detail = skip ?? "otomatik karantina kapalı; yalnızca raporlandı";
            Events.Add(new ProtectionEvent(_time.GetUtcNow(), kind, result.Path, result.ThreatName, "reported", detail));
            LogThreat(_logger, result.Path, result.ThreatName, detail);
            return ThreatAction.Reported;
        }

        await _quarantineGate.WaitAsync(cancellationToken);
        try
        {
            QuarantineItem item = await _vault.QuarantineAsync(
                new QuarantineRequest(result.Path, result.ThreatName ?? "Kalkan.Unknown", result.PrimaryDetection?.EngineName, result.Sha256),
                allowProtectedPath: false,
                CancellationToken.None);
            Interlocked.Increment(ref _quarantined);
            Events.Add(new ProtectionEvent(_time.GetUtcNow(), kind, result.Path, result.ThreatName, "quarantined", item.ShortId));
            LogQuarantined(_logger, result.Path, item.Id, result.ThreatName);
            return ThreatAction.Quarantined;
        }
        catch (Exception ex) when (ex is QuarantineException or IOException or UnauthorizedAccessException)
        {
            Events.Add(new ProtectionEvent(_time.GetUtcNow(), kind, result.Path, result.ThreatName, "quarantine-failed", ex.Message));
            LogQuarantineFailed(_logger, result.Path, ex.Message);
            return ThreatAction.QuarantineFailed;
        }
        finally
        {
            _quarantineGate.Release();
        }
    }

    private ExclusionList BuildExclusions()
    {
        var list = new ExclusionList();
        foreach (string path in Settings.ExcludePaths)
        {
            list.AddPath(path);
        }

        foreach (string extension in Settings.ExcludeExtensions)
        {
            list.AddExtension(extension);
        }

        return list;
    }

    private async Task<EngineBundle> BuildEnginesAsync(CancellationToken cancellationToken)
    {
        EngineSetup setup = EngineSetup.Create(_paths, _environment, _database!, new EngineSelection(AllowDeferredClamAv: _allowDeferredClamAv));
        var orchestrator = new ScanOrchestrator(
            setup.Engines, new StreamingSha256Hasher(), _loggerFactory.CreateLogger<ScanOrchestrator>(), new AuthenticodeTrustProvider());
        await orchestrator.InitializeAsync(cancellationToken);
        IReadOnlyList<string> descriptions = setup.Describe(orchestrator.ActiveEngines);
        SqliteScanCache? cache = null;
        if (Settings.Performance.UseScanCache)
        {
            cache = new SqliteScanCache(_database!, ScanCacheStamp.Compute(_paths, descriptions, _database!), _time);
            cache.Purge();
            orchestrator.UseCache(cache);
        }
        foreach (string warning in setup.Warnings)
        {
            LogEngineWarning(_logger, warning);
        }

        foreach ((string engine, string reason) in orchestrator.DisabledEngines)
        {
            LogEngineDisabled(_logger, engine, reason);
        }

        IReadOnlyList<IHealthAwareEngine> healthAware = [.. orchestrator.ActiveEngines.OfType<IHealthAwareEngine>()];
        foreach (IHealthAwareEngine engine in healthAware)
        {
            EngineHealthSnapshot snapshot = engine.GetHealthSnapshot();
            if (snapshot.State == EngineHealthState.Degraded)
            {
                LogEngineDegraded(_logger, snapshot.EngineName, snapshot.LastError ?? "bağlantı kurulamadı");
            }

            engine.HealthChanged += OnEngineHealthChanged;
        }

        return new EngineBundle(setup, orchestrator, healthAware, OnEngineHealthChanged, cache);
    }

    /// <summary>Veritabanı bağlantısı (güncelleyici ve zamanlayıcı kullanır).</summary>
    public KalkanDatabase Database => _database ?? throw new InvalidOperationException("Çekirdek başlatılmadı.");

    /// <inheritdoc/>
    public void Dispose()
    {
        _engines?.Dispose();
        _scanGate.Dispose();
        _quarantineGate.Dispose();
    }

    private void OnEngineHealthChanged(object? sender, EngineHealthSnapshot snapshot)
    {
        if (snapshot.State == EngineHealthState.Healthy)
        {
            string version = snapshot.EngineVersion ?? "?";
            if (Settings.Performance.UseScanCache && _database is not null && _engines is { } bundle)
            {
                var refreshedCache = new SqliteScanCache(_database, ScanCacheStamp.Compute(_paths, bundle.Descriptions, _database), _time);
                refreshedCache.Purge();
                bundle.Orchestrator.UseCache(refreshedCache);
            }

            Events.Add(new ProtectionEvent(_time.GetUtcNow(), "engine", Detail: $"{snapshot.EngineName} motoru yeniden bağlandı ({version})."));
            LogEngineRecovered(_logger, snapshot.EngineName, version);
        }
        else if (snapshot.State == EngineHealthState.Degraded)
        {
            string reason = snapshot.LastError ?? "bağlantı kesildi";
            Events.Add(new ProtectionEvent(_time.GetUtcNow(), "engine", Detail: $"{snapshot.EngineName} bağlantısı kesildi; arka planda yeniden bağlanılıyor."));
            LogEngineDegraded(_logger, snapshot.EngineName, reason);
        }

        EngineHealthChanged?.Invoke(this, snapshot);
    }

    private sealed record EngineBundle(
        EngineSetup Setup,
        ScanOrchestrator Orchestrator,
        IReadOnlyList<IHealthAwareEngine> HealthAware,
        EventHandler<EngineHealthSnapshot> HealthHandler,
        SqliteScanCache? Cache) : IDisposable
    {
        public IReadOnlyList<string> Descriptions => Setup.Describe(Orchestrator.ActiveEngines);

        public void Dispose()
        {
            foreach (IHealthAwareEngine engine in HealthAware)
            {
                engine.HealthChanged -= HealthHandler;
            }

            Cache?.Flush();
            Setup.Dispose();
        }
    }

    [LoggerMessage(EventId = 3101, Level = LogLevel.Warning, Message = "Tehdit: {Path} ({ThreatName}): {Detail}")]
    private static partial void LogThreat(ILogger logger, string path, string? threatName, string detail);

    [LoggerMessage(EventId = 3102, Level = LogLevel.Warning, Message = "Karantinaya alındı: {Path} -> {Id} ({ThreatName})")]
    private static partial void LogQuarantined(ILogger logger, string path, string id, string? threatName);

    [LoggerMessage(EventId = 3103, Level = LogLevel.Error, Message = "Karantinaya alınamadı: {Path}: {Reason}")]
    private static partial void LogQuarantineFailed(ILogger logger, string path, string reason);

    [LoggerMessage(EventId = 3104, Level = LogLevel.Information, Message = "Tarama başladı ({Trigger}), {Count} kök yol")]
    private static partial void LogScanStarted(ILogger logger, string trigger, int count);

    [LoggerMessage(EventId = 3105, Level = LogLevel.Warning, Message = "Tarama geçmişi kaydedilemedi: {Reason}")]
    private static partial void LogHistoryFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 3106, Level = LogLevel.Warning, Message = "Koruma {Minutes} dakika duraklatıldı")]
    private static partial void LogPaused(ILogger logger, int minutes);

    [LoggerMessage(EventId = 3107, Level = LogLevel.Information, Message = "Koruma yeniden açıldı")]
    private static partial void LogResumed(ILogger logger);

    [LoggerMessage(EventId = 3108, Level = LogLevel.Warning, Message = "Motor kurulum uyarısı: {Warning}")]
    private static partial void LogEngineWarning(ILogger logger, string warning);

    [LoggerMessage(EventId = 3109, Level = LogLevel.Warning, Message = "{Engine} motoru devre dışı: {Reason}")]
    private static partial void LogEngineDisabled(ILogger logger, string engine, string reason);

    [LoggerMessage(EventId = 3110, Level = LogLevel.Warning, Message = "{Engine} bağlantısı kesildi; arka planda yeniden bağlanılıyor: {Reason}")]
    private static partial void LogEngineDegraded(ILogger logger, string engine, string reason);

    [LoggerMessage(EventId = 3111, Level = LogLevel.Information, Message = "{Engine} motoru yeniden bağlandı ({Version}).")]
    private static partial void LogEngineRecovered(ILogger logger, string engine, string version);
}
