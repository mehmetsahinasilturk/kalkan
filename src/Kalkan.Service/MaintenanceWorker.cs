using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>Zamanlanmış taramaları ve otomatik güncellemeleri tetikleyen zamanlayıcı.</summary>
/// <remarks>Saat <see cref="TimeProvider"/> ile okunur; testlerde sahte zaman kullanılabilir.</remarks>
internal sealed partial class MaintenanceWorker
{
    /// <summary>İlk güncellemeden önce beklenen süre (servis açılışında diski ve ağı yormamak için).</summary>
    public static readonly TimeSpan FirstUpdateDelay = TimeSpan.FromMinutes(5);

    private readonly ProtectionCore _core;
    private readonly IUpdateJob _updateJob;
    private readonly TimeProvider _time;
    private readonly TimeZoneInfo _zone;
    private readonly ILogger _logger;
    private readonly Lock _gate = new();
    private DateTimeOffset _scanAnchor;
    private DateTimeOffset _nextUpdate;
    private ScheduleSettings? _lastSchedule;
    private int _updateRunning;

    public MaintenanceWorker(ProtectionCore core, IUpdateJob updateJob, ILogger logger, TimeProvider? time = null, TimeZoneInfo? zone = null)
    {
        _core = core;
        _updateJob = updateJob;
        _logger = logger;
        _time = time ?? TimeProvider.System;
        _zone = zone ?? TimeZoneInfo.Local;
        DateTimeOffset now = _time.GetUtcNow();
        _scanAnchor = now;
        _nextUpdate = now + FirstUpdateDelay;
    }

    /// <summary>Bir güncelleme sürüyor mu.</summary>
    public bool UpdateRunning => Volatile.Read(ref _updateRunning) != 0;

    /// <summary>Döngüyü çalıştırır; <paramref name="tick"/> aralığıyla zamanı denetler.</summary>
    public async Task RunAsync(TimeSpan tick, CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(tick, _time);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken))
            {
                await CheckAsync(cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Servis duruyor.
        }
    }

    /// <summary>Vadesi gelen işleri başlatır (testler doğrudan çağırır).</summary>
    public async Task CheckAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _time.GetUtcNow();
        KalkanSettings settings = _core.Settings;

        DateTimeOffset? nextScan;
        lock (_gate)
        {
            if (!ReferenceEquals(_lastSchedule, settings.Schedule))
            {
                _lastSchedule = settings.Schedule;
                _scanAnchor = now; // Ayar değişince geçmişteki saat için hemen tarama başlatılmaz.
            }

            nextScan = ScheduleCalculator.NextScan(settings.Schedule, _scanAnchor, _zone);
        }

        _core.NextScan = nextScan;
        _core.NextUpdate = settings.Updates.Enabled ? _nextUpdate : null;

        if (nextScan is { } due && now >= due)
        {
            lock (_gate)
            {
                _scanAnchor = now;
            }

            _ = RunScheduledScanAsync(settings.Schedule, cancellationToken);
        }

        if (settings.Updates.Enabled && now >= _nextUpdate)
        {
            StartUpdate();
        }

        await Task.CompletedTask;
    }

    /// <summary>Güncellemeyi arka planda başlatır; zaten sürüyorsa <c>false</c>.</summary>
    public bool StartUpdate()
    {
        if (Interlocked.CompareExchange(ref _updateRunning, 1, 0) != 0)
        {
            return false;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                if (await _updateJob.RunAsync(CancellationToken.None))
                {
                    await _core.ReloadEnginesAsync(CancellationToken.None);
                }
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Güncelleme hatası korumayı durdurmamalı; kaynaklar kendi içinde geri alma yapar.
                LogUpdateFailed(_logger, ex.Message);
                _core.Events.Add(new ProtectionEvent(_time.GetUtcNow(), "error", Detail: "Güncelleme başarısız: " + ex.Message));
            }
            finally
            {
                _nextUpdate = _time.GetUtcNow() + TimeSpan.FromHours(_core.Settings.Updates.IntervalHours);
                Volatile.Write(ref _updateRunning, 0);
            }
        });
        return true;
    }

    /// <summary>Elle istenen taramayı arka planda başlatır; zaten sürüyorsa <c>false</c>.</summary>
    public bool StartManualScan(IReadOnlyList<string> paths)
    {
        if (_core.ScanRunning)
        {
            return false;
        }

        _ = Task.Run(() => RunScanSafelyAsync(paths, "elle", CancellationToken.None));
        return true;
    }

    private Task RunScheduledScanAsync(ScheduleSettings schedule, CancellationToken cancellationToken)
        => Task.Run(() => RunScanSafelyAsync(ScheduleCalculator.ScanRoots(schedule), "zamanlanmış", cancellationToken), cancellationToken);

    private async Task RunScanSafelyAsync(IReadOnlyList<string> roots, string trigger, CancellationToken cancellationToken)
    {
        try
        {
            if (await _core.RunScanAsync(roots, trigger, cancellationToken) is null)
            {
                LogScanSkipped(_logger, trigger);
            }
        }
        catch (OperationCanceledException)
        {
            // Servis duruyor.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            LogScanFailed(_logger, trigger, ex.Message);
            _core.Events.Add(new ProtectionEvent(_time.GetUtcNow(), "error", Detail: $"Tarama ({trigger}) başarısız: {ex.Message}"));
        }
    }

    [LoggerMessage(EventId = 3301, Level = LogLevel.Warning, Message = "Güncelleme başarısız: {Reason}")]
    private static partial void LogUpdateFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 3302, Level = LogLevel.Information, Message = "Tarama ({Trigger}) atlandı: başka bir tarama sürüyor")]
    private static partial void LogScanSkipped(ILogger logger, string trigger);

    [LoggerMessage(EventId = 3303, Level = LogLevel.Error, Message = "Tarama ({Trigger}) başarısız: {Reason}")]
    private static partial void LogScanFailed(ILogger logger, string trigger, string reason);
}
