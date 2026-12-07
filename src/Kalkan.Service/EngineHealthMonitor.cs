using System.Threading.Channels;
using Kalkan.Core.Engines;
using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>
/// <see cref="IHealthAwareEngine"/> uygulayan motorları (ör. ClamAV) arka planda yoklar;
/// bağlantı koptuğunda üstel bekleme (backoff) ile yeniden bağlanıp motoru canlı olarak devreye alır.
/// </summary>
internal sealed partial class EngineHealthMonitor
{
    private static readonly TimeSpan[] DefaultRetrySchedule =
    [
        TimeSpan.FromSeconds(2),
        TimeSpan.FromSeconds(5),
        TimeSpan.FromSeconds(10),
        TimeSpan.FromSeconds(20),
        TimeSpan.FromSeconds(30),
        TimeSpan.FromSeconds(60),
    ];

    private static readonly TimeSpan DefaultHealthyInterval = TimeSpan.FromSeconds(60);

    private readonly Func<IReadOnlyList<IHealthAwareEngine>> _getEngines;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;
    private readonly IReadOnlyList<TimeSpan> _retrySchedule;
    private readonly TimeSpan _healthyInterval;
    private readonly Channel<bool> _wakeSignal = Channel.CreateBounded<bool>(
        new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });

    /// <summary>Yeni bir motor sağlık izleyicisi oluşturur.</summary>
    public EngineHealthMonitor(
        Func<IReadOnlyList<IHealthAwareEngine>> getEngines,
        ILogger logger,
        TimeProvider? time = null,
        IReadOnlyList<TimeSpan>? retrySchedule = null,
        TimeSpan? healthyInterval = null)
    {
        ArgumentNullException.ThrowIfNull(getEngines);
        ArgumentNullException.ThrowIfNull(logger);
        _getEngines = getEngines;
        _logger = logger;
        _time = time ?? TimeProvider.System;
        _retrySchedule = retrySchedule is { Count: > 0 } ? retrySchedule : DefaultRetrySchedule;
        _healthyInterval = healthyInterval ?? DefaultHealthyInterval;
    }

    /// <summary>Bekleyen uyku süresini kesip hemen yeni bir yoklama turu başlatır.</summary>
    public void SignalWakeUp() => _wakeSignal.Writer.TryWrite(true);

    /// <summary>İzleme döngüsünü iptal edilene kadar çalıştırır.</summary>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        int attempt = 0;

        while (!cancellationToken.IsCancellationRequested)
        {
            IReadOnlyList<IHealthAwareEngine> engines = _getEngines();
            if (engines.Count == 0)
            {
                await WaitAsync(_healthyInterval, cancellationToken);
                continue;
            }

            bool anyUnhealthy = engines.Any(
                e => e.GetHealthSnapshot().State is EngineHealthState.Degraded or EngineHealthState.Connecting);

            TimeSpan delay;
            if (anyUnhealthy)
            {
                int index = Math.Min(attempt, _retrySchedule.Count - 1);
                delay = _retrySchedule[index];
                attempt++;
            }
            else
            {
                attempt = 0;
                delay = _healthyInterval;
            }

            DateTimeOffset nextUtc = _time.GetUtcNow().Add(delay);
            foreach (IHealthAwareEngine engine in engines)
            {
                EngineHealthSnapshot snap = engine.GetHealthSnapshot();
                engine.SetNextRetryUtc(snap.State == EngineHealthState.Healthy ? null : nextUtc);
            }

            await WaitAsync(delay, cancellationToken);

            // Uyandıktan sonra güncel motor listesini yokla (ReloadEnginesAsync sonrası değişmiş olabilir).
            engines = _getEngines();
            bool stillUnhealthy = false;
            foreach (IHealthAwareEngine engine in engines)
            {
                if (engine.GetHealthSnapshot().State == EngineHealthState.Disabled)
                {
                    continue;
                }

                if (!await ProbeSafeAsync(engine, cancellationToken))
                {
                    stillUnhealthy = true;
                }
            }

            if (!stillUnhealthy)
            {
                attempt = 0;
            }
        }
    }

    private async Task<bool> ProbeSafeAsync(IHealthAwareEngine engine, CancellationToken cancellationToken)
    {
        try
        {
            return await engine.ProbeHealthAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or TimeoutException)
        {
            if (_logger.IsEnabled(LogLevel.Debug))
            {
                string engineName = engine.GetHealthSnapshot().EngineName;
                LogProbeError(_logger, engineName, ex.Message);
            }
            return false;
        }
    }

    private async Task WaitAsync(TimeSpan delay, CancellationToken cancellationToken)
    {
        using var timerCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task delayTask = Task.Delay(delay, _time, timerCts.Token);
        Task<bool> wakeTask = _wakeSignal.Reader.WaitToReadAsync(timerCts.Token).AsTask();

        Task completed = await Task.WhenAny(delayTask, wakeTask);
        await timerCts.CancelAsync();

        if (completed == wakeTask && wakeTask.IsCompletedSuccessfully)
        {
            while (_wakeSignal.Reader.TryRead(out _))
            {
                // Kuyruktaki uyandırma sinyallerini tüket.
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
    }

    [LoggerMessage(EventId = 3420, Level = LogLevel.Debug, Message = "{Engine} sağlık yoklaması beklenmeyen hata verdi: {Reason}")]
    private static partial void LogProbeError(ILogger logger, string engine, string reason);
}