using Kalkan.Core.Engines;
using Kalkan.Engines.ClamAV;
using Kalkan.Service;
using Kalkan.Tests.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;

namespace Kalkan.Tests.Service;

/// <summary>
/// <see cref="EngineHealthMonitor"/> üstel bekleme ve anında uyandırma testleri.
/// </summary>
public sealed class EngineHealthMonitorTests
{
    [Fact]
    public async Task Monitor_retries_with_backoff_and_recovers_clamav_engine_automatically()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] eicar = TestSamples.EicarBytes();

        await using var server = new ToggleableClamdServer(initiallyOnline: false);
        var options = new ClamdOptions { Port = server.Port, CommandTimeout = TimeSpan.FromSeconds(5) };
        var engine = new ClamAvEngine(new ClamdClient(options), allowDeferredConnect: true);
        await engine.InitializeAsync(ct);
        engine.State.ShouldBe(EngineHealthState.Degraded);

        var recoveredTcs = new TaskCompletionSource<EngineHealthSnapshot>(TaskCreationOptions.RunContinuationsAsynchronously);
        engine.HealthChanged += (_, snapshot) =>
        {
            if (snapshot.State == EngineHealthState.Healthy)
            {
                recoveredTcs.TrySetResult(snapshot);
            }
        };

        var monitor = new EngineHealthMonitor(
            () => [engine],
            NullLogger.Instance,
            retrySchedule: [TimeSpan.FromMilliseconds(25), TimeSpan.FromMilliseconds(50)],
            healthyInterval: TimeSpan.FromSeconds(30));

        using var stopCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task monitorTask = monitor.RunAsync(stopCts.Token);

        try
        {
            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (engine.GetHealthSnapshot().ConsecutiveFailures < 2 && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(20, ct);
            }

            EngineHealthSnapshot degradedSnapshot = engine.GetHealthSnapshot();
            degradedSnapshot.ConsecutiveFailures.ShouldBeGreaterThanOrEqualTo(2);
            degradedSnapshot.NextRetryUtc.ShouldNotBeNull();

            server.SetOnline(true);

            EngineHealthSnapshot recoveredSnapshot = await recoveredTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            recoveredSnapshot.State.ShouldBe(EngineHealthState.Healthy);
            recoveredSnapshot.EngineVersion.ShouldBe("ClamAV 1.5.5/27000/Stub");
            recoveredSnapshot.NextRetryUtc.ShouldBeNull();

            EngineResult scan = await engine.ScanAsync(TestTargets.FromBytes(eicar), ct);
            scan.Kind.ShouldBe(EngineResultKind.Detected);
        }
        finally
        {
            await stopCts.CancelAsync();
            try
            {
                await monitorTask;
            }
            catch (OperationCanceledException)
            {
                // Normal durdurma.
            }
        }
    }

    [Fact]
    public async Task SignalWakeUp_interrupts_long_healthy_interval_and_probes_immediately()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var fake = new FakeHealthAwareEngine();
        var monitor = new EngineHealthMonitor(
            () => [fake],
            NullLogger.Instance,
            retrySchedule: [TimeSpan.FromMilliseconds(20)],
            healthyInterval: TimeSpan.FromMinutes(5));

        using var stopCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task monitorTask = monitor.RunAsync(stopCts.Token);

        try
        {
            await Task.Delay(40, ct);
            fake.MarkDegraded();
            monitor.SignalWakeUp();

            await fake.Probed.Task.WaitAsync(TimeSpan.FromSeconds(2), ct);

            fake.ProbeCount.ShouldBeGreaterThanOrEqualTo(1);
            fake.GetHealthSnapshot().State.ShouldBe(EngineHealthState.Healthy);
        }
        finally
        {
            await stopCts.CancelAsync();
            try
            {
                await monitorTask;
            }
            catch (OperationCanceledException)
            {
                // Normal durdurma.
            }
        }
    }

    private sealed class FakeHealthAwareEngine : IHealthAwareEngine
    {
        private int _state = (int)EngineHealthState.Healthy;
        private int _probeCount;
        private DateTimeOffset? _nextRetryUtc;

        public TaskCompletionSource Probed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int ProbeCount => Volatile.Read(ref _probeCount);

        public event EventHandler<EngineHealthSnapshot>? HealthChanged;

        public void MarkDegraded()
        {
            Volatile.Write(ref _state, (int)EngineHealthState.Degraded);
            HealthChanged?.Invoke(this, GetHealthSnapshot());
        }

        public EngineHealthSnapshot GetHealthSnapshot() => new(
            EngineName: "FakeClamAV",
            State: (EngineHealthState)Volatile.Read(ref _state),
            EngineVersion: "1.0",
            NextRetryUtc: _nextRetryUtc);

        public Task<bool> ProbeHealthAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Interlocked.Increment(ref _probeCount);
            Volatile.Write(ref _state, (int)EngineHealthState.Healthy);
            _nextRetryUtc = null;
            EngineHealthSnapshot snap = GetHealthSnapshot();
            HealthChanged?.Invoke(this, snap);
            Probed.TrySetResult();
            return Task.FromResult(true);
        }

        public void SetNextRetryUtc(DateTimeOffset? nextRetryUtc) => _nextRetryUtc = nextRetryUtc;
    }
}