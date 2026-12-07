using System.Collections.Concurrent;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Engines.ClamAV;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Engines;

/// <summary>
/// ClamAvEngine ertelenmiş bağlantı, devre kesici ve canlı yeniden bağlanma (Hot-Reconnect) testleri.
/// </summary>
public sealed class ClamAvHotReconnectTests
{
    private static readonly EngineResultKind NotScannedKind = EngineResult.NotScanned(string.Empty).Kind;

    private static ClamdOptions OptionsFor(ToggleableClamdServer server)
        => new() { Port = server.Port, CommandTimeout = TimeSpan.FromSeconds(5) };

    [Fact]
    public async Task Deferred_engine_starts_degraded_when_clamd_unreachable_then_recovers_and_detects_eicar()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] eicar = TestSamples.EicarBytes();

        await using var server = new ToggleableClamdServer(initiallyOnline: false);
        var engine = new ClamAvEngine(new ClamdClient(OptionsFor(server)), allowDeferredConnect: true);
        var transitions = new ConcurrentQueue<EngineHealthState>();
        engine.HealthChanged += (_, snapshot) => transitions.Enqueue(snapshot.State);

        await engine.InitializeAsync(ct);

        engine.State.ShouldBe(EngineHealthState.Degraded);
        EngineResult skipped = await engine.ScanAsync(TestTargets.FromBytes(eicar), ct);
        skipped.Kind.ShouldBe(NotScannedKind);

        server.SetOnline(true);
        bool recovered = await engine.ProbeHealthAsync(ct);

        recovered.ShouldBeTrue();
        engine.State.ShouldBe(EngineHealthState.Healthy);
        engine.Version.ShouldBe("ClamAV 1.5.5/27000/Stub");

        EngineResult detected = await engine.ScanAsync(TestTargets.FromBytes(eicar), ct);
        detected.Kind.ShouldBe(EngineResultKind.Detected);
        detected.ThreatName.ShouldBe("ClamAV.Win.Test.EICAR_HDB-1");
        detected.Severity.ShouldBe(Severity.Low);
        transitions.ToArray().ShouldBe([EngineHealthState.Degraded, EngineHealthState.Healthy]);
    }

    [Fact]
    public async Task Runtime_disconnect_switches_to_degraded_without_failing_scan_and_recovers_when_server_returns()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] eicar = TestSamples.EicarBytes();

        await using var server = new ToggleableClamdServer(initiallyOnline: true);
        var engine = new ClamAvEngine(new ClamdClient(OptionsFor(server)), allowDeferredConnect: true);
        await engine.InitializeAsync(ct);
        engine.State.ShouldBe(EngineHealthState.Healthy);

        var transitions = new ConcurrentQueue<EngineHealthState>();
        engine.HealthChanged += (_, snapshot) => transitions.Enqueue(snapshot.State);

        server.SetOnline(false);
        EngineResult duringOutage = await engine.ScanAsync(TestTargets.FromBytes(eicar), ct);

        duringOutage.Kind.ShouldBe(NotScannedKind);
        engine.State.ShouldBe(EngineHealthState.Degraded);

        server.SetOnline(true);
        (await engine.ProbeHealthAsync(ct)).ShouldBeTrue();
        engine.State.ShouldBe(EngineHealthState.Healthy);

        EngineResult afterRecovery = await engine.ScanAsync(TestTargets.FromBytes(eicar), ct);
        afterRecovery.Kind.ShouldBe(EngineResultKind.Detected);
        transitions.ToArray().ShouldBe([EngineHealthState.Degraded, EngineHealthState.Healthy]);
    }

    [Fact]
    public async Task Degraded_engine_short_circuits_concurrent_scans_without_opening_sockets()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] eicar = TestSamples.EicarBytes();

        await using var server = new ToggleableClamdServer(initiallyOnline: false);
        var engine = new ClamAvEngine(new ClamdClient(OptionsFor(server)), allowDeferredConnect: true);
        await engine.InitializeAsync(ct);
        engine.State.ShouldBe(EngineHealthState.Degraded);

        int connectionsBefore = server.ConnectionCount;
        Task<EngineResult>[] tasks =
        [
            .. Enumerable.Range(0, 20)
                .Select(_ => engine.ScanAsync(TestTargets.FromBytes(eicar), ct).AsTask()),
        ];

        EngineResult[] results = await Task.WhenAll(tasks);

        results.All(r => r.Kind == NotScannedKind).ShouldBeTrue();
        server.ConnectionCount.ShouldBe(connectionsBefore);
    }
}