using System.Collections.Concurrent;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Scanning;

namespace Kalkan.Tests.TestSupport;

/// <summary>Davranışı test tarafından belirlenen sahte motor.</summary>
internal sealed class FakeEngine : IScanEngine
{
    private readonly Func<ScanTarget, CancellationToken, ValueTask<EngineResult>> _scan;
    private readonly Exception? _initError;
    private int _callCount;

    public FakeEngine(
        string name,
        EngineCost cost = EngineCost.Cheap,
        Func<ScanTarget, CancellationToken, ValueTask<EngineResult>>? scan = null,
        Exception? initError = null,
        ConcurrentQueue<string>? callLog = null)
    {
        Name = name;
        Cost = cost;
        _initError = initError;
        CallLog = callLog;
        _scan = scan ?? ((_, _) => ValueTask.FromResult(EngineResult.Clean));
    }

    public string Name { get; }

    public EngineCost Cost { get; }

    public ConcurrentQueue<string>? CallLog { get; }

    public ConcurrentBag<ScanTarget> Targets { get; } = [];

    public int CallCount => Volatile.Read(ref _callCount);

    public Task InitializeAsync(CancellationToken cancellationToken)
        => _initError is null ? Task.CompletedTask : Task.FromException(_initError);

    public ValueTask<EngineResult> ScanAsync(ScanTarget target, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _callCount);
        CallLog?.Enqueue(Name);
        Targets.Add(target);
        return _scan(target, cancellationToken);
    }

    public static FakeEngine Detecting(string name, string threat, EngineCost cost = EngineCost.Cheap, ConcurrentQueue<string>? log = null)
        => new(name, cost, (_, _) => ValueTask.FromResult(EngineResult.Detected(threat, Severity.High)), callLog: log);

    public static FakeEngine Throwing(string name, EngineCost cost = EngineCost.Cheap)
        => new(name, cost, (_, _) => throw new InvalidOperationException("motor çöktü"));
}
