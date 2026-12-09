using System.Collections.Concurrent;
using Kalkan.Service;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Service;

/// <summary>
/// FAZ 6: RealtimeMonitor kuyruk taşması, DroppedEvents sayacı ve _pending temizliği testleri.
/// </summary>
public sealed class RealtimeReliabilityTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class RecordingProtector : IFileProtector
    {
        public ConcurrentQueue<string> Paths { get; } = new();

        public Task ProtectAsync(string path, CancellationToken cancellationToken)
        {
            Paths.Enqueue(path);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public void Queue_overflow_increments_dropped_events_and_evicts_pending_entries_for_reenqueue()
    {
        // Start() çağrılmadan tüketici çalışmaz; böylece kuyruk taşması deterministik test edilir.
        var protector = new RecordingProtector();
        using var monitor = new RealtimeMonitor(
            protector,
            new RealtimeOptions { Paths = [_temp.Path], QueueCapacity = 2, Debounce = TimeSpan.FromMilliseconds(10) });

        string f1 = Path.Combine(_temp.Path, "f1.bin");
        string f2 = Path.Combine(_temp.Path, "f2.bin");
        string f3 = Path.Combine(_temp.Path, "f3.bin");
        string f4 = Path.Combine(_temp.Path, "f4.bin");

        monitor.Enqueue(f1);
        monitor.Enqueue(f2);
        monitor.Enqueue(f3); // f1 düşer
        monitor.Enqueue(f4); // f2 düşer

        monitor.DroppedEvents.ShouldBe(2);
        monitor.PendingCount.ShouldBe(2);

        // Düşürülen f1 yeniden kuyruğa alınabilmeli (_pending içinde kilitli kalmamalı).
        monitor.Enqueue(f1); // f3 düşer
        monitor.DroppedEvents.ShouldBe(3);
        monitor.PendingCount.ShouldBe(2);
    }

    [Fact]
    public void Duplicate_events_for_same_path_coalesce_without_dropping()
    {
        var protector = new RecordingProtector();
        using var monitor = new RealtimeMonitor(
            protector,
            new RealtimeOptions { Paths = [_temp.Path], QueueCapacity = 2, Debounce = TimeSpan.FromMilliseconds(10) });

        string f1 = Path.Combine(_temp.Path, "same.bin");
        for (int i = 0; i < 20; i++)
        {
            monitor.Enqueue(f1);
        }

        monitor.DroppedEvents.ShouldBe(0);
        monitor.PendingCount.ShouldBe(1);
    }

    [Fact]
    public async Task Concurrent_enqueue_drains_all_files_and_leaves_pending_empty()
    {
        var protector = new RecordingProtector();
        using var monitor = new RealtimeMonitor(
            protector,
            new RealtimeOptions { Paths = [_temp.Path], QueueCapacity = 500, Workers = 2, Debounce = TimeSpan.FromMilliseconds(20) });

        string[] files = [.. Enumerable.Range(0, 25).Select(i => _temp.WriteFile($"dosya-{i}.txt", "icerik"))];
        monitor.Start();

        Parallel.ForEach(files, file => monitor.Enqueue(file));

        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (protector.Paths.Count < files.Length && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(50, Ct);
        }

        protector.Paths.Count.ShouldBe(files.Length);
        monitor.PendingCount.ShouldBe(0);
        monitor.DroppedEvents.ShouldBe(0);
    }
}