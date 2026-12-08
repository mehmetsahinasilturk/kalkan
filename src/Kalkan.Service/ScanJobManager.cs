using System.Collections.Concurrent;
using System.Diagnostics;
using Kalkan.Core.Scanning;
using Kalkan.Runtime.Ipc;

namespace Kalkan.Service;

/// <summary>
/// IPC üzerinden başlatılan isteğe bağlı tarama işlerini (JobId, ilerleme, iptal, sahip doğrulaması) yönetir.
/// </summary>
internal sealed class ScanJobManager(ProtectionCore core) : IDisposable
{
    private const int MaxRetainedJobs = 20;

    private readonly ConcurrentDictionary<string, JobEntry> _jobs = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<string> _order = new();

    /// <summary>Yeni bir tarama işi başlatır.</summary>
    public (ScanJobSnapshot? Job, string? Error) Start(IReadOnlyList<string> paths, string ownerId)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentException.ThrowIfNullOrWhiteSpace(ownerId);

        if (core.ScanRunning)
        {
            return (null, "Başka bir tarama zaten sürüyor.");
        }

        string jobId = Guid.NewGuid().ToString("N")[..12];
        var entry = new JobEntry(jobId, ownerId, DateTimeOffset.UtcNow);
        _jobs[jobId] = entry;
        _order.Enqueue(jobId);
        TrimOldJobs();

        _ = Task.Run(() => RunJobAsync(entry, paths));
        return (entry.ToSnapshot(), null);
    }

    /// <summary>İzinli çağıran (sahip veya yönetici) için iş durumunu döndürür.</summary>
    public (ScanJobSnapshot? Job, string? Error) Get(string jobId, string callerId, bool isAdmin)
    {
        if (!_jobs.TryGetValue(jobId, out JobEntry? entry))
        {
            return (null, "Tarama işi bulunamadı.");
        }

        if (!isAdmin && !string.Equals(entry.OwnerId, callerId, StringComparison.Ordinal))
        {
            return (null, "Bu tarama işine erişim yetkiniz yok.");
        }

        return (entry.ToSnapshot(), null);
    }

    /// <summary>İzinli çağıran (sahip veya yönetici) için çalışan işi iptal eder.</summary>
    public (ScanJobSnapshot? Job, string? Error) Cancel(string jobId, string callerId, bool isAdmin)
    {
        if (!_jobs.TryGetValue(jobId, out JobEntry? entry))
        {
            return (null, "Tarama işi bulunamadı.");
        }

        if (!isAdmin && !string.Equals(entry.OwnerId, callerId, StringComparison.Ordinal))
        {
            return (null, "Bu tarama işini iptal etme yetkiniz yok.");
        }

        entry.RequestCancel();
        return (entry.ToSnapshot(), null);
    }

    public void Dispose()
    {
        foreach (JobEntry entry in _jobs.Values)
        {
            entry.Dispose();
        }
    }

    private async Task RunJobAsync(JobEntry entry, IReadOnlyList<string> paths)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var progress = new InlineProgress(p => entry.UpdateProgress(p, sw.ElapsedMilliseconds));
            ScanSummary? summary = await core.RunOnDemandScanAsync(paths, progress, entry.Token);
            if (summary is null)
            {
                entry.MarkFailed("Başka bir tarama zaten sürüyor.", sw.ElapsedMilliseconds);
                return;
            }

            entry.MarkCompleted(summary);
        }
        catch (OperationCanceledException)
        {
            entry.MarkCancelled(sw.ElapsedMilliseconds);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            entry.MarkFailed(ex.Message, sw.ElapsedMilliseconds);
        }
    }

    private void TrimOldJobs()
    {
        while (_order.Count > MaxRetainedJobs && _order.TryDequeue(out string? oldId))
        {
            if (_jobs.TryGetValue(oldId, out JobEntry? old) && old.IsFinished && _jobs.TryRemove(oldId, out _))
            {
                old.Dispose();
            }
        }
    }

    private sealed class InlineProgress(Action<ScanProgress> onReport) : IProgress<ScanProgress>
    {
        public void Report(ScanProgress value) => onReport(value);
    }

    private sealed class JobEntry(string jobId, string ownerId, DateTimeOffset startedAt) : IDisposable
    {
        private readonly Lock _gate = new();
        private readonly CancellationTokenSource _cts = new();
        private string _state = "Running";
        private long _durationMs;
        private long _filesScanned;
        private long _filesSkipped;
        private long _bytesScanned;
        private long _threatsFound;
        private long _engineErrors;
        private long _partialScans;
        private long _failedScans;
        private bool _wasCancelled;
        private string? _currentPath;
        private string? _error;
        private IReadOnlyList<ScanJobThreat> _threats = [];

        public string OwnerId { get; } = ownerId;

        public CancellationToken Token => _cts.Token;

        public bool IsFinished
        {
            get
            {
                lock (_gate)
                {
                    return _state != "Running";
                }
            }
        }

        public void RequestCancel()
        {
            try
            {
                _cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        public void UpdateProgress(ScanProgress progress, long elapsedMs)
        {
            lock (_gate)
            {
                _filesScanned = progress.FilesScanned;
                _filesSkipped = progress.FilesSkipped;
                _bytesScanned = progress.BytesScanned;
                _threatsFound = progress.ThreatsFound;
                _currentPath = progress.CurrentPath;
                _durationMs = elapsedMs;
            }
        }

        public void MarkCompleted(ScanSummary summary)
        {
            lock (_gate)
            {
                _state = summary.WasCancelled ? "Cancelled" : "Completed";
                _durationMs = (long)summary.Duration.TotalMilliseconds;
                _filesScanned = summary.FilesScanned;
                _filesSkipped = summary.FilesSkipped;
                _bytesScanned = summary.BytesScanned;
                _threatsFound = summary.Threats.Count;
                _engineErrors = summary.EngineErrors;
                _partialScans = summary.PartialScans;
                _failedScans = summary.FailedScans;
                _wasCancelled = summary.WasCancelled;
                _threats = [.. summary.Threats.Select(t => new ScanJobThreat(
                    t.Path,
                    t.Length,
                    t.Sha256?.ToString(),
                    t.Verdict.ToString(),
                    t.ThreatName,
                    t.MaxSeverity.ToString(),
                    t.PrimaryDetection?.EngineName,
                    t.Trust?.Level.ToString(),
                    t.Trust?.Publisher,
                    t.Note,
                    t.Coverage.ToString()))];
            }
        }

        public void MarkCancelled(long elapsedMs)
        {
            lock (_gate)
            {
                _state = "Cancelled";
                _wasCancelled = true;
                _durationMs = elapsedMs;
            }
        }

        public void MarkFailed(string error, long elapsedMs)
        {
            lock (_gate)
            {
                _state = "Failed";
                _error = error;
                _durationMs = elapsedMs;
            }
        }

        public ScanJobSnapshot ToSnapshot()
        {
            lock (_gate)
            {
                return new ScanJobSnapshot
                {
                    JobId = jobId,
                    State = _state,
                    StartedAt = startedAt,
                    DurationMs = _durationMs,
                    FilesScanned = _filesScanned,
                    FilesSkipped = _filesSkipped,
                    BytesScanned = _bytesScanned,
                    ThreatsFound = _threatsFound,
                    EngineErrors = _engineErrors,
                    PartialScans = _partialScans,
                    FailedScans = _failedScans,
                    WasCancelled = _wasCancelled,
                    CurrentPath = _currentPath,
                    Error = _error,
                    Threats = _threats,
                };
            }
        }

        public void Dispose() => _cts.Dispose();
    }
}