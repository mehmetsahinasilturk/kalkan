using System.Collections.Concurrent;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.IO;

namespace Kalkan.Core.Scanning;

/// <summary>
/// Paralel tarama iş parçacıklarından gelen sonuçları kilitsiz olarak toplar.
/// </summary>
/// <remarks>
/// Temiz dosyalar yalnızca sayılır, saklanmaz: 1 milyon dosyalık bir tam taramada bellek
/// kullanımı dosya sayısıyla büyümemeli. Sorun kayıtları <see cref="ScanOptions.MaxRecordedIssues"/> ile sınırlıdır.
/// </remarks>
internal sealed class ScanResultCollector
{
    private readonly ConcurrentQueue<FileScanResult> _threats = new();
    private readonly ConcurrentQueue<ScanIssue> _issues = new();
    private readonly int _maxIssues;

    private long _filesScanned;
    private long _filesSkipped;
    private long _bytesScanned;
    private long _engineErrors;
    private long _threatCount;
    private long _totalIssues;
    private long _partialScans;
    private long _failedScans;

    public ScanResultCollector(int maxIssues) => _maxIssues = maxIssues;

    public long ThreatCount => Interlocked.Read(ref _threatCount);

    public void Record(FileScanResult result)
    {
        switch (result.Verdict)
        {
            case Verdict.Skipped:
                Interlocked.Increment(ref _filesSkipped);
                AddIssue(result.Path, result.Note ?? "Atlandı.");
                return;

            case Verdict.Malicious:
            case Verdict.Suspicious:
                _threats.Enqueue(result);
                Interlocked.Increment(ref _threatCount);
                break;

            case Verdict.Error:
                Interlocked.Increment(ref _failedScans);
                AddIssue(result.Path, result.Note ?? "Tüm motorlar hata verdi.");
                break;

            case Verdict.Clean:
                if (result.Coverage == ScanCoverage.Partial)
                {
                    Interlocked.Increment(ref _partialScans);
                }

                break;
        }

        Interlocked.Increment(ref _filesScanned);
        if (result.Length > 0)
        {
            Interlocked.Add(ref _bytesScanned, result.Length);
        }

        foreach (EngineFinding finding in result.Findings)
        {
            if (finding.Result.Kind == EngineResultKind.Failed)
            {
                Interlocked.Increment(ref _engineErrors);
                AddIssue(result.Path, $"{finding.EngineName}: {finding.Result.Message}");
            }
        }
    }

    public void Record(EnumerationIssue issue)
    {
        if (issue.IsSkippedFile)
        {
            Interlocked.Increment(ref _filesSkipped);
        }

        AddIssue(issue.Path, issue.Message);
    }

    public ScanProgress Snapshot(string? currentPath, TimeSpan elapsed) => new(
        Interlocked.Read(ref _filesScanned),
        Interlocked.Read(ref _filesSkipped),
        Interlocked.Read(ref _threatCount),
        Interlocked.Read(ref _bytesScanned),
        currentPath,
        elapsed);

    public ScanSummary ToSummary(DateTimeOffset startedAt, TimeSpan duration, bool wasCancelled) => new(
        startedAt,
        duration,
        Interlocked.Read(ref _filesScanned),
        Interlocked.Read(ref _filesSkipped),
        Interlocked.Read(ref _bytesScanned),
        Interlocked.Read(ref _engineErrors),
        [.. _threats.OrderBy(t => t.Path, StringComparer.OrdinalIgnoreCase)],
        [.. _issues],
        Interlocked.Read(ref _totalIssues),
        wasCancelled,
        Interlocked.Read(ref _partialScans),
        Interlocked.Read(ref _failedScans));

    private void AddIssue(string path, string message)
    {
        long count = Interlocked.Increment(ref _totalIssues);
        if (count <= _maxIssues)
        {
            _issues.Enqueue(new ScanIssue(path, message));
        }
    }
}
