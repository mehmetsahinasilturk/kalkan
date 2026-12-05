using System.Threading.Channels;
using Kalkan.Runtime;
using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>
/// Belge klasörlerini izler ve olayları <see cref="RansomwareDetector"/>'a verir. Olaylar sınırlı bir kuyruğa yazılır
/// (kuyruk dolarsa en eskisi atılır); tek bir tüketici G/Ç yapan entropi örneklemesini sırayla yürütür.
/// </summary>
internal sealed partial class ActivityMonitor : IDisposable
{
    private readonly RansomwareDetector _detector;
    private readonly IReadOnlyList<string> _paths;
    private readonly Func<string, bool> _isExcluded;
    private readonly Action<RansomwareAlert> _onAlert;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly Channel<FileActivity> _queue = Channel.CreateBounded<FileActivity>(new BoundedChannelOptions(20_000)
    {
        FullMode = BoundedChannelFullMode.DropOldest,
        SingleReader = true,
    });
    private readonly CancellationTokenSource _stop = new();
    private Task? _consumer;

    public ActivityMonitor(
        RansomwareDetector detector,
        IReadOnlyList<string> paths,
        Func<string, bool> isExcluded,
        Action<RansomwareAlert> onAlert,
        TimeProvider? time = null,
        ILogger? logger = null)
    {
        _detector = detector;
        _paths = paths;
        _isExcluded = isExcluded;
        _onAlert = onAlert;
        _time = time ?? TimeProvider.System;
        _logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
    }

    /// <summary>Gerçekten izlenen klasörler.</summary>
    public IReadOnlyList<string> WatchedPaths { get; private set; } = [];

    /// <summary>İzlemeyi başlatır.</summary>
    public void Start()
    {
        var watched = new List<string>();
        foreach (string path in _paths.Where(Directory.Exists))
        {
            try
            {
                var watcher = new FileSystemWatcher(path)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 64 * 1024,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                };
                watcher.Created += (_, e) => Post(e.FullPath, null, FileActivityKind.Created);
                watcher.Changed += (_, e) => Post(e.FullPath, null, FileActivityKind.Modified);
                watcher.Deleted += (_, e) => Post(e.FullPath, null, FileActivityKind.Deleted);
                watcher.Renamed += (_, e) => Post(e.FullPath, e.OldFullPath, FileActivityKind.Renamed);
                watcher.Error += (_, e) => LogWatcherError(_logger, e.GetException().Message);
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
                watched.Add(path);
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
            {
                LogWatchFailed(_logger, path, ex.Message);
            }
        }

        WatchedPaths = watched;
        _consumer = Task.Run(() => ConsumeAsync(_stop.Token));
    }

    internal void Post(string path, string? oldPath, FileActivityKind kind)
    {
        if (_isExcluded(path))
        {
            return;
        }

        _queue.Writer.TryWrite(new FileActivity(path, oldPath, kind, _time.GetUtcNow()));
    }

    private async Task ConsumeAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (FileActivity activity in _queue.Reader.ReadAllAsync(cancellationToken))
            {
                try
                {
                    RansomwareAlert? alert = _detector.Observe(activity);
                    if (alert is not null)
                    {
                        _onAlert(alert);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
                {
                    LogObserveFailed(_logger, ex.Message);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Durduruluyor.
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (FileSystemWatcher watcher in _watchers)
        {
            watcher.EnableRaisingEvents = false;
            watcher.Dispose();
        }

        _watchers.Clear();
        _queue.Writer.TryComplete();
        _stop.Cancel();
        try
        {
            _consumer?.Wait(TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
            // İptal.
        }

        _stop.Dispose();
    }

    [LoggerMessage(EventId = 3501, Level = LogLevel.Warning, Message = "Fidye izleme klasörü izlenemedi: {Path}: {Reason}")]
    private static partial void LogWatchFailed(ILogger logger, string path, string reason);

    [LoggerMessage(EventId = 3502, Level = LogLevel.Warning, Message = "Fidye izleme olayları kaybolmuş olabilir: {Reason}")]
    private static partial void LogWatcherError(ILogger logger, string reason);

    [LoggerMessage(EventId = 3503, Level = LogLevel.Warning, Message = "Fidye izleme olayı işlenemedi: {Reason}")]
    private static partial void LogObserveFailed(ILogger logger, string reason);
}
