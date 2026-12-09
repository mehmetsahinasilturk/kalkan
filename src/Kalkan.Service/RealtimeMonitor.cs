using System.Collections.Concurrent;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>İzleyicinin ayarları.</summary>
internal sealed record RealtimeOptions
{
    /// <summary>İzlenecek klasörler (var olmayanlar atlanır).</summary>
    public required IReadOnlyList<string> Paths { get; init; }

    /// <summary>Taranmaması gereken yollar (karantina, günlükler, istisnalar).</summary>
    public Func<string, bool> IsExcluded { get; init; } = _ => false;

    /// <summary>Son olaydan sonra beklenecek süre: dosya yazımı bitsin, olaylar birleşsin.</summary>
    public TimeSpan Debounce { get; init; } = TimeSpan.FromMilliseconds(750);

    /// <summary>Paralel tarama işçisi sayısı.</summary>
    public int Workers { get; init; } = 2;

    /// <summary>Kuyruğun en büyük uzunluğu; dolarsa en eski olay atılır ve sayılır.</summary>
    public int QueueCapacity { get; init; } = 10_000;
}

/// <summary>
/// Klasörleri <see cref="FileSystemWatcher"/> ile izler. Yeni/değişen dosyalar yinelenenlerden arındırılır,
/// yazımı bitene kadar beklenir ve <see cref="IFileProtector"/>'a verilir.
/// </summary>
internal sealed partial class RealtimeMonitor : IDisposable
{
    private const int LockRetries = 5;

    private readonly IFileProtector _protector;
    private readonly RealtimeOptions _options;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, long> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Channel<string> _queue;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Task> _workers = [];
    private long _dropped;

    public RealtimeMonitor(IFileProtector protector, RealtimeOptions options, TimeProvider? time = null, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(options);
        _protector = protector;
        _options = options;
        _time = time ?? TimeProvider.System;
        _logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
        _queue = Channel.CreateBounded<string>(
            new BoundedChannelOptions(options.QueueCapacity)
            {
                FullMode = BoundedChannelFullMode.DropOldest,
                SingleReader = false,
            },
            OnItemDropped);
    }

    /// <summary>Atılan (kuyruk dolu / sistem tampon taşması) olay sayısı.</summary>
    public long DroppedEvents => Interlocked.Read(ref _dropped);

    /// <summary>Gerçekten izlenen klasörler.</summary>
    public IReadOnlyList<string> WatchedPaths { get; private set; } = [];

    /// <summary>Henüz işlenmemiş benzersiz dosya sayısı (testler için).</summary>
    public int PendingCount => _pending.Count;

    /// <summary>Kuyruğun yapılandırılmış üst kapasitesi.</summary>
    public int QueueCapacity => _options.QueueCapacity;

    /// <summary>İzlemeyi başlatır.</summary>
    public void Start()
    {
        var watched = new List<string>();
        foreach (string path in _options.Paths)
        {
            if (!Directory.Exists(path))
            {
                continue;
            }

            try
            {
                var watcher = new FileSystemWatcher(path)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 64 * 1024,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                };
                watcher.Created += (_, e) => Enqueue(e.FullPath);
                watcher.Changed += (_, e) => Enqueue(e.FullPath);
                watcher.Renamed += (_, e) => Enqueue(e.FullPath);
                watcher.Error += OnWatcherError;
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
        for (int i = 0; i < Math.Max(1, _options.Workers); i++)
        {
            _workers.Add(Task.Run(() => WorkerAsync(_stop.Token)));
        }
    }

    /// <summary>Olayı kuyruğa alır; aynı dosya için bekleyen kayıt varsa yalnızca zamanı tazelenir.</summary>
    internal void Enqueue(string path)
    {
        if (string.IsNullOrEmpty(path) || _options.IsExcluded(path))
        {
            return;
        }

        long now = _time.GetTimestamp();
        if (!_pending.TryAdd(path, now))
        {
            _pending[path] = now;
            return;
        }

        if (!_queue.Writer.TryWrite(path))
        {
            _pending.TryRemove(path, out _);
            Interlocked.Increment(ref _dropped);
        }
    }

    private void OnItemDropped(string droppedPath)
    {
        _pending.TryRemove(droppedPath, out _);
        Interlocked.Increment(ref _dropped);
    }

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        // Sistem tamponu taştı: olaylar kayboldu. Sayılır ve günlüğe yazılır; zamanlanmış tarama boşluğu kapatır.
        Interlocked.Increment(ref _dropped);
        LogWatcherError(_logger, e.GetException().Message);
    }

    private async Task WorkerAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (string path in _queue.Reader.ReadAllAsync(cancellationToken))
            {
                await ProcessAsync(path, cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Durduruluyor.
        }
    }

    private async Task ProcessAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            // Son olaydan beri debounce süresi geçene kadar bekle (yeni olay zamanı ileri iter).
            while (_pending.TryGetValue(path, out long last))
            {
                TimeSpan remaining = _options.Debounce - _time.GetElapsedTime(last);
                if (remaining <= TimeSpan.Zero)
                {
                    break;
                }

                await Task.Delay(remaining, _time, cancellationToken);
            }

            _pending.TryRemove(path, out _);

            if (!File.Exists(path))
            {
                return; // Klasör veya silinmiş/geçici dosya.
            }

            await WaitUntilReadableAsync(path, cancellationToken);
            await _protector.ProtectAsync(path, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            LogProcessFailed(_logger, path, ex.Message);
        }
    }

    /// <summary>Yazan süreç dosyayı bırakana kadar kısa süre dener; olmazsa yine de taranır (tarayıcı paylaşımlı açar).</summary>
    private async Task WaitUntilReadableAsync(string path, CancellationToken cancellationToken)
    {
        for (int attempt = 0; attempt < LockRetries; attempt++)
        {
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                return;
            }
            catch (IOException)
            {
                await Task.Delay(_options.Debounce, _time, cancellationToken);
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }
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
            Task.WaitAll([.. _workers], TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
            // İptal edilen işçiler.
        }

        _stop.Dispose();
    }

    [LoggerMessage(EventId = 3001, Level = LogLevel.Warning, Message = "Klasör izlenemedi: {Path}: {Reason}")]
    private static partial void LogWatchFailed(ILogger logger, string path, string reason);

    [LoggerMessage(EventId = 3002, Level = LogLevel.Warning, Message = "Dosya sistemi izleyicisi hata verdi (olaylar kaybolmuş olabilir): {Reason}")]
    private static partial void LogWatcherError(ILogger logger, string reason);

    [LoggerMessage(EventId = 3003, Level = LogLevel.Warning, Message = "Dosya işlenemedi: {Path}: {Reason}")]
    private static partial void LogProcessFailed(ILogger logger, string path, string reason);
}
