using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>
/// Çıkarılabilir sürücülerin takılmasını yoklayarak (5 sn) sezer ve yeni sürücüyü taratır. Servis penceresiz
/// çalıştığından aygıt bildirimi (WM_DEVICECHANGE) yerine yoklama kullanılır.
/// </summary>
internal sealed partial class UsbMonitor
{
    /// <summary>Yoklama aralığı.</summary>
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);

    private readonly Func<IReadOnlyList<string>> _listDrives;
    private readonly Func<string, CancellationToken, Task<bool>> _onInserted;
    private readonly Action<string, IReadOnlyList<UsbFinding>>? _onFindings;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly HashSet<string> _known = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _retries = new(StringComparer.OrdinalIgnoreCase);
    private bool _first = true;

    /// <param name="listDrives">Hazır çıkarılabilir sürücülerin kök yolları.</param>
    /// <param name="onInserted">Yeni sürücü için çağrılır; tarama başlatılamadıysa (başka tarama sürüyor) <c>false</c> döndürür ve birkaç kez yeniden denenir.</param>
    /// <param name="time">Zaman sağlayıcı.</param>
    /// <param name="logger">Günlükleyici.</param>
    /// <param name="onFindings">Sürücüde autorun/LNK/gizli yürütülebilir bulgusu çıkarsa çağrılır.</param>
    public UsbMonitor(
        Func<IReadOnlyList<string>> listDrives,
        Func<string, CancellationToken, Task<bool>> onInserted,
        TimeProvider? time = null,
        ILogger? logger = null,
        Action<string, IReadOnlyList<UsbFinding>>? onFindings = null)
    {
        _listDrives = listDrives;
        _onInserted = onInserted;
        _onFindings = onFindings;
        _time = time ?? TimeProvider.System;
        _logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
    }

    /// <summary>Gerçek sistemde hazır, çıkarılabilir türdeki sürücüler.</summary>
    public static IReadOnlyList<string> ListRemovableDrives()
    {
        var roots = new List<string>();
        try
        {
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType == DriveType.Removable && drive.IsReady)
                {
                    roots.Add(drive.RootDirectory.FullName);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Sürücü listelenemedi; sonraki yoklamada yeniden denenir.
        }

        return roots;
    }

    /// <summary>Döngü; iptal edilene kadar yoklar.</summary>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(PollInterval, _time);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken))
            {
                await PollOnceAsync(cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Servis duruyor.
        }
    }

    /// <summary>Tek yoklama (testler doğrudan çağırır). Servis açılırken zaten takılı olan sürücüler taranmaz.</summary>
    public async Task PollOnceAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<string> current = _listDrives();
        var present = new HashSet<string>(current, StringComparer.OrdinalIgnoreCase);
        _known.IntersectWith(present); // Çıkarılan sürücü unutulur; yeniden takılınca yine taranır.
        foreach (string root in _retries.Keys.Where(r => !present.Contains(r)).ToList())
        {
            _retries.Remove(root);
        }

        foreach (string root in current)
        {
            if (_known.Contains(root))
            {
                continue;
            }

            if (_first)
            {
                _known.Add(root);
                continue;
            }

            IReadOnlyList<UsbFinding> usbFindings = UsbThreatInspector.InspectDrive(root);
            if (usbFindings.Count > 0)
            {
                LogUsbFindings(_logger, root, usbFindings.Count);
                _onFindings?.Invoke(root, usbFindings);
            }

            bool started;
            try
            {
                started = await _onInserted(root, cancellationToken);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                LogFailed(_logger, root, ex.Message);
                started = true; // Tekrar tekrar aynı hatayı denemeyelim.
            }

            if (started)
            {
                _known.Add(root);
                _retries.Remove(root);
            }
            else
            {
                int attempts = _retries.GetValueOrDefault(root) + 1;
                _retries[root] = attempts;
                if (attempts >= 12)
                {
                    _known.Add(root); // ~1 dakika denendi; vazgeç.
                    _retries.Remove(root);
                    LogGaveUp(_logger, root);
                }
            }
        }

        _first = false;
    }

    [LoggerMessage(EventId = 3601, Level = LogLevel.Warning, Message = "Çıkarılabilir sürücü işlenemedi: {Root}: {Reason}")]
    private static partial void LogFailed(ILogger logger, string root, string reason);

    [LoggerMessage(EventId = 3602, Level = LogLevel.Warning, Message = "Çıkarılabilir sürücü taranamadı (başka tarama sürüyordu): {Root}")]
    private static partial void LogGaveUp(ILogger logger, string root);

    [LoggerMessage(EventId = 3603, Level = LogLevel.Warning, Message = "Çıkarılabilir sürücüde {Count} adet USB tehdit göstergesi tespit edildi: {Root}")]
    private static partial void LogUsbFindings(ILogger logger, string root, int count);
}
