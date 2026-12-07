using System.Collections.ObjectModel;
using System.Globalization;
using Kalkan.Runtime.Ipc;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Olaylar listesindeki bir satır.</summary>
/// <param name="Time">Yerel saatle zaman.</param>
/// <param name="Kind">Tür etiketi.</param>
/// <param name="Subject">Dosya yolu veya açıklama.</param>
/// <param name="Threat">Tehdit adı.</param>
/// <param name="Action">Uygulanan eylem.</param>
internal sealed record EventRow(string Time, string Kind, string Subject, string Threat, string Action)
{
    public static EventRow From(ProtectionEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        return new EventRow(
            e.Time.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.GetCultureInfo("tr-TR")),
            EventText.KindLabel(e.Kind),
            e.Path ?? e.Detail ?? string.Empty,
            e.Threat ?? string.Empty,
            EventText.ActionLabel(e.Action));
    }
}

/// <summary>Durum kokpiti: servis durumu, kalkan seviyesi, metrikler, duraklat/sürdür, güncelle ve olay günlüğü.</summary>
internal sealed class MainViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private readonly IServiceGateway _gateway;
    private readonly Action _relaunchElevated;
    private bool _available;
    private bool _isPaused;
    private bool _isScanRunning;
    private bool _isQuietMode;
    private string _statusLevel = "Offline";
    private string _heroTitle = "Servis denetleniyor...";
    private string _heroSubtitle = "Kalkan koruma servisi ile bağlantı kuruluyor.";
    private string _versionBadge = "Kalkan";
    private string _serviceText = "Servis denetleniyor...";
    private string _protectionText = string.Empty;
    private string _statsText = string.Empty;
    private string _enginesText = string.Empty;
    private string _filesScannedText = "0";
    private string _threatsFoundText = "0";
    private string _quarantinedText = "0";
    private string _watchedPathsText = "0 klasör";
    private string _nextScheduledScanText = "Kapalı";
    private string _nextUpdateText = "Otomatik";
    private string _message = string.Empty;
    private string? _lastEventsSignature;

    public MainViewModel(IServiceGateway gateway, bool isAdministrator, Action relaunchElevated)
    {
        _gateway = gateway;
        IsAdministrator = isAdministrator;
        _relaunchElevated = relaunchElevated;
        PauseCommand = new AsyncCommand(
            () => SendAsync(new IpcRequest { Command = IpcCommands.Pause, Count = 15 }, "Koruma 15 dakika duraklatıldı."),
            () => IsAvailable);
        ResumeCommand = new AsyncCommand(
            () => SendAsync(new IpcRequest { Command = IpcCommands.Resume }, "Koruma sürdürüldü."),
            () => IsAvailable);
        UpdateCommand = new AsyncCommand(
            () => SendAsync(new IpcRequest { Command = IpcCommands.Update }, "İmza ve web listeleri güncelleniyor..."),
            () => IsAvailable);
        RelaunchElevatedCommand = new AsyncCommand(() =>
        {
            _relaunchElevated();
            return Task.CompletedTask;
        }, () => !IsAdministrator);
    }

    public bool IsAdministrator { get; }

    public ObservableCollection<EventRow> Events { get; } = [];

    public ObservableCollection<string> ActiveEngines { get; } = [];

    /// <summary>Ana ekranda canlı durum rengiyle gösterilen motor rozetleri.</summary>
    public ObservableCollection<EngineBadge> EngineBadges { get; } = [];

    public AsyncCommand PauseCommand { get; }

    public AsyncCommand ResumeCommand { get; }

    public AsyncCommand UpdateCommand { get; }

    public AsyncCommand RelaunchElevatedCommand { get; }

    public bool IsAvailable
    {
        get => _available;
        private set
        {
            if (Set(ref _available, value))
            {
                PauseCommand.RaiseCanExecuteChanged();
                ResumeCommand.RaiseCanExecuteChanged();
                UpdateCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsPaused
    {
        get => _isPaused;
        private set => Set(ref _isPaused, value);
    }

    public bool IsScanRunning
    {
        get => _isScanRunning;
        private set => Set(ref _isScanRunning, value);
    }

    /// <summary>Açıkken tepsi bildirim balonları sessize alınır; olaylar kaydedilmeye devam eder.</summary>
    public bool IsQuietMode
    {
        get => _isQuietMode;
        set => Set(ref _isQuietMode, value);
    }

    /// <summary>Görsel durum düzeyi: Protected, Paused, Threat, Offline.</summary>
    public string StatusLevel
    {
        get => _statusLevel;
        private set => Set(ref _statusLevel, value);
    }

    public string HeroTitle
    {
        get => _heroTitle;
        private set => Set(ref _heroTitle, value);
    }

    public string HeroSubtitle
    {
        get => _heroSubtitle;
        private set => Set(ref _heroSubtitle, value);
    }

    public string VersionBadge
    {
        get => _versionBadge;
        private set => Set(ref _versionBadge, value);
    }

    public string ServiceText
    {
        get => _serviceText;
        private set => Set(ref _serviceText, value);
    }

    public string ProtectionText
    {
        get => _protectionText;
        private set => Set(ref _protectionText, value);
    }

    public string StatsText
    {
        get => _statsText;
        private set => Set(ref _statsText, value);
    }

    public string EnginesText
    {
        get => _enginesText;
        private set => Set(ref _enginesText, value);
    }

    public string FilesScannedText
    {
        get => _filesScannedText;
        private set => Set(ref _filesScannedText, value);
    }

    public string ThreatsFoundText
    {
        get => _threatsFoundText;
        private set => Set(ref _threatsFoundText, value);
    }

    public string QuarantinedText
    {
        get => _quarantinedText;
        private set => Set(ref _quarantinedText, value);
    }

    public string WatchedPathsText
    {
        get => _watchedPathsText;
        private set => Set(ref _watchedPathsText, value);
    }

    public string NextScheduledScanText
    {
        get => _nextScheduledScanText;
        private set => Set(ref _nextScheduledScanText, value);
    }

    public string NextUpdateText
    {
        get => _nextUpdateText;
        private set => Set(ref _nextUpdateText, value);
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>Yeni bir yoklama sonucunu ekrana yansıtır.</summary>
    public void Apply(ServiceSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        IsAvailable = snapshot.Available;
        if (!snapshot.Available || snapshot.Status is null)
        {
            ServiceText = "Kalkan servisi çalışmıyor. Yönetici olarak 'kalkan service install' ve 'kalkan service start' çalıştırın.";
            ProtectionText = "Gerçek zamanlı koruma kapalı.";
            HeroTitle = "Koruma servisi çalışmıyor";
            HeroSubtitle = "Arka plan koruması kapalı; yine de Tarama Merkezi'nden elle tarama yapabilirsiniz.";
            StatusLevel = "Offline";
            IsPaused = false;
            IsScanRunning = false;
            StatsText = string.Empty;
            EnginesText = string.Empty;
            FilesScannedText = "0";
            ThreatsFoundText = "0";
            QuarantinedText = "0";
            WatchedPathsText = "0 klasör";
            NextScheduledScanText = "Kapalı";
            NextUpdateText = "Bilinmiyor";
            if (ActiveEngines.Count > 0)
            {
                ActiveEngines.Clear();
                EngineBadges.Clear();
            }

            return;
        }

        ServiceStatus s = snapshot.Status;
        IsPaused = s.Paused;
        IsScanRunning = s.ScanRunning;
        VersionBadge = string.IsNullOrWhiteSpace(s.Version) ? "Kalkan" : $"v{s.Version}";
        ServiceText = $"Kalkan servisi çalışıyor (sürüm {s.Version}).";
        ProtectionText = s.Paused
            ? $"Koruma duraklatıldı{(s.PausedUntil is { } until ? $" ({until.ToLocalTime():HH:mm} saatine kadar)" : string.Empty)}."
            : s.RealtimeEnabled ? "Gerçek zamanlı koruma açık." : "Gerçek zamanlı koruma ayarlardan kapatılmış.";

        if (s.Paused)
        {
            StatusLevel = "Paused";
            HeroTitle = "Koruma geçici olarak duraklatıldı";
            HeroSubtitle = ProtectionText;
        }
        else if (!s.RealtimeEnabled)
        {
            StatusLevel = "Paused";
            HeroTitle = "Gerçek zamanlı koruma kapalı";
            HeroSubtitle = "Kalkanlar & Ayarlar sekmesinden gerçek zamanlı korumayı yeniden etkinleştirebilirsiniz.";
        }
        else if (s.ThreatsFound > s.Quarantined)
        {
            StatusLevel = "Threat";
            HeroTitle = "İncelenmesi gereken tehdit var";
            HeroSubtitle = "Tespit edilen dosyalar olay günlüğüne kaydedildi. Tarama veya Karantina sekmesinden işlem yapabilirsiniz.";
        }
        else
        {
            StatusLevel = "Protected";
            HeroTitle = "Sisteminiz korunuyor";
            HeroSubtitle = "Windows Defender ile uyumlu çok motorlu gerçek zamanlı koruma arka planda etkin.";
        }

        StatsText = string.Create(Turkish, $"{s.FilesScanned:N0} dosya tarandı · {s.ThreatsFound:N0} tehdit · {s.Quarantined:N0} karantinaya alındı{(s.ScanRunning ? " · tarama sürüyor" : string.Empty)}");
        EnginesText = "Motorlar: " + string.Join(", ", s.Engines);
        FilesScannedText = s.FilesScanned.ToString("N0", Turkish);
        ThreatsFoundText = s.ThreatsFound.ToString("N0", Turkish);
        QuarantinedText = s.Quarantined.ToString("N0", Turkish);
        WatchedPathsText = string.Create(Turkish, $"{s.WatchedPaths.Count} klasör");
        NextScheduledScanText = s.NextScheduledScan is { } nextScan
            ? nextScan.ToLocalTime().ToString("dd.MM HH:mm", Turkish)
            : "Kapalı";
        NextUpdateText = s.NextUpdate is { } nextUpdate
            ? nextUpdate.ToLocalTime().ToString("dd.MM HH:mm", Turkish)
            : "Otomatik";

        SyncEngines(s.Engines);
        SyncEvents(snapshot.Events);
    }

    private void SyncEngines(IReadOnlyList<string> engines)
    {
        if (ActiveEngines.Count == engines.Count && ActiveEngines.SequenceEqual(engines, StringComparer.Ordinal))
        {
            return;
        }

        ActiveEngines.Clear();
        EngineBadges.Clear();
        foreach (string engine in engines)
        {
            ActiveEngines.Add(engine);
            EngineBadges.Add(EngineBadge.FromDescription(engine));
        }
    }

    private void SyncEvents(IReadOnlyList<ProtectionEvent> events)
    {
        string signature = events.Count == 0
            ? "0"
            : string.Create(
                CultureInfo.InvariantCulture,
                $"{events.Count}|{events[^1].Time.UtcTicks}|{events[^1].Kind}|{events[^1].Path}|{events[^1].Action}");

        if (string.Equals(_lastEventsSignature, signature, StringComparison.Ordinal))
        {
            return;
        }

        _lastEventsSignature = signature;
        Events.Clear();
        foreach (ProtectionEvent e in events.Reverse())
        {
            Events.Add(EventRow.From(e));
        }
    }

    private async Task SendAsync(IpcRequest request, string success)
    {
        try
        {
            IpcResponse response = await _gateway.SendAsync(request, CancellationToken.None);
            Message = response.Ok
                ? success
                : (response.Error ?? "İşlem başarısız.") + (IsAdministrator ? string.Empty : " Bu işlem için 'Yönetici olarak aç' gerekebilir.");
        }
        catch (ServiceUnavailableException ex)
        {
            Message = ex.Message;
        }
    }
}