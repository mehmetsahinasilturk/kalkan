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

/// <summary>Durum sekmesi: servis durumu, duraklat/sürdür, güncelle, olaylar.</summary>
internal sealed class MainViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private readonly IServiceGateway _gateway;
    private readonly Action _relaunchElevated;
    private bool _available;
    private string _serviceText = "Servis denetleniyor...";
    private string _protectionText = string.Empty;
    private string _statsText = string.Empty;
    private string _enginesText = string.Empty;
    private string _message = string.Empty;

    public MainViewModel(IServiceGateway gateway, bool isAdministrator, Action relaunchElevated)
    {
        _gateway = gateway;
        IsAdministrator = isAdministrator;
        _relaunchElevated = relaunchElevated;
        PauseCommand = new AsyncCommand(() => SendAsync(new IpcRequest { Command = IpcCommands.Pause, Count = 15 }, "Koruma 15 dakika duraklatıldı."), () => IsAvailable);
        ResumeCommand = new AsyncCommand(() => SendAsync(new IpcRequest { Command = IpcCommands.Resume }, "Koruma sürdürüldü."), () => IsAvailable);
        UpdateCommand = new AsyncCommand(() => SendAsync(new IpcRequest { Command = IpcCommands.Update }, "Güncelleme başlatıldı."), () => IsAvailable);
        RelaunchElevatedCommand = new AsyncCommand(() =>
        {
            _relaunchElevated();
            return Task.CompletedTask;
        }, () => !IsAdministrator);
    }

    public bool IsAdministrator { get; }

    public ObservableCollection<EventRow> Events { get; } = [];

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
            StatsText = string.Empty;
            EnginesText = string.Empty;
            return;
        }

        ServiceStatus s = snapshot.Status;
        ServiceText = $"Kalkan servisi çalışıyor (sürüm {s.Version}).";
        ProtectionText = s.Paused
            ? $"Koruma duraklatıldı{(s.PausedUntil is { } until ? $" ({until.ToLocalTime():HH:mm} saatine kadar)" : string.Empty)}."
            : s.RealtimeEnabled ? "Gerçek zamanlı koruma açık." : "Gerçek zamanlı koruma ayarlardan kapatılmış.";
        StatsText = string.Create(Turkish, $"{s.FilesScanned:N0} dosya tarandı · {s.ThreatsFound:N0} tehdit · {s.Quarantined:N0} karantinaya alındı{(s.ScanRunning ? " · tarama sürüyor" : string.Empty)}");
        EnginesText = "Motorlar: " + string.Join(", ", s.Engines);

        Events.Clear();
        foreach (ProtectionEvent e in snapshot.Events.Reverse())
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
