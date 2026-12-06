using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Ayarlar sekmesi: servis ayarlarının temel kısmı.</summary>
internal sealed class SettingsViewModel : ObservableObject
{
    private readonly IServiceGateway _gateway;
    private readonly RegistryIntegration _registry;
    private readonly string _executablePath;
    private KalkanSettings _loaded = new();
    private bool _realtimeEnabled = true;
    private bool _autoQuarantine;
    private bool _updatesEnabled = true;
    private bool _scheduleEnabled;
    private string _scheduleTime = "03:00";
    private bool _shellMenu;
    private bool _autostart;
    private string _message = string.Empty;

    public SettingsViewModel(IServiceGateway gateway, RegistryIntegration registry, string executablePath)
    {
        _gateway = gateway;
        _registry = registry;
        _executablePath = executablePath;
        _shellMenu = registry.IsShellRegistered();
        _autostart = registry.IsAutostartEnabled();
        LoadCommand = new AsyncCommand(LoadAsync);
        SaveCommand = new AsyncCommand(SaveAsync);
    }

    public AsyncCommand LoadCommand { get; }

    public AsyncCommand SaveCommand { get; }

    public bool RealtimeEnabled
    {
        get => _realtimeEnabled;
        set => Set(ref _realtimeEnabled, value);
    }

    /// <summary>Varsayılan kapalıdır; açılırsa yalnızca kesin zararlı, Microsoft imzalı olmayan dosyalar taşınır.</summary>
    public bool AutoQuarantine
    {
        get => _autoQuarantine;
        set => Set(ref _autoQuarantine, value);
    }

    public bool UpdatesEnabled
    {
        get => _updatesEnabled;
        set => Set(ref _updatesEnabled, value);
    }

    public bool ScheduleEnabled
    {
        get => _scheduleEnabled;
        set => Set(ref _scheduleEnabled, value);
    }

    public string ScheduleTime
    {
        get => _scheduleTime;
        set => Set(ref _scheduleTime, value);
    }

    /// <summary>Dosya ve klasör sağ tık menüsünde "Kalkan ile tara".</summary>
    public bool ShellMenu
    {
        get => _shellMenu;
        set => Set(ref _shellMenu, value);
    }

    /// <summary>Oturum açılışında tepside başlat.</summary>
    public bool Autostart
    {
        get => _autostart;
        set => Set(ref _autostart, value);
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>Servisten geçerli ayarları okur.</summary>
    public async Task LoadAsync()
    {
        try
        {
            IpcResponse response = await _gateway.SendAsync(new IpcRequest { Command = IpcCommands.GetSettings }, CancellationToken.None);
            if (!response.Ok || response.Settings is null)
            {
                Message = response.Error ?? "Ayarlar okunamadı.";
                return;
            }

            _loaded = response.Settings;
            RealtimeEnabled = _loaded.Realtime.Enabled;
            AutoQuarantine = _loaded.Realtime.AutoQuarantine;
            UpdatesEnabled = _loaded.Updates.Enabled;
            ScheduleEnabled = _loaded.Schedule.Enabled;
            ScheduleTime = _loaded.Schedule.Time;
            Message = "Ayarlar yüklendi.";
        }
        catch (ServiceUnavailableException ex)
        {
            Message = ex.Message;
        }
    }

    /// <summary>Değişiklikleri servise gönderir (yönetici gerekir) ve kullanıcı düzeyindeki kayıtları uygular.</summary>
    public async Task SaveAsync()
    {
        ApplyRegistry();

        KalkanSettings updated = _loaded with
        {
            Realtime = _loaded.Realtime with { Enabled = RealtimeEnabled, AutoQuarantine = AutoQuarantine },
            Updates = _loaded.Updates with { Enabled = UpdatesEnabled },
            Schedule = _loaded.Schedule with { Enabled = ScheduleEnabled, Time = ScheduleTime },
        };

        IReadOnlyList<string> errors = updated.Validate();
        if (errors.Count > 0)
        {
            Message = "Geçersiz ayar: " + string.Join("; ", errors);
            return;
        }

        try
        {
            IpcResponse response = await _gateway.SendAsync(new IpcRequest { Command = IpcCommands.SetSettings, Settings = updated }, CancellationToken.None);
            if (response.Ok)
            {
                _loaded = updated;
                Message = "Ayarlar kaydedildi.";
            }
            else
            {
                Message = response.Error ?? "Ayarlar kaydedilemedi.";
            }
        }
        catch (ServiceUnavailableException ex)
        {
            Message = ex.Message;
        }
    }

    private void ApplyRegistry()
    {
        if (ShellMenu)
        {
            _registry.RegisterShell(_executablePath);
        }
        else
        {
            _registry.UnregisterShell();
        }

        if (Autostart)
        {
            _registry.EnableAutostart(_executablePath);
        }
        else
        {
            _registry.DisableAutostart();
        }
    }
}
