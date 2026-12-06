using System.Globalization;
using System.Security.Cryptography;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.UI.Services;
using Kalkan.Updater.AbuseCh;

namespace Kalkan.UI.ViewModels;

/// <summary>Kalkanlar ve ayarlar sekmesi: gerçek zamanlı koruma, fidye yazılımı, USB, web listeleri, zamanlama, Auth-Key ve kabuk entegrasyonu.</summary>
internal sealed class SettingsViewModel : ObservableObject
{
    private readonly IServiceGateway _gateway;
    private readonly RegistryIntegration _registry;
    private readonly string _executablePath;
    private readonly AbuseChKeyStore? _keyStore;
    private readonly bool _isAdministrator;
    private KalkanSettings _loaded = new();
    private bool _realtimeEnabled = true;
    private bool _autoQuarantine;
    private bool _updatesEnabled = true;
    private bool _webListsEnabled = true;
    private string _updateIntervalHoursText = "24";
    private string _maxFileSizeMegabytesText = "100";
    private string _webExtensionDirectory = string.Empty;
    private bool _ransomwareEnabled = true;
    private bool _usbScanOnInsert = true;
    private bool _useScanCache = true;
    private bool _scheduleEnabled;
    private string _scheduleTime = "03:00";
    private bool _shellMenu;
    private bool _autostart;
    private string _abuseChKeyInput = string.Empty;
    private string _abuseChKeyStatusText = "Tanımlı değil";
    private string _message = string.Empty;

    public SettingsViewModel(
        IServiceGateway gateway,
        RegistryIntegration registry,
        string executablePath,
        string? abuseChKeyPath = null,
        bool isAdministrator = false)
    {
        _gateway = gateway;
        _registry = registry;
        _executablePath = executablePath;
        _isAdministrator = isAdministrator;
        if (!string.IsNullOrWhiteSpace(abuseChKeyPath))
        {
            _keyStore = new AbuseChKeyStore(
                abuseChKeyPath,
                scope: isAdministrator ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser);
        }

        _shellMenu = registry.IsShellRegistered();
        _autostart = registry.IsAutostartEnabled();
        LoadCommand = new AsyncCommand(LoadAsync);
        SaveCommand = new AsyncCommand(SaveAsync);
        SaveAbuseChKeyCommand = new AsyncCommand(() =>
        {
            SaveAbuseChKey();
            return Task.CompletedTask;
        }, () => _keyStore is not null);
        RemoveAbuseChKeyCommand = new AsyncCommand(() =>
        {
            RemoveAbuseChKey();
            return Task.CompletedTask;
        }, () => _keyStore is not null);

        RefreshKeyStatus();
    }

    public AsyncCommand LoadCommand { get; }

    public AsyncCommand SaveCommand { get; }

    public AsyncCommand SaveAbuseChKeyCommand { get; }

    public AsyncCommand RemoveAbuseChKeyCommand { get; }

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

    public bool WebListsEnabled
    {
        get => _webListsEnabled;
        set => Set(ref _webListsEnabled, value);
    }

    public string UpdateIntervalHoursText
    {
        get => _updateIntervalHoursText;
        set => Set(ref _updateIntervalHoursText, value);
    }

    public string MaxFileSizeMegabytesText
    {
        get => _maxFileSizeMegabytesText;
        set => Set(ref _maxFileSizeMegabytesText, value);
    }

    public string WebExtensionDirectory
    {
        get => _webExtensionDirectory;
        set => Set(ref _webExtensionDirectory, value);
    }

    public bool RansomwareEnabled
    {
        get => _ransomwareEnabled;
        set => Set(ref _ransomwareEnabled, value);
    }

    public bool UsbScanOnInsert
    {
        get => _usbScanOnInsert;
        set => Set(ref _usbScanOnInsert, value);
    }

    public bool UseScanCache
    {
        get => _useScanCache;
        set => Set(ref _useScanCache, value);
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

    public bool ShellMenu
    {
        get => _shellMenu;
        set => Set(ref _shellMenu, value);
    }

    public bool Autostart
    {
        get => _autostart;
        set => Set(ref _autostart, value);
    }

    public string AbuseChKeyInput
    {
        get => _abuseChKeyInput;
        set => Set(ref _abuseChKeyInput, value);
    }

    public string AbuseChKeyStatusText
    {
        get => _abuseChKeyStatusText;
        private set => Set(ref _abuseChKeyStatusText, value);
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>Servisten geçerli ayarları okur.</summary>
    public async Task LoadAsync()
    {
        RefreshKeyStatus();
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
            MaxFileSizeMegabytesText = _loaded.Realtime.MaxFileSizeMegabytes.ToString(CultureInfo.InvariantCulture);
            UpdatesEnabled = _loaded.Updates.Enabled;
            WebListsEnabled = _loaded.Updates.WebLists;
            UpdateIntervalHoursText = _loaded.Updates.IntervalHours.ToString(CultureInfo.InvariantCulture);
            WebExtensionDirectory = _loaded.Updates.WebExtensionDirectory ?? string.Empty;
            RansomwareEnabled = _loaded.Ransomware.Enabled;
            UsbScanOnInsert = _loaded.Usb.ScanOnInsert;
            UseScanCache = _loaded.Performance.UseScanCache;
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

        if (!int.TryParse(UpdateIntervalHoursText, NumberStyles.Integer, CultureInfo.InvariantCulture, out int intervalHours))
        {
            Message = "Geçersiz ayar: Güncelleme aralığı 1 ile 168 arasında tam sayı olmalıdır.";
            return;
        }

        if (!int.TryParse(MaxFileSizeMegabytesText, NumberStyles.Integer, CultureInfo.InvariantCulture, out int maxFileSizeMb))
        {
            Message = "Geçersiz ayar: En büyük dosya boyutu 1 ile 4096 arasında tam sayı olmalıdır.";
            return;
        }

        string? extensionDir = string.IsNullOrWhiteSpace(WebExtensionDirectory) ? null : WebExtensionDirectory.Trim();

        KalkanSettings updated = _loaded with
        {
            Realtime = _loaded.Realtime with
            {
                Enabled = RealtimeEnabled,
                AutoQuarantine = AutoQuarantine,
                MaxFileSizeMegabytes = maxFileSizeMb,
            },
            Updates = _loaded.Updates with
            {
                Enabled = UpdatesEnabled,
                IntervalHours = intervalHours,
                WebLists = WebListsEnabled,
                WebExtensionDirectory = extensionDir,
            },
            Schedule = _loaded.Schedule with
            {
                Enabled = ScheduleEnabled,
                Time = ScheduleTime,
            },
            Ransomware = _loaded.Ransomware with
            {
                Enabled = RansomwareEnabled,
            },
            Usb = _loaded.Usb with
            {
                ScanOnInsert = UsbScanOnInsert,
            },
            Performance = _loaded.Performance with
            {
                UseScanCache = UseScanCache,
            },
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

    private void SaveAbuseChKey()
    {
        if (_keyStore is null)
        {
            return;
        }

        try
        {
            _keyStore.Set(AbuseChKeyInput);
            AbuseChKeyInput = string.Empty;
            RefreshKeyStatus();
            Message = _isAdministrator
                ? "abuse.ch Auth-Key servis deposuna şifrelenerek kaydedildi. Genel Bakış'tan 'İmzaları Güncelle'ye basabilirsiniz."
                : "abuse.ch Auth-Key kullanıcı deposuna kaydedildi. Arka plan servisinin de kullanması için 'Yönetici olarak aç' ile kaydedin.";
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or CryptographicException)
        {
            Message = ex.Message;
        }
    }

    private void RemoveAbuseChKey()
    {
        if (_keyStore is null)
        {
            return;
        }

        try
        {
            bool removed = _keyStore.Remove();
            RefreshKeyStatus();
            Message = removed ? "Kayıtlı abuse.ch Auth-Key silindi." : "Kayıtlı Auth-Key bulunamadı.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message = ex.Message;
        }
    }

    private void RefreshKeyStatus()
    {
        string? desc = _keyStore?.Describe();
        AbuseChKeyStatusText = desc is null ? "Tanımlı değil" : $"Etkin ({desc})";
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