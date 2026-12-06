using System.Collections.ObjectModel;
using System.Globalization;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Ebeveyn Denetimi sekmesi: PIN kilidi, kategori/alan adı filtresi ve kullanım saati sınırı.</summary>
internal sealed class ParentalControlViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private readonly IParentalControlService _service;
    private readonly Func<DateTimeOffset> _nowProvider;
    private readonly Func<double> _usedHoursProvider;
    private bool _isUnlocked;
    private bool _enabled;
    private bool _blockAdultSites = true;
    private bool _blockGamblingSites = true;
    private bool _blockSocialOrGaming;
    private string _dailyLimitHoursText = "4";
    private string _allowedStartTime = "08:00";
    private string _allowedEndTime = "21:30";
    private string _pinInput = string.Empty;
    private string _newDomainInput = string.Empty;
    private string _testUrlInput = string.Empty;
    private string _selectedBlockedDomain = string.Empty;
    private string _lockStatusText = "AÇIK";
    private string _scheduleStatusText = "SERBEST";
    private string _blockedDomainCountText = "0";
    private string _dailyLimitSummaryText = "4 sa/gün";
    private string _domainTestResultText = "Bir alan adı veya URL girip erişim durumunu sınayın.";
    private string _message = string.Empty;

    public ParentalControlViewModel(
        IParentalControlService service,
        Func<DateTimeOffset>? nowProvider = null,
        Func<double>? usedHoursProvider = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _nowProvider = nowProvider ?? (() => DateTimeOffset.Now);
        _usedHoursProvider = usedHoursProvider ?? (() => 0.0);

        // PIN henüz ayarlanmamışsa doğrudan düzenlenebilir; PIN varsa kilit açılmalıdır.
        _isUnlocked = !_service.HasPin;

        UnlockOrSetPinCommand = new AsyncCommand(() =>
        {
            UnlockOrSetPin();
            return Task.CompletedTask;
        });

        LockControlsCommand = new AsyncCommand(() =>
        {
            LockControls();
            return Task.CompletedTask;
        }, () => _service.HasPin && IsUnlocked);

        SaveSettingsCommand = new AsyncCommand(() =>
        {
            SaveSettings();
            return Task.CompletedTask;
        }, () => IsUnlocked);

        AddBlockedDomainCommand = new AsyncCommand(() =>
        {
            AddBlockedDomain();
            return Task.CompletedTask;
        }, () => IsUnlocked);

        RemoveSelectedDomainCommand = new AsyncCommand(() =>
        {
            RemoveSelectedDomain();
            return Task.CompletedTask;
        }, () => IsUnlocked && !string.IsNullOrWhiteSpace(SelectedBlockedDomain));

        TestDomainCommand = new AsyncCommand(() =>
        {
            TestDomain();
            return Task.CompletedTask;
        });

        Refresh();
    }

    public ObservableCollection<string> BlockedDomains { get; } = [];

    public AsyncCommand UnlockOrSetPinCommand { get; }

    public AsyncCommand LockControlsCommand { get; }

    public AsyncCommand SaveSettingsCommand { get; }

    public AsyncCommand AddBlockedDomainCommand { get; }

    public AsyncCommand RemoveSelectedDomainCommand { get; }

    public AsyncCommand TestDomainCommand { get; }

    public bool IsUnlocked
    {
        get => _isUnlocked;
        private set
        {
            if (Set(ref _isUnlocked, value))
            {
                LockControlsCommand.RaiseCanExecuteChanged();
                SaveSettingsCommand.RaiseCanExecuteChanged();
                AddBlockedDomainCommand.RaiseCanExecuteChanged();
                RemoveSelectedDomainCommand.RaiseCanExecuteChanged();
                NotifyPropertyChanged(nameof(PinActionButtonText));
            }
        }
    }

    public string PinActionButtonText => !_service.HasPin
        ? "PIN Belirle"
        : IsUnlocked
            ? "PIN Güncelle"
            : "Kilidi Aç";

    public bool Enabled
    {
        get => _enabled;
        set => Set(ref _enabled, value);
    }

    public bool BlockAdultSites
    {
        get => _blockAdultSites;
        set => Set(ref _blockAdultSites, value);
    }

    public bool BlockGamblingSites
    {
        get => _blockGamblingSites;
        set => Set(ref _blockGamblingSites, value);
    }

    public bool BlockSocialOrGaming
    {
        get => _blockSocialOrGaming;
        set => Set(ref _blockSocialOrGaming, value);
    }

    public string DailyLimitHoursText
    {
        get => _dailyLimitHoursText;
        set => Set(ref _dailyLimitHoursText, value);
    }

    public string AllowedStartTime
    {
        get => _allowedStartTime;
        set => Set(ref _allowedStartTime, value);
    }

    public string AllowedEndTime
    {
        get => _allowedEndTime;
        set => Set(ref _allowedEndTime, value);
    }

    public string PinInput
    {
        get => _pinInput;
        set => Set(ref _pinInput, value);
    }

    public string NewDomainInput
    {
        get => _newDomainInput;
        set => Set(ref _newDomainInput, value);
    }

    public string TestUrlInput
    {
        get => _testUrlInput;
        set => Set(ref _testUrlInput, value);
    }

    public string SelectedBlockedDomain
    {
        get => _selectedBlockedDomain;
        set
        {
            if (Set(ref _selectedBlockedDomain, value))
            {
                RemoveSelectedDomainCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string LockStatusText
    {
        get => _lockStatusText;
        private set => Set(ref _lockStatusText, value);
    }

    public string ScheduleStatusText
    {
        get => _scheduleStatusText;
        private set => Set(ref _scheduleStatusText, value);
    }

    public string BlockedDomainCountText
    {
        get => _blockedDomainCountText;
        private set => Set(ref _blockedDomainCountText, value);
    }

    public string DailyLimitSummaryText
    {
        get => _dailyLimitSummaryText;
        private set => Set(ref _dailyLimitSummaryText, value);
    }

    public string DomainTestResultText
    {
        get => _domainTestResultText;
        private set => Set(ref _domainTestResultText, value);
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>Ayarları ve saat/süre durumunu yeniler.</summary>
    public void Refresh()
    {
        ParentalControlConfig cfg = _service.LoadConfig();
        Enabled = cfg.Enabled;
        BlockAdultSites = cfg.BlockAdultSites;
        BlockGamblingSites = cfg.BlockGamblingSites;
        BlockSocialOrGaming = cfg.BlockSocialOrGaming;
        DailyLimitHoursText = cfg.DailyLimitHours.ToString(CultureInfo.InvariantCulture);
        AllowedStartTime = cfg.AllowedStartTime;
        AllowedEndTime = cfg.AllowedEndTime;

        BlockedDomains.Clear();
        foreach (string d in cfg.BlockedDomains)
        {
            BlockedDomains.Add(d);
        }

        BlockedDomainCountText = cfg.BlockedDomains.Count.ToString("N0", Turkish);
        DailyLimitSummaryText = string.Create(Turkish, $"{cfg.DailyLimitHours} sa/gün");
        LockStatusText = !_service.HasPin ? "PİNSİZ" : IsUnlocked ? "AÇIK" : "KİLİTLİ";

        TimeOnly nowTime = TimeOnly.FromDateTime(_nowProvider().LocalDateTime);
        ScheduleAccessDecision sched = _service.EvaluateSchedule(nowTime, _usedHoursProvider());
        ScheduleStatusText = sched.StatusText;

        NotifyPropertyChanged(nameof(PinActionButtonText));
        LockControlsCommand.RaiseCanExecuteChanged();
    }

    private void UnlockOrSetPin()
    {
        try
        {
            if (!_service.HasPin)
            {
                _service.SetPin(PinInput);
                PinInput = string.Empty;
                IsUnlocked = true;
                Refresh();
                Message = "Ebeveyn PIN kodu oluşturuldu. Ayarları kilitlediğinizde bu PIN gerekecek.";
                return;
            }

            if (IsUnlocked && !string.IsNullOrWhiteSpace(PinInput))
            {
                _service.SetPin(PinInput);
                PinInput = string.Empty;
                Refresh();
                Message = "Ebeveyn PIN kodu güncellendi.";
                return;
            }

            if (_service.VerifyPin(PinInput))
            {
                PinInput = string.Empty;
                IsUnlocked = true;
                Refresh();
                Message = "PIN doğrulandı; ebeveyn denetimi ayarları açıldı.";
            }
            else
            {
                Message = "PIN kodu hatalı.";
            }
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            Message = ex.Message;
        }
    }

    private void LockControls()
    {
        if (!_service.HasPin)
        {
            return;
        }

        IsUnlocked = false;
        Refresh();
        Message = "Ebeveyn denetimi ayarları PIN ile kilitlendi.";
    }

    private void SaveSettings()
    {
        if (!int.TryParse(DailyLimitHoursText, NumberStyles.Integer, CultureInfo.InvariantCulture, out int hours) || hours is < 1 or > 24)
        {
            Message = "Günlük kullanım sınırı 1 ile 24 arasında bir saat olmalıdır.";
            return;
        }

        if (!TimeOnly.TryParseExact(AllowedStartTime.Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out TimeOnly start)
            || !TimeOnly.TryParseExact(AllowedEndTime.Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out TimeOnly end))
        {
            Message = "Saat aralığı SS:DD biçiminde olmalıdır (ör. 08:00 - 21:30).";
            return;
        }

        ParentalControlConfig cfg = _service.LoadConfig();
        cfg.Enabled = Enabled;
        cfg.BlockAdultSites = BlockAdultSites;
        cfg.BlockGamblingSites = BlockGamblingSites;
        cfg.BlockSocialOrGaming = BlockSocialOrGaming;
        cfg.DailyLimitHours = hours;
        cfg.AllowedStartTime = start.ToString("HH:mm", CultureInfo.InvariantCulture);
        cfg.AllowedEndTime = end.ToString("HH:mm", CultureInfo.InvariantCulture);
        cfg.BlockedDomains = [.. BlockedDomains];

        try
        {
            _service.SaveConfig(cfg);
            Refresh();
            Message = "Ebeveyn denetimi ayarları kaydedildi.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message = "Ayarlar kaydedilemedi: " + ex.Message;
        }
    }

    private void AddBlockedDomain()
    {
        string host = LocalParentalControlService.ExtractHost(NewDomainInput);
        if (string.IsNullOrWhiteSpace(host))
        {
            Message = "Engellenecek geçerli bir alan adı girin (ör. oyun-sitesi.com).";
            return;
        }

        if (!BlockedDomains.Contains(host, StringComparer.OrdinalIgnoreCase))
        {
            BlockedDomains.Add(host);
        }

        NewDomainInput = string.Empty;
        SaveSettings();
    }

    private void RemoveSelectedDomain()
    {
        if (string.IsNullOrWhiteSpace(SelectedBlockedDomain))
        {
            return;
        }

        BlockedDomains.Remove(SelectedBlockedDomain);
        SelectedBlockedDomain = string.Empty;
        SaveSettings();
    }

    private void TestDomain()
    {
        DomainAccessDecision decision = _service.CheckDomain(TestUrlInput);
        DomainTestResultText = decision.IsBlocked
            ? $"ENGELLİ — {decision.Reason}"
            : $"İZİNLİ — {decision.Reason}";
    }
}