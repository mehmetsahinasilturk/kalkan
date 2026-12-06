using System.Collections.ObjectModel;
using System.Globalization;
using System.Security;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Gizlilik Kalkanı sekmesi: Web Kamerası ve Mikrofon canlı kullanım uyarısı + tek tıkla erişim kilidi.</summary>
internal sealed class PrivacyShieldViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private readonly IPrivacyShieldService _service;
    private readonly HashSet<string> _notifiedSessions = new(StringComparer.Ordinal);
    private bool _initialized;
    private bool _cameraAllowed = true;
    private bool _microphoneAllowed = true;
    private bool _alertOnAccess = true;
    private string _cameraStatusText = "AÇIK";
    private string _microphoneStatusText = "AÇIK";
    private string _activeCountText = "0";
    private string _recentCountText = "0";
    private string _message = string.Empty;

    public PrivacyShieldViewModel(IPrivacyShieldService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));

        RefreshCommand = new AsyncCommand(() =>
        {
            Refresh();
            return Task.CompletedTask;
        });

        ToggleCameraLockCommand = new AsyncCommand(() =>
        {
            SetCameraAllowed(!CameraAllowed);
            return Task.CompletedTask;
        });

        ToggleMicrophoneLockCommand = new AsyncCommand(() =>
        {
            SetMicrophoneAllowed(!MicrophoneAllowed);
            return Task.CompletedTask;
        });

        LockBothCommand = new AsyncCommand(() =>
        {
            SetCameraAllowed(false);
            SetMicrophoneAllowed(false);
            Message = "Kamera ve mikrofon erişimi kilitlendi. Uygulamalar artık erişemez.";
            return Task.CompletedTask;
        });

        UnlockBothCommand = new AsyncCommand(() =>
        {
            SetCameraAllowed(true);
            SetMicrophoneAllowed(true);
            Message = "Kamera ve mikrofon erişimi yeniden açıldı.";
            return Task.CompletedTask;
        });
    }

    public ObservableCollection<DeviceAccessItem> ActiveUsages { get; } = [];

    public ObservableCollection<DeviceAccessItem> RecentUsages { get; } = [];

    public AsyncCommand RefreshCommand { get; }

    public AsyncCommand ToggleCameraLockCommand { get; }

    public AsyncCommand ToggleMicrophoneLockCommand { get; }

    public AsyncCommand LockBothCommand { get; }

    public AsyncCommand UnlockBothCommand { get; }

    public bool CameraAllowed
    {
        get => _cameraAllowed;
        private set
        {
            if (Set(ref _cameraAllowed, value))
            {
                NotifyPropertyChanged(nameof(CameraToggleButtonText));
            }
        }
    }

    public bool MicrophoneAllowed
    {
        get => _microphoneAllowed;
        private set
        {
            if (Set(ref _microphoneAllowed, value))
            {
                NotifyPropertyChanged(nameof(MicrophoneToggleButtonText));
            }
        }
    }

    public bool AlertOnAccess
    {
        get => _alertOnAccess;
        set => Set(ref _alertOnAccess, value);
    }

    public string CameraStatusText
    {
        get => _cameraStatusText;
        private set => Set(ref _cameraStatusText, value);
    }

    public string MicrophoneStatusText
    {
        get => _microphoneStatusText;
        private set => Set(ref _microphoneStatusText, value);
    }

    public string CameraToggleButtonText => CameraAllowed ? "Kamerayı Kilitle" : "Kamerayı Aç";

    public string MicrophoneToggleButtonText => MicrophoneAllowed ? "Mikrofonu Kilitle" : "Mikrofonu Aç";

    public string ActiveCountText
    {
        get => _activeCountText;
        private set => Set(ref _activeCountText, value);
    }

    public string RecentCountText
    {
        get => _recentCountText;
        private set => Set(ref _recentCountText, value);
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>Anlık kamera/mikrofon durumunu yeniler.</summary>
    public void Refresh()
    {
        _ = PollForNewUsages();
    }

    /// <summary>Durumu yeniler ve ilk yüklemeden sonra yeni başlayan aktif kamera/mikrofon kullanımlarını döndürür.</summary>
    public IReadOnlyList<DeviceAccessItem> PollForNewUsages()
    {
        try
        {
            PrivacyShieldSnapshot snapshot = _service.GetSnapshot();
            CameraAllowed = snapshot.CameraAllowed;
            MicrophoneAllowed = snapshot.MicrophoneAllowed;
            CameraStatusText = snapshot.CameraAllowed ? "AÇIK" : "KİLİTLİ";
            MicrophoneStatusText = snapshot.MicrophoneAllowed ? "AÇIK" : "KİLİTLİ";
            ActiveCountText = snapshot.ActiveUsages.Count.ToString("N0", Turkish);
            RecentCountText = snapshot.RecentUsages.Count.ToString("N0", Turkish);

            SyncCollection(ActiveUsages, snapshot.ActiveUsages);
            SyncCollection(RecentUsages, snapshot.RecentUsages);

            var newlyStarted = new List<DeviceAccessItem>();
            HashSet<string> currentKeys = [.. snapshot.ActiveUsages.Select(a => a.SessionKey)];

            if (!_initialized)
            {
                foreach (string key in currentKeys)
                {
                    _notifiedSessions.Add(key);
                }

                _initialized = true;
                return newlyStarted;
            }

            foreach (DeviceAccessItem item in snapshot.ActiveUsages)
            {
                if (_notifiedSessions.Add(item.SessionKey))
                {
                    newlyStarted.Add(item);
                }
            }

            _notifiedSessions.IntersectWith(currentKeys);
            return newlyStarted;
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            Message = "Gizlilik durumu okunamadı: " + ex.Message;
            return [];
        }
    }

    private void SetCameraAllowed(bool allowed)
    {
        try
        {
            _service.SetCameraAllowed(allowed);
            Refresh();
            Message = allowed ? "Web kamerası erişimi açıldı." : "Web kamerası erişimi kilitlendi.";
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            Message = "Kamera kilidi değiştirilemedi: " + ex.Message;
        }
    }

    private void SetMicrophoneAllowed(bool allowed)
    {
        try
        {
            _service.SetMicrophoneAllowed(allowed);
            Refresh();
            Message = allowed ? "Mikrofon erişimi açıldı." : "Mikrofon erişimi kilitlendi.";
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            Message = "Mikrofon kilidi değiştirilemedi: " + ex.Message;
        }
    }

    private static void SyncCollection(ObservableCollection<DeviceAccessItem> target, IReadOnlyList<DeviceAccessItem> source)
    {
        if (target.Count == source.Count && target.SequenceEqual(source))
        {
            return;
        }

        target.Clear();
        foreach (DeviceAccessItem item in source)
        {
            target.Add(item);
        }
    }
}