using System.Collections.ObjectModel;
using System.Globalization;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Aktif Fidye Kalkanı sekmesi: Canary tuzakları, süreç dondurma/sonlandırma ve Kalkan Sürüm Kasası geri sarma.</summary>
internal sealed class RansomwareViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private readonly IActiveRansomwareService _service;
    private readonly Func<string, bool> _confirmKill;
    private readonly Action<Action> _dispatch;
    private bool _canaryEnabled;
    private bool _autoSuspendEnabled = true;
    private bool _isBusy;
    private string _canaryCountText = "0";
    private string _vaultFileCountText = "0";
    private string _vaultSizeText = "0 KB";
    private string _suspendedCountText = "0";
    private string _shieldStatusText = "HAZIR";
    private string _message = string.Empty;
    private RansomwareIncidentItem? _selectedIncident;
    private RollbackEntryItem? _selectedSnapshot;

    public RansomwareViewModel(
        IActiveRansomwareService service,
        Func<string, bool> confirmKill,
        Action<Action>? dispatch = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _confirmKill = confirmKill ?? throw new ArgumentNullException(nameof(confirmKill));
        _dispatch = dispatch ?? (action => action());
        _autoSuspendEnabled = _service.AutoSuspendEnabled;
        _service.IncidentDetected += OnIncidentDetected;

        RefreshCommand = new AsyncCommand(() =>
        {
            Refresh();
            return Task.CompletedTask;
        }, () => !IsBusy);

        DeployCanariesCommand = new AsyncCommand(() =>
        {
            DeployCanaries();
            return Task.CompletedTask;
        }, () => !IsBusy);

        RemoveCanariesCommand = new AsyncCommand(() =>
        {
            RemoveCanaries();
            return Task.CompletedTask;
        }, () => !IsBusy);

        TakeSnapshotCommand = new AsyncCommand(
            () => TakeSnapshotAsync(WindowsActiveRansomwareService.GetDefaultProtectedDirectories()),
            () => !IsBusy);

        RunSimulationCommand = new AsyncCommand(() =>
        {
            RunSimulation();
            return Task.CompletedTask;
        }, () => !IsBusy);

        ResumeSelectedProcessCommand = new AsyncCommand(() =>
        {
            ResumeSelectedProcess();
            return Task.CompletedTask;
        }, () => SelectedIncident is { ProcessId: > 4 });

        KillSelectedProcessCommand = new AsyncCommand(() =>
        {
            KillSelectedProcess();
            return Task.CompletedTask;
        }, () => SelectedIncident is { ProcessId: > 4 });

        RestoreSelectedFileCommand = new AsyncCommand(
            RestoreSelectedFileAsync,
            () => !IsBusy && SelectedSnapshot is not null);

        RestoreAllModifiedCommand = new AsyncCommand(
            RestoreAllModifiedAsync,
            () => !IsBusy && Snapshots.Count > 0);
    }

    public ObservableCollection<RansomwareIncidentItem> Incidents { get; } = [];

    public ObservableCollection<RollbackEntryItem> Snapshots { get; } = [];

    public AsyncCommand RefreshCommand { get; }

    public AsyncCommand DeployCanariesCommand { get; }

    public AsyncCommand RemoveCanariesCommand { get; }

    public AsyncCommand TakeSnapshotCommand { get; }

    public AsyncCommand RunSimulationCommand { get; }

    public AsyncCommand ResumeSelectedProcessCommand { get; }

    public AsyncCommand KillSelectedProcessCommand { get; }

    public AsyncCommand RestoreSelectedFileCommand { get; }

    public AsyncCommand RestoreAllModifiedCommand { get; }

    public bool CanaryEnabled
    {
        get => _canaryEnabled;
        set
        {
            if (Set(ref _canaryEnabled, value))
            {
                if (value)
                {
                    DeployCanaries();
                }
                else
                {
                    RemoveCanaries();
                }
            }
        }
    }

    public bool AutoSuspendEnabled
    {
        get => _autoSuspendEnabled;
        set
        {
            if (Set(ref _autoSuspendEnabled, value))
            {
                _service.AutoSuspendEnabled = value;
            }
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                RefreshCommand.RaiseCanExecuteChanged();
                DeployCanariesCommand.RaiseCanExecuteChanged();
                RemoveCanariesCommand.RaiseCanExecuteChanged();
                TakeSnapshotCommand.RaiseCanExecuteChanged();
                RunSimulationCommand.RaiseCanExecuteChanged();
                RestoreSelectedFileCommand.RaiseCanExecuteChanged();
                RestoreAllModifiedCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string CanaryCountText
    {
        get => _canaryCountText;
        private set => Set(ref _canaryCountText, value);
    }

    public string VaultFileCountText
    {
        get => _vaultFileCountText;
        private set => Set(ref _vaultFileCountText, value);
    }

    public string VaultSizeText
    {
        get => _vaultSizeText;
        private set => Set(ref _vaultSizeText, value);
    }

    public string SuspendedCountText
    {
        get => _suspendedCountText;
        private set => Set(ref _suspendedCountText, value);
    }

    public string ShieldStatusText
    {
        get => _shieldStatusText;
        private set => Set(ref _shieldStatusText, value);
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    public RansomwareIncidentItem? SelectedIncident
    {
        get => _selectedIncident;
        set
        {
            if (Set(ref _selectedIncident, value))
            {
                ResumeSelectedProcessCommand.RaiseCanExecuteChanged();
                KillSelectedProcessCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public RollbackEntryItem? SelectedSnapshot
    {
        get => _selectedSnapshot;
        set
        {
            if (Set(ref _selectedSnapshot, value))
            {
                RestoreSelectedFileCommand.RaiseCanExecuteChanged();
            }
        }
    }

    /// <summary>Tuzak durumunu ve sürüm kasası listesini yeniler.</summary>
    public void Refresh()
    {
        try
        {
            CanaryStatus status = _service.GetCanaryStatus();
            ApplyCanaryStatus(status);

            IReadOnlyList<RollbackEntryItem> items = _service.GetSnapshots();
            Snapshots.Clear();
            long totalBytes = 0;
            foreach (RollbackEntryItem item in items)
            {
                Snapshots.Add(item);
                totalBytes += item.Length;
            }

            VaultFileCountText = items.Count.ToString("N0", Turkish);
            VaultSizeText = FormatBytes(totalBytes);
            RestoreAllModifiedCommand.RaiseCanExecuteChanged();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Message = "Fidye kalkanı durumu okunamadı: " + ex.Message;
        }
    }

    /// <summary>Verilen klasörlerdeki belgeleri Sürüm Kasası'na yedekler.</summary>
    public async Task TakeSnapshotAsync(IReadOnlyList<string> directories)
    {
        if (directories.Count == 0)
        {
            Message = "Yedeklenecek klasör bulunamadı.";
            return;
        }

        IsBusy = true;
        Message = "Kritik belgeler SHA-256 doğrulamasıyla Sürüm Kasası'na yedekleniyor...";
        try
        {
            int added = await _service.TakeSnapshotAsync(directories, CancellationToken.None);
            Refresh();
            Message = added == 0
                ? "Tüm belgeler Sürüm Kasası'nda zaten güncel."
                : string.Create(Turkish, $"{added:N0} yeni/güncel dosya Sürüm Kasası'na koruma altına alındı.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Message = "Yedekleme başarısız: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void DeployCanaries()
    {
        try
        {
            CanaryStatus status = _service.DeployCanaries();
            ApplyCanaryStatus(status);
            Message = string.Create(
                Turkish,
                $"{status.CanaryPaths.Count} gizli tuzak dosyası {status.WatchedDirectories.Count} klasörde aktif edildi.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message = "Tuzak dosyaları kurulamadı: " + ex.Message;
        }
    }

    private void RemoveCanaries()
    {
        try
        {
            CanaryStatus status = _service.RemoveCanaries();
            ApplyCanaryStatus(status);
            Message = "Canary tuzak dosyaları temizlendi ve izleme durduruldu.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message = "Tuzak dosyaları temizlenemedi: " + ex.Message;
        }
    }

    private void RunSimulation()
    {
        try
        {
            RansomwareIncidentItem result = _service.RunSafeSimulation();
            Message = result.Detail;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message = "Simülasyon çalıştırılamadı: " + ex.Message;
        }
    }

    private void ResumeSelectedProcess()
    {
        if (SelectedIncident is not { ProcessId: > 4 } incident)
        {
            return;
        }

        bool ok = _service.ResumeProcess(incident.ProcessId);
        Message = ok
            ? $"Süreç devam ettirildi: {incident.ProcessName} (PID {incident.ProcessId})."
            : $"Süreç devam ettirilemedi (kapanmış veya yetki gerekiyor): PID {incident.ProcessId}.";
    }

    private void KillSelectedProcess()
    {
        if (SelectedIncident is not { ProcessId: > 4 } incident)
        {
            return;
        }

        if (!_confirmKill($"{incident.ProcessName} (PID {incident.ProcessId}) süreci kalıcı olarak sonlandırılacak. Devam edilsin mi?"))
        {
            Message = "Süreç sonlandırma iptal edildi.";
            return;
        }

        bool ok = _service.TerminateProcess(incident.ProcessId);
        Message = ok
            ? $"Süreç sonlandırıldı: {incident.ProcessName} (PID {incident.ProcessId})."
            : $"Süreç sonlandırılamadı (korumalı süreç, kapanmış veya yönetici yetkisi gerekiyor): PID {incident.ProcessId}.";
    }

    private async Task RestoreSelectedFileAsync()
    {
        if (SelectedSnapshot is not { } item)
        {
            return;
        }

        IsBusy = true;
        try
        {
            string restoredPath = await _service.RestoreFileAsync(item.Id, CancellationToken.None);
            Message = $"Dosya SHA-256 doğrulamasıyla özgün haline geri sarıldı: {restoredPath}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            Message = "Geri sarma başarısız: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task RestoreAllModifiedAsync()
    {
        IsBusy = true;
        Message = "Değişen veya şifrelenen dosyalar taranıp geri sarılıyor...";
        try
        {
            int count = await _service.RestoreAllModifiedAsync(CancellationToken.None);
            Message = count == 0
                ? "Kasada korunan tüm dosyalar sağlam; değişen dosya bulunmadı."
                : string.Create(Turkish, $"{count:N0} dosya Sürüm Kasası'ndan özgün haline geri sarıldı.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            Message = "Toplu geri sarma başarısız: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void OnIncidentDetected(RansomwareIncidentItem incident)
    {
        _dispatch(() =>
        {
            Incidents.Insert(0, incident);
            while (Incidents.Count > 50)
            {
                Incidents.RemoveAt(Incidents.Count - 1);
            }

            SuspendedCountText = Incidents.Count(i => i.StateText.Contains("Askıya", StringComparison.OrdinalIgnoreCase)).ToString("N0", Turkish);
        });
    }

    private void ApplyCanaryStatus(CanaryStatus status)
    {
        Set(ref _canaryEnabled, status.IsActive, nameof(CanaryEnabled));
        CanaryCountText = status.CanaryPaths.Count.ToString("N0", Turkish);
        ShieldStatusText = status.IsActive ? "ETKİN" : "HAZIR";
    }

    private static string FormatBytes(long bytes) => bytes switch
    {
        < 1024 => string.Create(Turkish, $"{bytes} B yedek"),
        < 1024 * 1024 => string.Create(Turkish, $"{bytes / 1024.0:F1} KB yedek"),
        _ => string.Create(Turkish, $"{bytes / (1024.0 * 1024.0):F1} MB yedek"),
    };
}