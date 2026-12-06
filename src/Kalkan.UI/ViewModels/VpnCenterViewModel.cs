using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Gizli Ağ / VPN Merkezi sekmesi: Cloudflare WARP tek tık + WireGuard profil yöneticisi.</summary>
internal sealed class VpnCenterViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private readonly IVpnCenterService _service;
    private WireGuardProfileItem? _selectedProfile;
    private string? _editingId;
    private string _warpStatusText = "HAZIR";
    private string _warpDetailText = "WARP veya özel WireGuard sunucusu yönetebilirsiniz.";
    private string _warpCliText = "Kontrol edilmedi";
    private string _profileCountText = "0";
    private string _activeTunnelText = "YOK";
    private string _newProfileName = string.Empty;
    private string _newEndpoint = string.Empty;
    private string _newAllowedIps = "0.0.0.0/0, ::/0";
    private string _newConfigText = string.Empty;
    private bool _isBusy;
    private string _message = string.Empty;

    public VpnCenterViewModel(IVpnCenterService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));

        RefreshCommand = new AsyncCommand(() =>
        {
            Refresh();
            return Task.CompletedTask;
        }, () => !IsBusy);

        ConnectWarpCommand = new AsyncCommand(ConnectWarpAsync, () => !IsBusy);
        DisconnectWarpCommand = new AsyncCommand(DisconnectWarpAsync, () => !IsBusy);

        NewProfileCommand = new AsyncCommand(() =>
        {
            ClearForm();
            return Task.CompletedTask;
        });

        SaveProfileCommand = new AsyncCommand(() =>
        {
            SaveProfile();
            return Task.CompletedTask;
        }, () => !IsBusy);

        DeleteProfileCommand = new AsyncCommand(() =>
        {
            DeleteSelectedProfile();
            return Task.CompletedTask;
        }, () => !IsBusy && SelectedProfile is not null);

        ConnectWireGuardCommand = new AsyncCommand(
            ConnectSelectedWireGuardAsync,
            () => !IsBusy && SelectedProfile is not null);

        DisconnectWireGuardCommand = new AsyncCommand(
            DisconnectSelectedWireGuardAsync,
            () => !IsBusy && SelectedProfile is not null);

        Refresh();
    }

    public ObservableCollection<WireGuardProfileItem> Profiles { get; } = [];

    public AsyncCommand RefreshCommand { get; }

    public AsyncCommand ConnectWarpCommand { get; }

    public AsyncCommand DisconnectWarpCommand { get; }

    public AsyncCommand NewProfileCommand { get; }

    public AsyncCommand SaveProfileCommand { get; }

    public AsyncCommand DeleteProfileCommand { get; }

    public AsyncCommand ConnectWireGuardCommand { get; }

    public AsyncCommand DisconnectWireGuardCommand { get; }

    public WireGuardProfileItem? SelectedProfile
    {
        get => _selectedProfile;
        set
        {
            if (Set(ref _selectedProfile, value))
            {
                if (value is not null)
                {
                    _editingId = value.Id;
                    NewProfileName = value.Name;
                    NewEndpoint = value.Endpoint;
                    NewAllowedIps = value.AllowedIps;
                    NewConfigText = value.ConfigContent;
                }

                DeleteProfileCommand.RaiseCanExecuteChanged();
                ConnectWireGuardCommand.RaiseCanExecuteChanged();
                DisconnectWireGuardCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string WarpStatusText
    {
        get => _warpStatusText;
        private set => Set(ref _warpStatusText, value);
    }

    public string WarpDetailText
    {
        get => _warpDetailText;
        private set => Set(ref _warpDetailText, value);
    }

    public string WarpCliText
    {
        get => _warpCliText;
        private set => Set(ref _warpCliText, value);
    }

    public string ProfileCountText
    {
        get => _profileCountText;
        private set => Set(ref _profileCountText, value);
    }

    public string ActiveTunnelText
    {
        get => _activeTunnelText;
        private set => Set(ref _activeTunnelText, value);
    }

    public string NewProfileName
    {
        get => _newProfileName;
        set => Set(ref _newProfileName, value);
    }

    public string NewEndpoint
    {
        get => _newEndpoint;
        set => Set(ref _newEndpoint, value);
    }

    public string NewAllowedIps
    {
        get => _newAllowedIps;
        set => Set(ref _newAllowedIps, value);
    }

    public string NewConfigText
    {
        get => _newConfigText;
        set => Set(ref _newConfigText, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                RefreshCommand.RaiseCanExecuteChanged();
                ConnectWarpCommand.RaiseCanExecuteChanged();
                DisconnectWarpCommand.RaiseCanExecuteChanged();
                SaveProfileCommand.RaiseCanExecuteChanged();
                DeleteProfileCommand.RaiseCanExecuteChanged();
                ConnectWireGuardCommand.RaiseCanExecuteChanged();
                DisconnectWireGuardCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>WARP durumunu ve WireGuard profillerini yeniler.</summary>
    public void Refresh()
    {
        try
        {
            ApplyWarpStatus(_service.GetWarpStatus());
            IReadOnlyList<WireGuardProfileItem> list = _service.GetProfiles();
            Profiles.Clear();
            foreach (WireGuardProfileItem item in list)
            {
                Profiles.Add(item);
            }

            ProfileCountText = list.Count.ToString("N0", Turkish);
            WireGuardProfileItem? active = list.FirstOrDefault(p => p.IsConnected);
            ActiveTunnelText = active is not null ? $"WG: {active.Name}" : "YOK";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
        {
            Message = "VPN durumu okunamadı: " + ex.Message;
        }
    }

    /// <summary>Yerel bir .conf dosyasından WireGuard profili içe aktarır.</summary>
    public void ImportConfFile(string confFilePath)
    {
        try
        {
            WireGuardProfileItem imported = _service.ImportProfileFile(confFilePath);
            Refresh();
            SelectedProfile = Profiles.FirstOrDefault(p => p.Id == imported.Id);
            Message = $"WireGuard profili içe aktarıldı: {imported.Name}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Message = "Profil içe aktarılamadı: " + ex.Message;
        }
    }

    private async Task ConnectWarpAsync()
    {
        IsBusy = true;
        try
        {
            WarpStatus status = await _service.ConnectWarpAsync(CancellationToken.None);
            ApplyWarpStatus(status);
            Message = status.Detail;
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException)
        {
            Message = "WARP bağlanamadı: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task DisconnectWarpAsync()
    {
        IsBusy = true;
        try
        {
            WarpStatus status = await _service.DisconnectWarpAsync(CancellationToken.None);
            ApplyWarpStatus(status);
            Message = status.Detail;
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException)
        {
            Message = "WARP kapatılamadı: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void SaveProfile()
    {
        try
        {
            WireGuardProfileItem saved = _service.SaveProfile(NewProfileName, NewEndpoint, NewAllowedIps, NewConfigText, _editingId);
            Refresh();
            SelectedProfile = Profiles.FirstOrDefault(p => p.Id == saved.Id);
            Message = $"WireGuard profili kaydedildi: {saved.Name}";
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            Message = ex.Message;
        }
    }

    private void DeleteSelectedProfile()
    {
        if (SelectedProfile is not { } item)
        {
            return;
        }

        _service.DeleteProfile(item.Id);
        ClearForm();
        SelectedProfile = null;
        Refresh();
        Message = $"Profil silindi: {item.Name}";
    }

    private async Task ConnectSelectedWireGuardAsync()
    {
        if (SelectedProfile is not { } item)
        {
            return;
        }

        IsBusy = true;
        try
        {
            string msg = await _service.ConnectWireGuardAsync(item.Id, CancellationToken.None);
            Refresh();
            SelectedProfile = Profiles.FirstOrDefault(p => p.Id == item.Id);
            Message = msg;
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException or KeyNotFoundException)
        {
            Message = "WireGuard tüneli başlatılamadı: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task DisconnectSelectedWireGuardAsync()
    {
        if (SelectedProfile is not { } item)
        {
            return;
        }

        IsBusy = true;
        try
        {
            string msg = await _service.DisconnectWireGuardAsync(item.Id, CancellationToken.None);
            Refresh();
            SelectedProfile = Profiles.FirstOrDefault(p => p.Id == item.Id);
            Message = msg;
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException)
        {
            Message = "WireGuard tüneli kapatılamadı: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ApplyWarpStatus(WarpStatus status)
    {
        WarpStatusText = status.StatusText;
        WarpDetailText = status.Detail;
        WarpCliText = status.IsCliInstalled ? "WARP CLI Kurulu" : "WARP CLI Yok";
    }

    private void ClearForm()
    {
        _editingId = null;
        NewProfileName = string.Empty;
        NewEndpoint = string.Empty;
        NewAllowedIps = "0.0.0.0/0, ::/0";
        NewConfigText = string.Empty;
    }
}