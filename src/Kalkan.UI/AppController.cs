using System.Diagnostics;
using System.Security.Principal;
using System.Windows;
using System.Windows.Threading;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;

namespace Kalkan.UI;

/// <summary>Pencere, tepsi, yoklama zamanlayıcısı ve bildirimleri birbirine bağlar.</summary>
internal sealed class AppController : IDisposable
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(3);

    private readonly App _app;
    private readonly UiViewModels _models;
    private readonly ServiceMonitor _monitor;
    private readonly PipeServiceGateway _gateway;
    private readonly WindowsActiveRansomwareService _ransomwareService;
    private readonly LocalPasswordVaultService _passwordService;
    private CancellationTokenSource? _clipboardClearCts;
    private readonly MainWindow _window;
    private readonly DispatcherTimer _timer;
    private readonly TrayController? _tray;
    private bool _polling;

    public AppController(App app, UiMode mode, IReadOnlyList<string> scanPaths, string executablePath)
    {
        _app = app;
        bool isAdmin = IsElevated();
        _gateway = new PipeServiceGateway(new ServiceClient());
        _monitor = new ServiceMonitor(_gateway);

        AppPaths dataPaths = isAdmin ? AppPaths.ForService() : AppPaths.FromEnvironment();
        AppPaths userPaths = AppPaths.FromEnvironment();
        var quarantine = new VaultQuarantineService(dataPaths);
        var main = new MainViewModel(_gateway, isAdmin, () => RelaunchElevated(executablePath));
        var scan = new ScanViewModel(new ServiceScanRunner(_gateway, new InProcessScanRunner(dataPaths)), quarantine);
        var quarantineModel = new QuarantineViewModel(quarantine, ConfirmDestructive);
        var settings = new SettingsViewModel(_gateway, new RegistryIntegration(), executablePath, dataPaths.AbuseChKeyPath, isAdmin);
        var web = new WebProtectionViewModel(new LocalWebProtectionService(dataPaths));
        var firewall = new FirewallViewModel(new WindowsFirewallService(dataPaths), isAdmin);
        _ransomwareService = new WindowsActiveRansomwareService(userPaths);
        var ransomware = new RansomwareViewModel(
            _ransomwareService,
            ConfirmDestructive,
            action => app.Dispatcher.BeginInvoke(action));
        _passwordService = new LocalPasswordVaultService(userPaths);
        var passwords = new PasswordVaultViewModel(_passwordService, ConfirmDestructive, CopySecretWithAutoClear);
        var privacy = new PrivacyShieldViewModel(new WindowsPrivacyShieldService());
        var parental = new ParentalControlViewModel(new LocalParentalControlService(userPaths));
        var vpn = new VpnCenterViewModel(new LocalVpnCenterService(userPaths));
        _models = new UiViewModels(main, scan, quarantineModel, settings, web, firewall, ransomware, passwords, privacy, parental, vpn);

        bool trayMode = mode is UiMode.Open or UiMode.Tray;
        _window = new MainWindow(_models, hideOnClose: trayMode);
        if (trayMode)
        {
            _tray = new TrayController(
                open: ShowWindow,
                quickScan: StartQuickScanFromTray,
                pause: () => _ = SendQuietAsync(new IpcRequest { Command = IpcCommands.Pause, Count = 15 }),
                resume: () => _ = SendQuietAsync(new IpcRequest { Command = IpcCommands.Resume }),
                exit: Exit);
        }

        _ransomwareService.IncidentDetected += incident =>
        {
            if (!_models.Main.IsQuietMode && incident.ProcessId > 0)
            {
                _tray?.Notify(
                    "Aktif Fidye Kalkanı Uyarısı",
                    $"{incident.ProcessName} (PID {incident.ProcessId}) — {incident.StateText}: {incident.Detail}",
                    isThreat: true);
            }
        };

        _timer = new DispatcherTimer { Interval = PollInterval };
        _timer.Tick += async (_, _) => await PollAsync();

        switch (mode)
        {
            case UiMode.Scan:
                _window.Show();
                _window.ShowScanTab();
                _ = scan.ScanAsync(scanPaths);
                break;
            case UiMode.Tray:
                break;
            default:
                _window.Show();
                break;
        }

        quarantineModel.Refresh();
        web.Refresh();
        firewall.Refresh();
        ransomware.Refresh();
        privacy.Refresh();
        parental.Refresh();
        vpn.Refresh();
        _ = settings.LoadAsync();
        _timer.Start();
        _ = PollAsync();
    }

    /// <summary>Çalışan örneğin penceresini öne getirir.</summary>
    public void ShowWindow()
    {
        if (!_window.IsVisible)
        {
            _window.Show();
        }

        if (_window.WindowState == WindowState.Minimized)
        {
            _window.WindowState = WindowState.Normal;
        }

        _window.Activate();
    }

    private void StartQuickScanFromTray()
    {
        ShowWindow();
        _window.StartQuickScan();
    }

    private async Task PollAsync()
    {
        if (_polling)
        {
            return;
        }

        _polling = true;
        try
        {
            ServiceSnapshot snapshot = await _monitor.PollAsync(CancellationToken.None);
            _models.Main.Apply(snapshot);

            if (!snapshot.Available || snapshot.Status is null)
            {
                _tray?.SetState(TrayState.Unavailable, "Kalkan: servis çalışmıyor");
            }
            else if (snapshot.Status.Paused || !snapshot.Status.RealtimeEnabled)
            {
                _tray?.SetState(TrayState.Paused, "Kalkan: koruma duraklatıldı");
            }
            else if (snapshot.NewThreats.Count > 0 || snapshot.Status.ThreatsFound > snapshot.Status.Quarantined)
            {
                _tray?.SetState(TrayState.Threat, "Kalkan: tehdit tespit edildi");
            }
            else
            {
                _tray?.SetState(TrayState.Protected, "Kalkan: sisteminiz korunuyor");
            }

            if (!_models.Main.IsQuietMode)
            {
                foreach (ProtectionEvent threat in snapshot.NewThreats)
                {
                    (string title, string message) = EventText.ForNotification(threat);
                    _tray?.Notify(title, message, isThreat: true);
                }
            }
        }
        finally
        {
            _polling = false;
        }
    }

    private async Task SendQuietAsync(IpcRequest request)
    {
        try
        {
            IpcResponse response = await _gateway.SendAsync(request, CancellationToken.None);
            if (!response.Ok && !_models.Main.IsQuietMode)
            {
                _tray?.Notify("Kalkan", response.Error ?? "İşlem başarısız. Yönetici olarak açmayı deneyin.", isThreat: false);
            }
        }
        catch (ServiceUnavailableException ex)
        {
            if (!_models.Main.IsQuietMode)
            {
                _tray?.Notify("Kalkan", ex.Message, isThreat: false);
            }
        }
    }

    private void Exit()
    {
        App.IsExiting = true;
        _app.Shutdown();
    }

    private void CopySecretWithAutoClear(string secret, TimeSpan ttl)
    {
        Clipboard.SetText(secret);
        _clipboardClearCts?.Cancel();
        _clipboardClearCts?.Dispose();
        var cts = new CancellationTokenSource();
        _clipboardClearCts = cts;
        _ = ClearClipboardAfterDelayAsync(secret, ttl, cts.Token);
    }

    private async Task ClearClipboardAfterDelayAsync(string copiedSecret, TimeSpan ttl, CancellationToken token)
    {
        try
        {
            await Task.Delay(ttl, token);
            await _app.Dispatcher.InvokeAsync(() =>
            {
                if (Clipboard.ContainsText() && string.Equals(Clipboard.GetText(), copiedSecret, StringComparison.Ordinal))
                {
                    Clipboard.Clear();
                }
            });
        }
        catch (OperationCanceledException)
        {
            // Yeni kopyalama yapıldı veya uygulama kapandı.
        }
    }

    private static bool ConfirmDestructive(string text)
        => MessageBox.Show(text, "Kalkan", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    private static bool IsElevated()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private void RelaunchElevated(string executablePath)
    {
        try
        {
            Process.Start(new ProcessStartInfo(executablePath) { UseShellExecute = true, Verb = "runas", Arguments = "--relaunch" });
            Exit();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            _models.Main.RelaunchElevatedCommand.RaiseCanExecuteChanged();
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _timer.Stop();
        _clipboardClearCts?.Cancel();
        _clipboardClearCts?.Dispose();
        _passwordService.Dispose();
        _ransomwareService.Dispose();
        _tray?.Dispose();
    }
}