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
        var quarantine = new VaultQuarantineService(dataPaths);
        var main = new MainViewModel(_gateway, isAdmin, () => RelaunchElevated(executablePath));
        var scan = new ScanViewModel(new InProcessScanRunner(AppPaths.FromEnvironment()), quarantine);
        var quarantineModel = new QuarantineViewModel(quarantine, ConfirmDestructive);
        var settings = new SettingsViewModel(_gateway, new RegistryIntegration(), executablePath, dataPaths.AbuseChKeyPath, isAdmin);
        var web = new WebProtectionViewModel(new LocalWebProtectionService(dataPaths));
        _models = new UiViewModels(main, scan, quarantineModel, settings, web);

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
            Process.Start(new ProcessStartInfo(executablePath) { UseShellExecute = true, Verb = "runas" });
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
        _tray?.Dispose();
    }
}