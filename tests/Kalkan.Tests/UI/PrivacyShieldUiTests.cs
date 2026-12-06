using Kalkan.Core.Scanning;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage.Quarantine;
using Kalkan.UI;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;
using Microsoft.Win32;

namespace Kalkan.Tests.UI;

public sealed class PrivacyShieldUiTests
{
    private sealed class FakePrivacyService : IPrivacyShieldService
    {
        public bool CameraAllowed { get; set; } = true;

        public bool MicrophoneAllowed { get; set; } = true;

        public List<DeviceAccessItem> Usages { get; } = [];

        public PrivacyShieldSnapshot GetSnapshot()
            => new(
                CameraAllowed,
                MicrophoneAllowed,
                [.. Usages.Where(u => u.IsActiveNow)],
                [.. Usages]);

        public void SetCameraAllowed(bool allowed) => CameraAllowed = allowed;

        public void SetMicrophoneAllowed(bool allowed) => MicrophoneAllowed = allowed;
    }

    private sealed class DummyGateway : IServiceGateway
    {
        public Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken)
            => Task.FromResult(IpcResponse.Success());
    }

    private sealed class DummyScanRunner : IScanRunner
    {
        public Task<ScanSummary> RunAsync(IReadOnlyList<string> paths, IProgress<ScanProgress> progress, CancellationToken cancellationToken)
            => Task.FromResult(new ScanSummary(DateTimeOffset.UtcNow, TimeSpan.Zero, 0, 0, 0, 0, [], [], 0, false));
    }

    private sealed class DummyQuarantine : IQuarantineService
    {
        public IReadOnlyList<QuarantineItem> List() => [];

        public Task<QuarantineItem> QuarantineAsync(FileScanResult threat, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<string> RestoreAsync(string id, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public void Delete(string id)
        {
        }
    }

    [Fact]
    public void Registry_consent_store_reads_lock_state_and_active_device_usage()
    {
        string root = @"Software\KalkanPrivacyTest-" + Guid.NewGuid().ToString("N");
        try
        {
            using (RegistryKey camKey = Registry.CurrentUser.CreateSubKey($@"{root}\webcam\NonPackaged\C:#Program Files#App#cam.exe", writable: true))
            {
                camKey.SetValue("LastUsedTimeStart", DateTimeOffset.UtcNow.ToFileTime(), RegistryValueKind.QWord);
                camKey.SetValue("LastUsedTimeStop", 0L, RegistryValueKind.QWord);
            }

            using (RegistryKey micKey = Registry.CurrentUser.CreateSubKey($@"{root}\microphone\SampleApp_12345", writable: true))
            {
                micKey.SetValue("LastUsedTimeStart", DateTimeOffset.UtcNow.AddMinutes(-10).ToFileTime(), RegistryValueKind.QWord);
                micKey.SetValue("LastUsedTimeStop", DateTimeOffset.UtcNow.AddMinutes(-5).ToFileTime(), RegistryValueKind.QWord);
            }

            var service = new WindowsPrivacyShieldService(root);
            PrivacyShieldSnapshot initial = service.GetSnapshot();
            initial.CameraAllowed.ShouldBeTrue();
            initial.MicrophoneAllowed.ShouldBeTrue();
            initial.ActiveUsages.Count.ShouldBe(1);
            initial.ActiveUsages[0].AppName.ShouldBe("cam");
            initial.ActiveUsages[0].Device.ShouldBe(PrivacyDeviceKind.Camera);
            initial.RecentUsages.Count.ShouldBe(2);

            service.SetCameraAllowed(false);
            service.SetMicrophoneAllowed(false);
            PrivacyShieldSnapshot locked = service.GetSnapshot();
            locked.CameraAllowed.ShouldBeFalse();
            locked.MicrophoneAllowed.ShouldBeFalse();
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(root, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public async Task Privacy_viewmodel_locks_devices_and_reports_only_newly_started_sessions()
    {
        var service = new FakePrivacyService();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        service.Usages.Add(new DeviceAccessItem(PrivacyDeviceKind.Camera, "obs64", @"C:\OBS\obs64.exe", true, now, null, false));

        var model = new PrivacyShieldViewModel(service);
        // İlk yoklama mevcut aktif oturumu yeni saymamalı.
        model.PollForNewUsages().ShouldBeEmpty();
        model.ActiveCountText.ShouldBe("1");

        // İkinci yoklamada yeni bir mikrofon oturumu başlarsa yalnızca o raporlanır.
        service.Usages.Add(new DeviceAccessItem(PrivacyDeviceKind.Microphone, "zoom", @"C:\Zoom\zoom.exe", true, now.AddSeconds(5), null, false));
        IReadOnlyList<DeviceAccessItem> newItems = model.PollForNewUsages();
        newItems.Count.ShouldBe(1);
        newItems[0].AppName.ShouldBe("zoom");

        await model.LockBothCommand.ExecuteAsync();
        model.CameraAllowed.ShouldBeFalse();
        model.MicrophoneAllowed.ShouldBeFalse();
        model.CameraStatusText.ShouldBe("KİLİTLİ");
        model.MicrophoneStatusText.ShouldBe("KİLİTLİ");

        await model.UnlockBothCommand.ExecuteAsync();
        model.CameraAllowed.ShouldBeTrue();
        model.MicrophoneAllowed.ShouldBeTrue();
    }

    [Fact]
    public void Main_window_switches_to_privacy_tab_on_sta_thread()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                var model = new PrivacyShieldViewModel(new FakePrivacyService());
                var gateway = new DummyGateway();
                string regRoot = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
                var models = new UiViewModels(
                    new MainViewModel(gateway, false, () => { }),
                    new ScanViewModel(new DummyScanRunner(), new DummyQuarantine()),
                    new QuarantineViewModel(new DummyQuarantine(), _ => false),
                    new SettingsViewModel(gateway, new RegistryIntegration(regRoot + @"\C", regRoot + @"\R"), @"C:\K\kalkan-ui.exe"),
                    Privacy: model);
                WpfTestHost.EnsureResourcesLoaded();
                var window = new MainWindow(models, hideOnClose: false);
                window.ShowPrivacyTab();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join(TimeSpan.FromSeconds(60)).ShouldBeTrue();

        failure.ShouldBeNull();
    }
}