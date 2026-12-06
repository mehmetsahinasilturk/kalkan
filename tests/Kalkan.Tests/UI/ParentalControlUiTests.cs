using Kalkan.Core.Scanning;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage.Quarantine;
using Kalkan.Tests.TestSupport;
using Kalkan.UI;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;

namespace Kalkan.Tests.UI;

public sealed class ParentalControlUiTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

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
    public void Pin_categories_domains_and_schedule_limits_work_accurately()
    {
        var service = new LocalParentalControlService(new AppPaths(Path.Combine(_temp.Path, "home")));
        service.HasPin.ShouldBeFalse();
        Should.Throw<ArgumentException>(() => service.SetPin("12a4"));

        service.SetPin("4815");
        service.HasPin.ShouldBeTrue();
        service.VerifyPin("4815").ShouldBeTrue();
        service.VerifyPin("9999").ShouldBeFalse();

        ParentalControlConfig cfg = service.LoadConfig();
        cfg.Enabled = true;
        cfg.BlockAdultSites = true;
        cfg.BlockGamblingSites = true;
        cfg.AllowedStartTime = "08:00";
        cfg.AllowedEndTime = "21:00";
        cfg.DailyLimitHours = 3;
        cfg.BlockedDomains = ["yasak-oyun.example.com"];
        cfg.AllowedDomains = ["meb.gov.tr"];
        service.SaveConfig(cfg);

        service.CheckDomain("https://sub.yasak-oyun.example.com/play").IsBlocked.ShouldBeTrue();
        service.CheckDomain("https://www.casino-test.example.com").IsBlocked.ShouldBeTrue();
        service.CheckDomain("https://meb.gov.tr").IsBlocked.ShouldBeFalse();

        service.EvaluateSchedule(new TimeOnly(14, 30), 1.5).IsWithinAllowedWindow.ShouldBeTrue();
        service.EvaluateSchedule(new TimeOnly(23, 15), 1.0).IsWithinAllowedWindow.ShouldBeFalse();
        service.EvaluateSchedule(new TimeOnly(12, 00), 3.5).IsWithinAllowedWindow.ShouldBeFalse();
    }

    [Fact]
    public async Task Parental_viewmodel_enforces_pin_lock_and_evaluates_domains()
    {
        var service = new LocalParentalControlService(new AppPaths(Path.Combine(_temp.Path, "vm")));
        var now = new DateTimeOffset(2026, 12, 6, 15, 0, 0, TimeSpan.FromHours(3));
        var model = new ParentalControlViewModel(service, () => now, () => 1.0);

        model.PinInput = "1234";
        await model.UnlockOrSetPinCommand.ExecuteAsync();
        model.IsUnlocked.ShouldBeTrue();

        model.Enabled = true;
        model.NewDomainInput = "ornek-engelli.com";
        await model.AddBlockedDomainCommand.ExecuteAsync();
        model.BlockedDomains.ShouldContain("ornek-engelli.com");

        model.TestUrlInput = "https://ornek-engelli.com";
        await model.TestDomainCommand.ExecuteAsync();
        model.DomainTestResultText.ShouldContain("ENGELLİ");

        await model.LockControlsCommand.ExecuteAsync();
        model.IsUnlocked.ShouldBeFalse();
        model.LockStatusText.ShouldBe("KİLİTLİ");
    }

    [Fact]
    public void Main_window_switches_to_parental_tab_on_sta_thread()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                var service = new LocalParentalControlService(new AppPaths(Path.Combine(_temp.Path, "sta")));
                var model = new ParentalControlViewModel(service);
                var gateway = new DummyGateway();
                string regRoot = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
                var models = new UiViewModels(
                    new MainViewModel(gateway, false, () => { }),
                    new ScanViewModel(new DummyScanRunner(), new DummyQuarantine()),
                    new QuarantineViewModel(new DummyQuarantine(), _ => false),
                    new SettingsViewModel(gateway, new RegistryIntegration(regRoot + @"\C", regRoot + @"\R"), @"C:\K\kalkan-ui.exe"),
                    Parental: model);
                WpfTestHost.EnsureResourcesLoaded();
                var window = new MainWindow(models, hideOnClose: false);
                window.ShowParentalTab();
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