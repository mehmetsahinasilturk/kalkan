using System.Security.Cryptography;
using System.Text;
using Kalkan.Core.Scanning;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage.Quarantine;
using Kalkan.Tests.TestSupport;
using Kalkan.UI;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;

namespace Kalkan.Tests.UI;

public sealed class RansomwareUiTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private sealed class FakeRansomwareService : IActiveRansomwareService
    {
        private bool _active;

        public event Action<RansomwareIncidentItem>? IncidentDetected;

        public bool AutoSuspendEnabled { get; set; } = true;

        public List<int> Resumed { get; } = [];

        public List<int> Killed { get; } = [];

        public List<RollbackEntryItem> Entries { get; } = [];

        public CanaryStatus GetCanaryStatus()
            => new(_active, _active ? [@"C:\U\Docs\~kalkan-guard-01.docx"] : [], _active ? [@"C:\U\Docs"] : []);

        public CanaryStatus DeployCanaries(IReadOnlyList<string>? directories = null)
        {
            _active = true;
            return GetCanaryStatus();
        }

        public CanaryStatus RemoveCanaries()
        {
            _active = false;
            return GetCanaryStatus();
        }

        public IReadOnlyList<RollbackEntryItem> GetSnapshots() => [.. Entries];

        public Task<int> TakeSnapshotAsync(IReadOnlyList<string> directories, CancellationToken cancellationToken)
        {
            Entries.Add(new RollbackEntryItem("snap01", @"C:\U\Docs\rapor.docx", "rapor.docx", "abcd", 2048, DateTimeOffset.UtcNow, "abcd.kbak"));
            return Task.FromResult(1);
        }

        public Task<string> RestoreFileAsync(string entryId, CancellationToken cancellationToken)
            => Task.FromResult(@"C:\U\Docs\rapor.docx");

        public Task<int> RestoreAllModifiedAsync(CancellationToken cancellationToken)
            => Task.FromResult(Entries.Count);

        public bool ResumeProcess(int processId)
        {
            Resumed.Add(processId);
            return true;
        }

        public bool TerminateProcess(int processId)
        {
            Killed.Add(processId);
            return true;
        }

        public RansomwareIncidentItem RunSafeSimulation()
        {
            var incident = new RansomwareIncidentItem("sim1", DateTimeOffset.UtcNow, 4321, "sim-test", string.Empty, "Askıya Alındı", "Simülasyon");
            IncidentDetected?.Invoke(incident);
            return incident;
        }

        public void Dispose()
        {
        }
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
    public void Protected_process_guard_never_allows_killing_system_or_kalkan()
    {
        WindowsActiveRansomwareService.IsProtectedProcess(4, "System").ShouldBeTrue();
        WindowsActiveRansomwareService.IsProtectedProcess(Environment.ProcessId, "testhost").ShouldBeTrue();
        WindowsActiveRansomwareService.IsProtectedProcess(1234, "svchost").ShouldBeTrue();
        WindowsActiveRansomwareService.IsProtectedProcess(1234, "explorer.exe").ShouldBeTrue();
        WindowsActiveRansomwareService.IsProtectedProcess(1234, "kalkan-service").ShouldBeTrue();
        WindowsActiveRansomwareService.IsProtectedProcess(9876, "suspicious_locker").ShouldBeFalse();
    }

    [Fact]
    public void Canary_deploy_and_remove_creates_and_cleans_hidden_decoys()
    {
        string docs = Path.Combine(_temp.Path, "docs");
        Directory.CreateDirectory(docs);
        using var service = new WindowsActiveRansomwareService(new AppPaths(Path.Combine(_temp.Path, "home")));

        try
        {
            CanaryStatus deployed = service.DeployCanaries([docs]);
            deployed.IsActive.ShouldBeTrue();
            deployed.CanaryPaths.Count.ShouldBe(3);
            foreach (string path in deployed.CanaryPaths)
            {
                File.Exists(path).ShouldBeTrue();
                File.GetAttributes(path).HasFlag(FileAttributes.Hidden).ShouldBeTrue();
            }

            CanaryStatus removed = service.RemoveCanaries();
            removed.IsActive.ShouldBeFalse();
            removed.CanaryPaths.ShouldBeEmpty();
            foreach (string path in deployed.CanaryPaths)
            {
                File.Exists(path).ShouldBeFalse();
            }
        }
        finally
        {
            service.RemoveCanaries();
        }
    }

    [Fact]
    public async Task Rollback_vault_restores_encrypted_and_deleted_files_with_sha256_integrity()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string docs = Path.Combine(_temp.Path, "docs");
        Directory.CreateDirectory(docs);
        string docPath = Path.Combine(docs, "sozlesme.txt");
        const string original = "Kalkan Sürüm Kasası özgün belge içeriği 2026.";
        await File.WriteAllTextAsync(docPath, original, Encoding.UTF8, ct);

        using var service = new WindowsActiveRansomwareService(new AppPaths(Path.Combine(_temp.Path, "home")));
        int added = await service.TakeSnapshotAsync([docs], ct);
        added.ShouldBe(1);

        IReadOnlyList<RollbackEntryItem> snapshots = service.GetSnapshots();
        snapshots.Count.ShouldBe(1);

        // Sahte fidye şifrelemesini taklit et.
        await File.WriteAllBytesAsync(docPath, RandomNumberGenerator.GetBytes(4096), ct);
        (await service.RestoreAllModifiedAsync(ct)).ShouldBe(1);
        (await File.ReadAllTextAsync(docPath, Encoding.UTF8, ct)).ShouldBe(original);

        // Dosya silinirse tekil geri sarma ile yeniden oluşturulur.
        File.Delete(docPath);
        await service.RestoreFileAsync(snapshots[0].Id, ct);
        (await File.ReadAllTextAsync(docPath, Encoding.UTF8, ct)).ShouldBe(original);
    }

    [Fact]
    public void Safe_simulation_emits_verified_incident()
    {
        using var service = new WindowsActiveRansomwareService(new AppPaths(Path.Combine(_temp.Path, "home")));
        RansomwareIncidentItem? received = null;
        service.IncidentDetected += i => received = i;

        RansomwareIncidentItem result = service.RunSafeSimulation();

        result.StateText.ShouldContain("Başarılı");
        received.ShouldNotBeNull();
    }

    [Fact]
    public async Task Ransomware_viewmodel_requires_confirmation_to_kill_and_handles_snapshots()
    {
        using var service = new FakeRansomwareService();
        bool confirm = false;
        var model = new RansomwareViewModel(service, _ => confirm);
        model.Refresh();

        await model.DeployCanariesCommand.ExecuteAsync();
        model.CanaryEnabled.ShouldBeTrue();
        model.ShieldStatusText.ShouldBe("ETKİN");

        await model.TakeSnapshotCommand.ExecuteAsync();
        model.Snapshots.Count.ShouldBe(1);

        await model.RunSimulationCommand.ExecuteAsync();
        model.Incidents.Count.ShouldBe(1);
        model.SelectedIncident = model.Incidents[0];

        await model.KillSelectedProcessCommand.ExecuteAsync();
        service.Killed.ShouldBeEmpty();

        confirm = true;
        await model.KillSelectedProcessCommand.ExecuteAsync();
        service.Killed.ShouldBe([4321]);

        await model.ResumeSelectedProcessCommand.ExecuteAsync();
        service.Resumed.ShouldBe([4321]);
    }

    [Fact]
    public void Main_window_switches_to_ransomware_tab_on_sta_thread()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var fakeRansom = new FakeRansomwareService();
                var gateway = new DummyGateway();
                string regRoot = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
                var models = new UiViewModels(
                    new MainViewModel(gateway, false, () => { }),
                    new ScanViewModel(new DummyScanRunner(), new DummyQuarantine()),
                    new QuarantineViewModel(new DummyQuarantine(), _ => false),
                    new SettingsViewModel(gateway, new RegistryIntegration(regRoot + @"\C", regRoot + @"\R"), @"C:\K\kalkan-ui.exe"),
                    Ransomware: new RansomwareViewModel(fakeRansom, _ => false));
                WpfTestHost.EnsureResourcesLoaded();
                var window = new MainWindow(models, hideOnClose: false);
                window.ShowRansomwareTab();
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