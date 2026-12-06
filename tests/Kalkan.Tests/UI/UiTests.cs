using System.Security.Cryptography;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Core.Trust;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage.Quarantine;
using Kalkan.UI;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;
using Microsoft.Win32;

namespace Kalkan.Tests.UI;

public sealed class UiTests
{
    // ---- Sahte servis ve yardımcılar ----

    private sealed class FakeGateway : IServiceGateway
    {
        public List<IpcRequest> Sent { get; } = [];

        public ServiceStatus Status { get; set; } = new() { Version = "0.1.0", RealtimeEnabled = true, Engines = ["Hash", "YARA"] };

        public List<ProtectionEvent> Events { get; } = [];

        public KalkanSettings Settings { get; set; } = new();

        public bool Unavailable { get; set; }

        public IpcResponse? Override { get; set; }

        public Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken)
        {
            Sent.Add(request);
            if (Unavailable)
            {
                throw new ServiceUnavailableException("Servise bağlanılamadı.");
            }

            if (Override is not null)
            {
                return Task.FromResult(Override);
            }

            return Task.FromResult(request.Command switch
            {
                IpcCommands.Status => new IpcResponse { Ok = true, Status = Status },
                IpcCommands.Events => new IpcResponse { Ok = true, Events = [.. Events] },
                IpcCommands.GetSettings => new IpcResponse { Ok = true, Settings = Settings },
                _ => IpcResponse.Success(),
            });
        }
    }

    private static FileScanResult Threat(string path, Verdict verdict = Verdict.Malicious, TrustLevel trust = TrustLevel.NotSigned)
        => new(
            path,
            10,
            Sha256Hash.FromBytes(SHA256.HashData([1, 2, 3])),
            verdict,
            [new EngineFinding("Hash", EngineResult.Detected("Kalkan.Test.HarmlessSignature", Severity.High))],
            Trust: new FileTrust(trust));

    private sealed class FakeScanRunner(ScanSummary summary) : IScanRunner
    {
        public Task<ScanSummary> RunAsync(IReadOnlyList<string> paths, IProgress<ScanProgress> progress, CancellationToken cancellationToken)
            => Task.FromResult(summary);
    }

    private sealed class FakeQuarantine : IQuarantineService
    {
        public List<string> Quarantined { get; } = [];

        public List<string> Deleted { get; } = [];

        public List<QuarantineItem> Items { get; } = [];

        public IReadOnlyList<QuarantineItem> List() => Items;

        public Task<QuarantineItem> QuarantineAsync(FileScanResult threat, CancellationToken cancellationToken)
        {
            Quarantined.Add(threat.Path);
            return Task.FromResult(new QuarantineItem(
                Guid.NewGuid().ToString("N"), threat.Path, threat.Sha256!.Value, threat.Length, threat.ThreatName!, "Hash",
                DateTimeOffset.UtcNow, QuarantineStatus.Active, null));
        }

        public Task<string> RestoreAsync(string id, CancellationToken cancellationToken) => Task.FromResult(@"C:\geri\dosya.exe");

        public void Delete(string id) => Deleted.Add(id);
    }

    // ---- Bağımsız değişkenler ----

    [Fact]
    public void Arguments_cover_every_mode()
    {
        UiArguments.Parse([]).Mode.ShouldBe(UiMode.Open);
        UiArguments.Parse(["--tray"]).Mode.ShouldBe(UiMode.Tray);
        UiArguments.Parse(["--register-shell"]).Mode.ShouldBe(UiMode.RegisterShell);
        UiArguments.Parse(["--unregister-shell"]).Mode.ShouldBe(UiMode.UnregisterShell);
        UiArguments.Parse(["--enable-autostart"]).Mode.ShouldBe(UiMode.EnableAutostart);
        UiArguments.Parse(["--disable-autostart"]).Mode.ShouldBe(UiMode.DisableAutostart);

        UiArguments scan = UiArguments.Parse(["--scan", @"C:\a b\x.exe", @"C:\d"]);
        scan.Mode.ShouldBe(UiMode.Scan);
        scan.Paths.ShouldBe([@"C:\a b\x.exe", @"C:\d"]);
    }

    [Fact]
    public void Arguments_reject_missing_path_and_unknown_flags()
    {
        UiArguments.Parse(["--scan"]).Error.ShouldNotBeNull();
        UiArguments.Parse(["--bilinmeyen"]).Error.ShouldNotBeNull();
    }

    // ---- Kayıt defteri (HKCU altında geçici anahtarlar) ----

    [Fact]
    public void Registry_shell_menu_registers_and_unregisters()
    {
        string root = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
        try
        {
            var integration = new RegistryIntegration(root + @"\Classes", root + @"\Run");
            integration.IsShellRegistered().ShouldBeFalse();

            integration.RegisterShell(@"C:\Program Files\Kalkan\kalkan-ui.exe");
            integration.IsShellRegistered().ShouldBeTrue();
            integration.GetShellCommand().ShouldBe("\"C:\\Program Files\\Kalkan\\kalkan-ui.exe\" --scan \"%1\"");

            integration.UnregisterShell();
            integration.IsShellRegistered().ShouldBeFalse();
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(root, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public void Registry_autostart_toggles_and_rejects_unsafe_paths()
    {
        string root = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
        try
        {
            var integration = new RegistryIntegration(root + @"\Classes", root + @"\Run");
            integration.IsAutostartEnabled().ShouldBeFalse();
            integration.EnableAutostart(@"C:\K\kalkan-ui.exe");
            integration.IsAutostartEnabled().ShouldBeTrue();
            integration.DisableAutostart();
            integration.IsAutostartEnabled().ShouldBeFalse();

            Should.Throw<ArgumentException>(() => integration.RegisterShell("kalkan-ui.exe"));
            Should.Throw<ArgumentException>(() => integration.RegisterShell("C:\\a\"b\\x.exe"));
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(root, throwOnMissingSubKey: false);
        }
    }

    // ---- Yoklama ve bildirimler ----

    [Fact]
    public async Task Monitor_does_not_notify_for_existing_events_but_for_new_ones()
    {
        var gateway = new FakeGateway();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        gateway.Events.Add(new ProtectionEvent(now.AddMinutes(-5), "threat", @"C:\eski.exe", "Eski.Tehdit", "reported"));
        var monitor = new ServiceMonitor(gateway);

        ServiceSnapshot first = await monitor.PollAsync(TestContext.Current.CancellationToken);
        first.Available.ShouldBeTrue();
        first.NewThreats.ShouldBeEmpty();

        gateway.Events.Add(new ProtectionEvent(now, "threat", @"C:\yeni.exe", "Yeni.Tehdit", "quarantined"));
        gateway.Events.Add(new ProtectionEvent(now, "scan", Detail: "bitti"));
        ServiceSnapshot second = await monitor.PollAsync(TestContext.Current.CancellationToken);
        second.NewThreats.Count.ShouldBe(1);
        second.NewThreats[0].Threat.ShouldBe("Yeni.Tehdit");

        // Aynı olay bir daha bildirilmez.
        (await monitor.PollAsync(TestContext.Current.CancellationToken)).NewThreats.ShouldBeEmpty();
    }

    [Fact]
    public async Task Monitor_reports_unavailable_service_without_throwing()
    {
        var monitor = new ServiceMonitor(new FakeGateway { Unavailable = true });
        ServiceSnapshot snapshot = await monitor.PollAsync(TestContext.Current.CancellationToken);
        snapshot.Available.ShouldBeFalse();
        snapshot.Error.ShouldNotBeNull();
    }

    [Fact]
    public void Notification_text_distinguishes_actions()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        EventText.ForNotification(new ProtectionEvent(now, "threat", @"C:\a\x.exe", "T", "quarantined")).Title.ShouldBe("Tehdit karantinaya alındı");
        EventText.ForNotification(new ProtectionEvent(now, "threat", @"C:\a\x.exe", "T", "reported")).Message.ShouldContain("dokunulmadı");
        EventText.ForNotification(new ProtectionEvent(now, "suspicious", @"C:\a\x.exe", "T", "reported")).Title.ShouldBe("Şüpheli dosya");
    }

    // ---- Durum modeli ----

    [Fact]
    public async Task Main_model_reflects_status_and_events()
    {
        var gateway = new FakeGateway();
        gateway.Events.Add(new ProtectionEvent(DateTimeOffset.UtcNow, "threat", @"C:\x.exe", "T.Ad", "reported"));
        var model = new MainViewModel(gateway, isAdministrator: true, () => { });

        model.Apply(await new ServiceMonitor(gateway).PollAsync(TestContext.Current.CancellationToken));

        model.IsAvailable.ShouldBeTrue();
        model.ProtectionText.ShouldContain("açık");
        model.Events.Count.ShouldBe(1);
        model.Events[0].Kind.ShouldBe("Tehdit");
        model.EnginesText.ShouldContain("YARA");
    }

    [Fact]
    public void Main_model_shows_install_hint_when_service_is_down()
    {
        var model = new MainViewModel(new FakeGateway(), true, () => { });
        model.Apply(new ServiceSnapshot(false, null, [], [], "yok"));
        model.IsAvailable.ShouldBeFalse();
        model.ServiceText.ShouldContain("çalışmıyor");
        model.PauseCommand.CanExecute(null).ShouldBeFalse();
    }

    [Fact]
    public async Task Pause_command_sends_fifteen_minutes_and_hints_at_elevation()
    {
        var gateway = new FakeGateway { Override = IpcResponse.Failure("Bu komut için yönetici yetkisi gerekir.") };
        var model = new MainViewModel(gateway, isAdministrator: false, () => { });
        model.Apply(new ServiceSnapshot(true, gateway.Status, [], [], null));

        await model.PauseCommand.ExecuteAsync();

        gateway.Sent.Single().Command.ShouldBe(IpcCommands.Pause);
        gateway.Sent.Single().Count.ShouldBe(15);
        model.Message.ShouldContain("Yönetici olarak aç");
    }

    // ---- Ayarlar ----

    [Fact]
    public async Task Settings_round_trip_changes_only_edited_fields()
    {
        string root = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
        try
        {
            var gateway = new FakeGateway { Settings = new KalkanSettings { ExcludeExtensions = [".iso"] } };
            var model = new SettingsViewModel(gateway, new RegistryIntegration(root + @"\C", root + @"\R"), @"C:\K\kalkan-ui.exe");
            await model.LoadAsync();
            model.AutoQuarantine.ShouldBeFalse();

            model.AutoQuarantine = true;
            model.ScheduleEnabled = true;
            model.ScheduleTime = "04:30";
            model.Autostart = true;
            await model.SaveAsync();

            IpcRequest saved = gateway.Sent.Last();
            saved.Command.ShouldBe(IpcCommands.SetSettings);
            saved.Settings!.Realtime.AutoQuarantine.ShouldBeTrue();
            saved.Settings.Schedule.Time.ShouldBe("04:30");
            saved.Settings.ExcludeExtensions.ShouldBe([".iso"]);
            new RegistryIntegration(root + @"\C", root + @"\R").IsAutostartEnabled().ShouldBeTrue();
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(root, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public async Task Settings_reject_invalid_time_without_contacting_service()
    {
        string root = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
        try
        {
            var gateway = new FakeGateway();
            var model = new SettingsViewModel(gateway, new RegistryIntegration(root + @"\C", root + @"\R"), @"C:\K\kalkan-ui.exe");
            await model.LoadAsync();
            int before = gateway.Sent.Count;
            model.ScheduleTime = "25:99";
            await model.SaveAsync();
            gateway.Sent.Count.ShouldBe(before);
            model.Message.ShouldContain("Geçersiz");
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(root, throwOnMissingSubKey: false);
        }
    }

    // ---- Tarama ve karantina ----

    [Fact]
    public async Task Scan_model_lists_threats_and_quarantines_only_allowed_ones()
    {
        FileScanResult malicious = Threat(@"C:\indirilenler\a.exe");
        FileScanResult suspicious = Threat(@"C:\indirilenler\b.exe", Verdict.Suspicious);
        FileScanResult microsoft = Threat(@"C:\indirilenler\c.exe", Verdict.Malicious, TrustLevel.MicrosoftSigned);
        var summary = new ScanSummary(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(2), 10, 0, 100, 0, [malicious, suspicious, microsoft], [], 0, false);
        var quarantine = new FakeQuarantine();
        var model = new ScanViewModel(new FakeScanRunner(summary), quarantine);

        await model.ScanAsync([@"C:\indirilenler"]);

        model.Threats.Count.ShouldBe(3);
        model.Threats.Count(t => t.CanQuarantine).ShouldBe(1);
        model.ResultText.ShouldContain("3 tehdit");

        await model.QuarantineAllCommand.ExecuteAsync();

        quarantine.Quarantined.ShouldBe([@"C:\indirilenler\a.exe"]);
        model.Threats[0].Status.ShouldStartWith("karantinada");
        model.Threats[1].Status.ShouldBeEmpty();
        model.Threats[2].Status.ShouldBeEmpty();
    }

    [Fact]
    public async Task Quarantine_delete_requires_confirmation()
    {
        var service = new FakeQuarantine();
        var item = new QuarantineItem("abcdef0123456789", @"C:\x.exe", Sha256Hash.FromBytes(SHA256.HashData([1])), 1, "T", "Hash", DateTimeOffset.UtcNow, QuarantineStatus.Active, null);
        service.Items.Add(item);

        bool answer = false;
        var model = new QuarantineViewModel(service, _ => answer);
        model.Refresh();
        model.Selected = model.Items[0];

        await model.DeleteCommand.ExecuteAsync();
        service.Deleted.ShouldBeEmpty();

        answer = true;
        await model.DeleteCommand.ExecuteAsync();
        service.Deleted.ShouldBe([item.Id]);
    }

    // ---- XAML gerçekten yükleniyor mu ----

    [Fact]
    public void Main_window_xaml_loads_on_sta_thread()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                var gateway = new FakeGateway();
                string root = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
                var registry = new RegistryIntegration(root + @"\C", root + @"\R");
                var quarantine = new FakeQuarantine();
                var models = new UiViewModels(
                    new MainViewModel(gateway, false, () => { }),
                    new ScanViewModel(new FakeScanRunner(new ScanSummary(DateTimeOffset.UtcNow, TimeSpan.Zero, 0, 0, 0, 0, [], [], 0, false)), quarantine),
                    new QuarantineViewModel(quarantine, _ => false),
                    new SettingsViewModel(gateway, registry, @"C:\K\kalkan-ui.exe"));
                WpfTestHost.EnsureResourcesLoaded();
                var window = new MainWindow(models, hideOnClose: false);
                window.DataContext.ShouldBeSameAs(models);
                window.ShowScanTab();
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
