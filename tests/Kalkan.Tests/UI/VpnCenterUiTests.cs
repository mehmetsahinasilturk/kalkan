using Kalkan.Core.Scanning;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage.Quarantine;
using Kalkan.Tests.TestSupport;
using Kalkan.UI;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;

namespace Kalkan.Tests.UI;

public sealed class VpnCenterUiTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private sealed class FakeVpnService : IVpnCenterService
    {
        public bool WarpConnected { get; private set; }

        public List<WireGuardProfileItem> Profiles { get; } = [];

        public WarpStatus GetWarpStatus()
            => new(true, WarpConnected, WarpConnected ? "BAĞLI (1.1.1.1)" : "BAĞLI DEĞİL", "Sahte WARP");

        public Task<WarpStatus> ConnectWarpAsync(CancellationToken cancellationToken)
        {
            WarpConnected = true;
            return Task.FromResult(GetWarpStatus());
        }

        public Task<WarpStatus> DisconnectWarpAsync(CancellationToken cancellationToken)
        {
            WarpConnected = false;
            return Task.FromResult(GetWarpStatus());
        }

        public IReadOnlyList<WireGuardProfileItem> GetProfiles() => [.. Profiles];

        public WireGuardProfileItem SaveProfile(string name, string endpoint, string allowedIps, string configContent, string? existingId = null)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                throw new ArgumentException("Profil adı boş olamaz.");
            }

            if (string.IsNullOrWhiteSpace(configContent))
            {
                throw new ArgumentException("İçerik boş olamaz.");
            }

            string id = existingId ?? Guid.NewGuid().ToString("N")[..12];
            var item = new WireGuardProfileItem(id, name.Trim(), endpoint.Trim(), allowedIps.Trim(), configContent.Trim(), false, DateTimeOffset.UtcNow);
            Profiles.RemoveAll(p => p.Id == id);
            Profiles.Add(item);
            return item;
        }

        public WireGuardProfileItem ImportProfileFile(string confFilePath)
            => SaveProfile(Path.GetFileNameWithoutExtension(confFilePath), "198.51.100.10:51820", "0.0.0.0/0", File.ReadAllText(confFilePath));

        public void DeleteProfile(string id) => Profiles.RemoveAll(p => p.Id == id);

        public Task<string> ConnectWireGuardAsync(string id, CancellationToken cancellationToken)
        {
            for (int i = 0; i < Profiles.Count; i++)
            {
                Profiles[i] = Profiles[i] with { IsConnected = Profiles[i].Id == id };
            }

            return Task.FromResult("Bağlandı");
        }

        public Task<string> DisconnectWireGuardAsync(string id, CancellationToken cancellationToken)
        {
            for (int i = 0; i < Profiles.Count; i++)
            {
                Profiles[i] = Profiles[i] with { IsConnected = false };
            }

            return Task.FromResult("Kapatıldı");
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
    public async Task Local_vpn_service_persists_profiles_and_imports_conf_files()
    {
        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        var service = new LocalVpnCenterService(
            paths,
            findWireGuardExe: () => @"C:\Fake\wireguard.exe",
            runCli: (_, _, _) => Task.CompletedTask);

        string confPath = Path.Combine(_temp.Path, "ozel-sunucu.conf");
        await File.WriteAllTextAsync(
            confPath,
            "[Interface]\nPrivateKey = testkey\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = pubkey\nEndpoint = 198.51.100.25:51820\nAllowedIPs = 0.0.0.0/0\n",
            TestContext.Current.CancellationToken);

        WireGuardProfileItem imported = service.ImportProfileFile(confPath);
        imported.Name.ShouldBe("ozel-sunucu");
        imported.Endpoint.ShouldBe("198.51.100.25:51820");

        string msg = await service.ConnectWireGuardAsync(imported.Id, TestContext.Current.CancellationToken);
        msg.ShouldNotBeNullOrWhiteSpace();
        service.GetProfiles().Single().IsConnected.ShouldBeTrue();

        await service.DisconnectWireGuardAsync(imported.Id, TestContext.Current.CancellationToken);
        service.GetProfiles().Single().IsConnected.ShouldBeFalse();

        service.DeleteProfile(imported.Id);
        service.GetProfiles().ShouldBeEmpty();
    }

    [Fact]
    public async Task Vpn_viewmodel_controls_warp_and_wireguard_profiles()
    {
        var fake = new FakeVpnService();
        var model = new VpnCenterViewModel(fake);

        await model.ConnectWarpCommand.ExecuteAsync();
        model.WarpStatusText.ShouldBe("BAĞLI (1.1.1.1)");

        await model.DisconnectWarpCommand.ExecuteAsync();
        model.WarpStatusText.ShouldBe("BAĞLI DEĞİL");

        model.NewProfileName = "Ev VPS";
        model.NewEndpoint = "192.0.2.50:51820";
        model.NewConfigText = "[Interface]\nPrivateKey = abc";
        await model.SaveProfileCommand.ExecuteAsync();
        model.Profiles.Count.ShouldBe(1);
        model.SelectedProfile.ShouldNotBeNull();

        await model.ConnectWireGuardCommand.ExecuteAsync();
        model.ActiveTunnelText.ShouldBe("WG: Ev VPS");

        await model.DisconnectWireGuardCommand.ExecuteAsync();
        model.ActiveTunnelText.ShouldBe("YOK");
    }

    [Fact]
    public void Main_window_switches_to_vpn_tab_on_sta_thread()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                var model = new VpnCenterViewModel(new FakeVpnService());
                var gateway = new DummyGateway();
                string regRoot = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
                var models = new UiViewModels(
                    new MainViewModel(gateway, false, () => { }),
                    new ScanViewModel(new DummyScanRunner(), new DummyQuarantine()),
                    new QuarantineViewModel(new DummyQuarantine(), _ => false),
                    new SettingsViewModel(gateway, new RegistryIntegration(regRoot + @"\C", regRoot + @"\R"), @"C:\K\kalkan-ui.exe"),
                    Vpn: model);
                WpfTestHost.EnsureResourcesLoaded();
                var window = new MainWindow(models, hideOnClose: false);
                window.ShowVpnTab();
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