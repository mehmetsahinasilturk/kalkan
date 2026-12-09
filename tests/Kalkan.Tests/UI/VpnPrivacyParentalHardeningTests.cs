using Kalkan.Runtime;
using Kalkan.Tests.TestSupport;
using Kalkan.UI.Services;

namespace Kalkan.Tests.UI;

/// <summary>
/// FAZ 15: P0-3 (dürüst WireGuard durumu), P0-4 (süreç çalıştırıcı soyutlaması) ve P1-9 (DPAPI anahtar koruması) testleri.
/// </summary>
public sealed class VpnPrivacyParentalHardeningTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Missing_wireguard_exe_does_not_report_fake_connected_state()
    {
        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        var service = new LocalVpnCenterService(paths, findWireGuardExe: () => null);
        WireGuardProfileItem saved = service.SaveProfile("Ev", "198.51.100.1:51820", "0.0.0.0/0", "[Interface]\nPrivateKey = gizli123");

        string msg = await service.ConnectWireGuardAsync(saved.Id, Ct);

        msg.ShouldContain("kurulu değil");
        service.GetProfiles().Single().IsConnected.ShouldBeFalse();
    }

    [Fact]
    public async Task Failed_wireguard_tunnel_start_keeps_profile_disconnected()
    {
        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        var service = new LocalVpnCenterService(
            paths,
            findWireGuardExe: () => @"C:\Fake\wireguard.exe",
            runCli: (_, _, _) => throw new InvalidOperationException("Erişim engellendi"));
        WireGuardProfileItem saved = service.SaveProfile("Ofis", "198.51.100.2:51820", "0.0.0.0/0", "[Interface]\nPrivateKey = gizli456");

        string msg = await service.ConnectWireGuardAsync(saved.Id, Ct);

        msg.ShouldContain("başlatılamadı");
        service.GetProfiles().Single().IsConnected.ShouldBeFalse();
    }

    [Fact]
    public void Saved_wireguard_profiles_are_encrypted_with_dpapi_and_not_plaintext_on_disk()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        var service = new LocalVpnCenterService(paths, findWireGuardExe: () => null);
        const string secretKey = "SUPER_SECRET_WG_PRIVATE_KEY_999";

        service.SaveProfile("Gizli", "198.51.100.3:51820", "0.0.0.0/0", $"[Interface]\nPrivateKey = {secretKey}");

        string profilesFile = Path.Combine(paths.Root, "vpn", "wireguard-profiles.json");
        string rawOnDisk = File.ReadAllText(profilesFile);
        rawOnDisk.ShouldStartWith("KALKANWG1:");
        rawOnDisk.ShouldNotContain(secretKey);

        // Yeni servis örneği DPAPI'den çözüp profili eksiksiz okuyabilmeli.
        var reloaded = new LocalVpnCenterService(paths, findWireGuardExe: () => null);
        reloaded.GetProfiles().Single().ConfigContent.ShouldContain(secretKey);
    }

    [Fact]
    public async Task Wireguard_connect_and_disconnect_invoke_injected_runner_and_cleanup_conf()
    {
        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        var invoked = new List<string[]>();
        var service = new LocalVpnCenterService(
            paths,
            findWireGuardExe: () => @"C:\Fake\wireguard.exe",
            runCli: (_, args, _) =>
            {
                invoked.Add(args);
                return Task.CompletedTask;
            });

        WireGuardProfileItem saved = service.SaveProfile("Test", "198.51.100.4:51820", "0.0.0.0/0", "[Interface]\nPrivateKey = k");

        await service.ConnectWireGuardAsync(saved.Id, Ct);
        service.GetProfiles().Single().IsConnected.ShouldBeTrue();
        invoked.Count.ShouldBe(1);
        invoked[0][0].ShouldBe("/installtunnelservice");

        await service.DisconnectWireGuardAsync(saved.Id, Ct);
        service.GetProfiles().Single().IsConnected.ShouldBeFalse();
        invoked.Count.ShouldBe(2);
        invoked[1][0].ShouldBe("/uninstalltunnelservice");
        File.Exists(Path.Combine(paths.Root, "vpn", $"{saved.Id}.conf")).ShouldBeFalse();
    }
}