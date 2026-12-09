using System.Net;
using Kalkan.Runtime;
using Kalkan.Tests.TestSupport;
using Kalkan.UI.Services;
using Kalkan.Updater.Web;

namespace Kalkan.Tests.UI;

/// <summary>
/// FAZ 14: Güvenlik duvarı girdi doğrulama, IP sınıflandırması ve Web URL kimlik avı göstergeleri testleri.
/// </summary>
public sealed class NetworkFirewallHardeningTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void External_address_classifier_excludes_cgnat_and_multicast_and_allows_public()
    {
        static uint ToNetOrder(string ip) => BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes(), 0);

        WindowsFirewallService.IsExternalAddress(ToNetOrder("100.64.0.1")).ShouldBeFalse();
        WindowsFirewallService.IsExternalAddress(ToNetOrder("224.0.0.251")).ShouldBeFalse();
        WindowsFirewallService.IsExternalAddress(ToNetOrder("192.168.1.10")).ShouldBeFalse();
        WindowsFirewallService.IsExternalAddress(ToNetOrder("1.1.1.1")).ShouldBeTrue();
    }

    [Fact]
    public void Protected_executables_include_windows_defender_and_kalkan_binaries()
    {
        WindowsFirewallService.IsProtectedExecutable(@"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe").ShouldBeTrue();
        WindowsFirewallService.IsProtectedExecutable(@"C:\Windows\System32\SecurityHealthService.exe").ShouldBeTrue();
        WindowsFirewallService.IsProtectedExecutable(@"C:\Windows\System32\NisSrv.exe").ShouldBeTrue();
        WindowsFirewallService.IsProtectedExecutable(@"C:\Kalkan\kalkan-service.exe").ShouldBeTrue();
        WindowsFirewallService.IsProtectedExecutable(@"C:\Temp\ornek.exe").ShouldBeFalse();
    }

    [Fact]
    public async Task Unblock_rejects_malformed_rule_id_to_prevent_netsh_injection()
    {
        var service = new WindowsFirewallService(new AppPaths(Path.Combine(_temp.Path, "home")));

        await Should.ThrowAsync<ArgumentException>(() => service.UnblockApplicationAsync("abc123 & calc.exe", Ct));
        WindowsFirewallService.IsValidRuleId("a1b2c3d4e5f6").ShouldBeTrue();
        WindowsFirewallService.IsValidRuleId("not-valid-id!").ShouldBeFalse();
    }

    [Fact]
    public async Task Block_rejects_non_executable_files()
    {
        string txt = _temp.WriteFile("notlar.txt", "merhaba");
        var service = new WindowsFirewallService(new AppPaths(Path.Combine(_temp.Path, "home")));

        await Should.ThrowAsync<ArgumentException>(() => service.BlockApplicationAsync(txt, Ct));
    }

    [Fact]
    public void WebFilter_InspectUrlRisk_detects_at_obfuscation_ip_literal_punycode_and_deep_subdomains()
    {
        WebFilter.InspectUrlRisk("https://banka.com@evil.test/login").ShouldContain(r => r.Contains("'@'", StringComparison.Ordinal));
        WebFilter.InspectUrlRisk("http://185.10.20.30/drop.exe").ShouldContain(r => r.Contains("IP adresi", StringComparison.Ordinal));
        WebFilter.InspectUrlRisk("https://xn--pypal-4ve.com/signin").ShouldContain(r => r.Contains("Punycode", StringComparison.Ordinal));
        WebFilter.InspectUrlRisk("https://a.b.c.d.evil.com/verify").ShouldContain(r => r.Contains("alt alan", StringComparison.Ordinal));
    }

    [Fact]
    public void WebFilter_InspectUrlRisk_returns_empty_for_clean_urls()
    {
        WebFilter.InspectUrlRisk("https://www.microsoft.com/tr-tr").ShouldBeEmpty();
        WebFilter.InspectUrlRisk("https://github.com/dotnet/runtime").ShouldBeEmpty();
    }
}