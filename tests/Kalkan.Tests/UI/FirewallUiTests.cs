using System.Net;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;

namespace Kalkan.Tests.UI;

public sealed class FirewallUiTests
{
    private sealed class FakeFirewallService : IFirewallService
    {
        public List<NetworkConnectionItem> Active { get; } =
        [
            new("chrome", 1001, @"C:\Program Files\Google\Chrome\Application\chrome.exe", "192.168.1.10:51234", "142.250.185.14:443", "Bağlı", true),
            new("kalkan-service", 400, @"C:\Program Files\Kalkan\kalkan-service.exe", "127.0.0.1:8080", "127.0.0.1:51000", "Bağlı", false),
        ];

        public List<FirewallRuleItem> Rules { get; } = [];

        public IReadOnlyList<NetworkConnectionItem> GetActiveConnections() => [.. Active];

        public IReadOnlyList<FirewallRuleItem> GetBlockedRules() => [.. Rules];

        public Task<FirewallRuleItem> BlockApplicationAsync(string executablePath, CancellationToken cancellationToken)
        {
            var rule = new FirewallRuleItem("abc123def456", Path.GetFileNameWithoutExtension(executablePath), executablePath, "Gelen + Giden", DateTimeOffset.UtcNow);
            Rules.Add(rule);
            return Task.FromResult(rule);
        }

        public Task UnblockApplicationAsync(string ruleId, CancellationToken cancellationToken)
        {
            Rules.RemoveAll(r => r.Id == ruleId);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public void External_ip_and_protected_process_guards_work()
    {
        uint ToNet(string ip) => BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes(), 0);

        WindowsFirewallService.IsExternalAddress(ToNet("127.0.0.1")).ShouldBeFalse();
        WindowsFirewallService.IsExternalAddress(ToNet("192.168.1.5")).ShouldBeFalse();
        WindowsFirewallService.IsExternalAddress(ToNet("10.0.0.1")).ShouldBeFalse();
        WindowsFirewallService.IsExternalAddress(ToNet("172.16.0.5")).ShouldBeFalse();
        WindowsFirewallService.IsExternalAddress(ToNet("1.1.1.1")).ShouldBeTrue();
        WindowsFirewallService.IsExternalAddress(ToNet("8.8.8.8")).ShouldBeTrue();

        WindowsFirewallService.IsProtectedExecutable(@"C:\Windows\System32\svchost.exe").ShouldBeTrue();
        WindowsFirewallService.IsProtectedExecutable(@"C:\Program Files\Kalkan\kalkan-service.exe").ShouldBeTrue();
        WindowsFirewallService.IsProtectedExecutable(@"C:\Apps\demo.exe").ShouldBeFalse();
    }

    [Fact]
    public async Task Firewall_viewmodel_filters_blocks_and_unblocks_with_admin()
    {
        var service = new FakeFirewallService();
        var model = new FirewallViewModel(service, isAdministrator: true);
        model.Refresh();

        model.ActiveConnectionsText.ShouldBe("2");
        model.ExternalConnectionsText.ShouldBe("1");
        model.Connections.Count.ShouldBe(1); // Varsayılan: sadece dış ağ

        model.ExternalOnly = false;
        model.Connections.Count.ShouldBe(2);

        model.SelectedConnection = model.Connections.First(c => c.ProcessName == "chrome");
        await model.BlockSelectedConnectionCommand.ExecuteAsync();
        model.BlockedRules.Count.ShouldBe(1);

        model.SelectedRule = model.BlockedRules[0];
        await model.UnblockSelectedRuleCommand.ExecuteAsync();
        model.BlockedRules.ShouldBeEmpty();
    }

    [Fact]
    public async Task Firewall_viewmodel_requires_admin_for_rule_changes()
    {
        var service = new FakeFirewallService();
        var model = new FirewallViewModel(service, isAdministrator: false);
        model.Refresh();

        await model.BlockExecutableAsync(@"C:\Apps\demo.exe");
        service.Rules.ShouldBeEmpty();
        model.Message.ShouldContain("Yönetici olarak aç");
    }
}