using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Kalkan.Runtime;
using Kalkan.Service;
using Kalkan.Tests.TestSupport;
using Kalkan.UI.Services;

namespace Kalkan.Tests.Service;

/// <summary>
/// FAZ 11: Servis merkezli Rollback Vault ACL kilitlemesi, reparse-point engeli ve ebeveyn süreç istihbaratı testleri.
/// </summary>
public sealed class RansomwareShieldHardeningTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Rollback_vault_directory_disables_inheritance_and_restricts_acl_to_principals()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        ProtectionCore.EnsureProtectedDirectory(paths.RollbackVaultDirectory);

        var dirInfo = new DirectoryInfo(paths.RollbackVaultDirectory);
        dirInfo.Exists.ShouldBeTrue();

        DirectorySecurity security = dirInfo.GetAccessControl();
        security.AreAccessRulesProtected.ShouldBeTrue();

        AuthorizationRuleCollection rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier));
        rules.Count.ShouldBeGreaterThanOrEqualTo(2);

        var everyoneSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        foreach (FileSystemAccessRule rule in rules)
        {
            rule.IdentityReference.ShouldNotBe(everyoneSid);
        }
    }

    [Fact]
    public async Task Rollback_snapshot_and_restore_work_atomically_under_hardened_acl()
    {
        string docs = Path.Combine(_temp.Path, "docs");
        Directory.CreateDirectory(docs);
        string target = Path.Combine(docs, "butce.xlsx");
        byte[] original = [0x50, 0x4B, 0x03, 0x04, 1, 2, 3, 4, 5, 6];
        await File.WriteAllBytesAsync(target, original, Ct);

        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        using var service = new WindowsActiveRansomwareService(paths);

        (await service.TakeSnapshotAsync([docs], Ct)).ShouldBe(1);
        IReadOnlyList<RollbackEntryItem> snaps = service.GetSnapshots();
        snaps.Count.ShouldBe(1);

        await File.WriteAllBytesAsync(target, [0xFF, 0xEE, 0xDD], Ct);
        string restoredPath = await service.RestoreFileAsync(snaps[0].Id, Ct);
        restoredPath.ShouldBe(target);
        (await File.ReadAllBytesAsync(target, Ct)).ShouldBe(original);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Parent_process_intelligence_resolves_parent_pid_for_current_process()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        (int parentPid, _) = WindowsActiveRansomwareService.GetParentProcessInfo(Environment.ProcessId);
        parentPid.ShouldBeGreaterThan(0);
    }

    [Fact]
    public async Task Snapshot_ignores_empty_and_unsupported_files_safely()
    {
        string docs = Path.Combine(_temp.Path, "docs");
        Directory.CreateDirectory(docs);
        await File.WriteAllTextAsync(Path.Combine(docs, "bos.docx"), string.Empty, Ct);
        await File.WriteAllTextAsync(Path.Combine(docs, "uygulama.exe"), "MZ", Ct);

        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        using var service = new WindowsActiveRansomwareService(paths);

        (await service.TakeSnapshotAsync([docs], Ct)).ShouldBe(0);
    }
}