using Kalkan.Updater.SelfUpdate;

namespace Kalkan.Tests.Security;

/// <summary>
/// FAZ 16: v0.6.0 sürümleme, güvenlik risk kaydı kapanışı ve paketleme betikleri doğrulaması.
/// </summary>
public sealed class ProductizationTests
{
    private static string FindRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Kalkan.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Kalkan.slnx kök dizini bulunamadı.");
    }

    [Fact]
    public void Product_version_is_0_6_0()
    {
        Version current = SelfUpdater.CurrentVersion();
        current.Major.ShouldBe(0);
        current.Minor.ShouldBe(6);
        current.Build.ShouldBe(0);
    }

    [Fact]
    public void Security_register_has_no_open_p0_or_p1_items()
    {
        string registerPath = Path.Combine(FindRepoRoot(), "docs", "engineering", "SECURITY_REGISTER.md");
        File.Exists(registerPath).ShouldBeTrue();

        string content = File.ReadAllText(registerPath);
        content.ShouldNotContain("| OPEN");
    }

    [Fact]
    public void Packaging_and_install_scripts_exist_and_stay_defender_clean()
    {
        string root = FindRepoRoot();
        string packageScript = Path.Combine(root, "build", "New-Package.ps1");
        string installScript = Path.Combine(root, "build", "package", "Install-Kalkan.ps1");

        File.Exists(packageScript).ShouldBeTrue();
        File.Exists(installScript).ShouldBeTrue();
        File.ReadAllText(installScript).ShouldNotContain("Add-MpPreference");
    }
}