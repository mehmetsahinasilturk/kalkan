namespace Kalkan.Tests.Security;

/// <summary>
/// Güvenlik Anayasası (3.1): Kalkan kurulum betikleri ve kaynak kodu Windows Defender ayarlarına,
/// istisnalarına veya Windows Security Center kaydına müdahale etmez.
/// </summary>
public sealed class DefenderNonInterferenceTests
{
    private static readonly string[] ForbiddenInstallerTokens =
    [
        "Add-MpPreference",
        "Set-MpPreference",
        "Remove-MpPreference",
        "DisableRealtimeMonitoring",
        "ExclusionPath",
        "ExclusionProcess",
        "ExclusionExtension",
    ];

    private static readonly string[] ForbiddenSourceTokens =
    [
        "Add-MpPreference",
        "Set-MpPreference",
        "Remove-MpPreference",
        "DisableRealtimeMonitoring",
        "WscRegister",
    ];

    [Fact]
    public void Installer_and_build_scripts_do_not_modify_windows_defender_or_exclusions()
    {
        string repoRoot = FindRepoRoot();
        var scriptFiles = new List<string>();

        string rootSetup = Path.Combine(repoRoot, "Build-Setup.ps1");
        if (File.Exists(rootSetup))
        {
            scriptFiles.Add(rootSetup);
        }

        string buildDir = Path.Combine(repoRoot, "build");
        if (Directory.Exists(buildDir))
        {
            scriptFiles.AddRange(Directory.EnumerateFiles(buildDir, "*.*", SearchOption.AllDirectories)
                .Where(f => f.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase)
                         || f.EndsWith(".iss", StringComparison.OrdinalIgnoreCase)));
        }

        scriptFiles.ShouldNotBeEmpty();

        var violations = new List<string>();
        foreach (string file in scriptFiles)
        {
            string[] lines = File.ReadAllLines(file);
            for (int i = 0; i < lines.Length; i++)
            {
                string trimmed = lines[i].Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith('#') || trimmed.StartsWith(';'))
                {
                    continue;
                }

                foreach (string token in ForbiddenInstallerTokens)
                {
                    if (trimmed.Contains(token, StringComparison.OrdinalIgnoreCase))
                    {
                        string rel = Path.GetRelativePath(repoRoot, file);
                        violations.Add($"{rel}:{i + 1} -> {token}");
                    }
                }
            }
        }

        violations.ShouldBeEmpty("Kurulum/derleme betikleri Windows Defender ayarlarına veya istisnalarına dokunmamalıdır.");
    }

    [Fact]
    public void Product_source_code_does_not_invoke_defender_or_wsc_registration_apis()
    {
        string repoRoot = FindRepoRoot();
        string srcDir = Path.Combine(repoRoot, "src");
        Directory.Exists(srcDir).ShouldBeTrue();

        var violations = new List<string>();
        foreach (string file in Directory.EnumerateFiles(srcDir, "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains(@"\bin\", StringComparison.OrdinalIgnoreCase)
                || file.Contains(@"\obj\", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string[] lines = File.ReadAllLines(file);
            for (int i = 0; i < lines.Length; i++)
            {
                string trimmed = lines[i].Trim();
                if (trimmed.Length == 0 || trimmed.StartsWith("//", StringComparison.Ordinal))
                {
                    continue;
                }

                foreach (string token in ForbiddenSourceTokens)
                {
                    if (trimmed.Contains(token, StringComparison.OrdinalIgnoreCase))
                    {
                        string rel = Path.GetRelativePath(repoRoot, file);
                        violations.Add($"{rel}:{i + 1} -> {token}");
                    }
                }
            }
        }

        violations.ShouldBeEmpty("Ürün kaynak kodu Windows Defender ayarlarına veya WSC kaydına dokunmamalıdır.");
    }

    private static string FindRepoRoot()
    {
        string? dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "Kalkan.slnx")))
            {
                return dir;
            }

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new DirectoryNotFoundException("Kalkan.slnx depo kökü bulunamadı.");
    }
}