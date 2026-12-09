using System.Text;
using Kalkan.Service;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Service;

/// <summary>
/// FAZ 13: USB çıkarılabilir medya autorun.inf, zararlı .lnk, gizli yürütülebilir ve klasör taklidi koruma testleri.
/// </summary>
public sealed class UsbProtectionTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void Malicious_autorun_inf_with_open_directive_is_detected()
    {
        string drive = Path.Combine(_temp.Path, "usb1");
        Directory.CreateDirectory(drive);
        File.WriteAllText(Path.Combine(drive, "autorun.inf"), "[AutoRun]\r\nopen=payload.exe\r\n");

        IReadOnlyList<UsbFinding> findings = UsbThreatInspector.InspectDrive(drive);

        findings.ShouldContain(f => f.Kind == UsbFindingKind.Autorun && f.Reason.Contains("payload.exe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Benign_autorun_inf_with_only_icon_and_label_returns_clean()
    {
        string drive = Path.Combine(_temp.Path, "usb2");
        Directory.CreateDirectory(drive);
        File.WriteAllText(Path.Combine(drive, "autorun.inf"), "[AutoRun]\r\nicon=drive.ico\r\nlabel=Yedek\r\n");

        UsbThreatInspector.InspectDrive(drive).ShouldBeEmpty();
    }

    [Fact]
    public void Lnk_invoking_powershell_or_cmd_is_detected()
    {
        string drive = Path.Combine(_temp.Path, "usb3");
        Directory.CreateDirectory(drive);
        byte[] fakeLnk = Encoding.Unicode.GetBytes("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -w hidden -enc AAAA");
        File.WriteAllBytes(Path.Combine(drive, "Belgelerim.lnk"), fakeLnk);

        IReadOnlyList<UsbFinding> findings = UsbThreatInspector.InspectDrive(drive);

        findings.ShouldContain(f => f.Kind == UsbFindingKind.MaliciousLnk);
    }

    [Fact]
    public void Hidden_executable_in_usb_root_is_detected()
    {
        string drive = Path.Combine(_temp.Path, "usb4");
        Directory.CreateDirectory(drive);
        string exe = Path.Combine(drive, "svchost.exe");
        File.WriteAllText(exe, "MZ");
        File.SetAttributes(exe, FileAttributes.Hidden);

        IReadOnlyList<UsbFinding> findings = UsbThreatInspector.InspectDrive(drive);

        findings.ShouldContain(f => f.Kind == UsbFindingKind.HiddenExecutable);
    }

    [Fact]
    public void Hidden_folder_with_matching_lnk_triggers_folder_impersonation()
    {
        string drive = Path.Combine(_temp.Path, "usb5");
        Directory.CreateDirectory(drive);
        string hiddenDir = Path.Combine(drive, "Fotograflar");
        Directory.CreateDirectory(hiddenDir);
        File.SetAttributes(hiddenDir, FileAttributes.Directory | FileAttributes.Hidden);
        File.WriteAllText(Path.Combine(drive, "Fotograflar.lnk"), "cmd.exe /c start x.vbs");

        IReadOnlyList<UsbFinding> findings = UsbThreatInspector.InspectDrive(drive);

        findings.ShouldContain(f => f.Kind == UsbFindingKind.FolderImpersonation);
        findings.ShouldContain(f => f.Kind == UsbFindingKind.MaliciousLnk);
    }

    [Fact]
    public async Task Clean_usb_returns_empty_and_UsbMonitor_reports_findings_on_new_insert()
    {
        string cleanDrive = Path.Combine(_temp.Path, "clean");
        Directory.CreateDirectory(cleanDrive);
        File.WriteAllText(Path.Combine(cleanDrive, "notlar.txt"), "Merhaba");
        UsbThreatInspector.InspectDrive(cleanDrive).ShouldBeEmpty();

        string badDrive = Path.Combine(_temp.Path, "bad");
        Directory.CreateDirectory(badDrive);
        File.WriteAllText(Path.Combine(badDrive, "autorun.inf"), "[AutoRun]\r\nshellexecute=dropper.vbs\r\n");

        var current = new List<string>();
        IReadOnlyList<UsbFinding>? reported = null;
        var monitor = new UsbMonitor(
            () => current,
            (_, _) => Task.FromResult(true),
            onFindings: (_, f) => reported = f);

        await monitor.PollOnceAsync(Ct); // İlk yoklama (boş)
        current.Add(badDrive);
        await monitor.PollOnceAsync(Ct); // Yeni sürücü takıldı

        reported.ShouldNotBeNull();
        reported.ShouldContain(f => f.Kind == UsbFindingKind.Autorun);
    }
}