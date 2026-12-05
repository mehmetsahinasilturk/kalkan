using Microsoft.Win32;

namespace Kalkan.UI.Services;

/// <summary>
/// Kullanıcı düzeyinde (HKCU, yönetici gerektirmez) sağ tık menüsü ve oturum açılışı kayıtları.
/// Kök anahtar yolları, testlerin gerçek kayıtlara dokunmaması için değiştirilebilir.
/// </summary>
internal sealed class RegistryIntegration(
    string classesPath = RegistryIntegration.DefaultClassesPath,
    string runPath = RegistryIntegration.DefaultRunPath)
{
    /// <summary>Varsayılan sınıf kaydı kökü.</summary>
    public const string DefaultClassesPath = @"Software\Classes";

    /// <summary>Varsayılan oturum açılışı anahtarı.</summary>
    public const string DefaultRunPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    /// <summary>Menü ve açılış kaydında kullanılan ad.</summary>
    public const string EntryName = "Kalkan";

    private static readonly string[] ShellTargets = [@"*", "Directory"];

    /// <summary>"Kalkan ile tara" menüsünü dosyalar ve klasörler için kaydeder.</summary>
    public void RegisterShell(string executablePath)
    {
        ValidateExecutable(executablePath);
        foreach (string target in ShellTargets)
        {
            using RegistryKey key = Registry.CurrentUser.CreateSubKey($@"{classesPath}\{target}\shell\{EntryName}", writable: true);
            key.SetValue(null, "Kalkan ile tara");
            key.SetValue("Icon", $"\"{executablePath}\"");
            using RegistryKey command = key.CreateSubKey("command", writable: true);
            command.SetValue(null, $"\"{executablePath}\" --scan \"%1\"");
        }
    }

    /// <summary>Sağ tık menüsü kayıtlarını kaldırır.</summary>
    public void UnregisterShell()
    {
        foreach (string target in ShellTargets)
        {
            Registry.CurrentUser.DeleteSubKeyTree($@"{classesPath}\{target}\shell\{EntryName}", throwOnMissingSubKey: false);
        }
    }

    /// <summary>Sağ tık menüsü her iki hedef için de kayıtlı mı.</summary>
    public bool IsShellRegistered()
        => ShellTargets.All(target =>
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey($@"{classesPath}\{target}\shell\{EntryName}\command");
            return key?.GetValue(null) is string;
        });

    /// <summary>Kayıtlı sağ tık komutunu döndürür (yoksa <c>null</c>).</summary>
    public string? GetShellCommand()
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey($@"{classesPath}\*\shell\{EntryName}\command");
        return key?.GetValue(null) as string;
    }

    /// <summary>Oturum açılışında tepside başlatmayı açar.</summary>
    public void EnableAutostart(string executablePath)
    {
        ValidateExecutable(executablePath);
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(runPath, writable: true);
        key.SetValue(EntryName, $"\"{executablePath}\" --tray");
    }

    /// <summary>Oturum açılışında başlatmayı kapatır.</summary>
    public void DisableAutostart()
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(runPath, writable: true);
        key?.DeleteValue(EntryName, throwOnMissingValue: false);
    }

    /// <summary>Oturum açılışında başlatma açık mı.</summary>
    public bool IsAutostartEnabled()
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(runPath);
        return key?.GetValue(EntryName) is string;
    }

    private static void ValidateExecutable(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        if (executablePath.Contains('"', StringComparison.Ordinal) || !Path.IsPathFullyQualified(executablePath))
        {
            throw new ArgumentException("Yürütülebilir dosya yolu tam ve tırnaksız olmalıdır.", nameof(executablePath));
        }
    }
}
