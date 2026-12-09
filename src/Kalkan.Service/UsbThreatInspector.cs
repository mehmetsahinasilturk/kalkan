using System.Text;

namespace Kalkan.Service;

/// <summary>Çıkarılabilir sürücüde tespit edilen tehdit türü.</summary>
internal enum UsbFindingKind
{
    Autorun,
    MaliciousLnk,
    HiddenExecutable,
    FolderImpersonation,
}

/// <summary>Çıkarılabilir sürücü tarama bulgusu.</summary>
internal sealed record UsbFinding(string Path, UsbFindingKind Kind, string Reason);

/// <summary>
/// Çıkarılabilir (USB) sürücülerde autorun.inf, zararlı .lnk kısayolu, gizli çalıştırılabilir
/// ve gizli klasör taklidi (USB solucanı) örüntülerini bellek ve derinlik sınırlarıyla denetler.
/// </summary>
internal static class UsbThreatInspector
{
    private const int MaxInspectBytes = 64 * 1024;
    private const int DefaultMaxFiles = 2000;

    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".ps1", ".hta", ".pif",
    };

    private static readonly string[] SuspiciousLnkTokens =
    [
        "cmd.exe", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    ];

    /// <summary>Sürücü kökünü ve 1. seviye klasörleri tarayarak USB tehdit bulgularını döndürür.</summary>
    public static IReadOnlyList<UsbFinding> InspectDrive(string rootPath, int maxFiles = DefaultMaxFiles)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
        if (!Directory.Exists(rootPath))
        {
            return [];
        }

        var findings = new List<UsbFinding>();
        var hiddenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            foreach (string dir in Directory.EnumerateDirectories(rootPath))
            {
                try
                {
                    FileAttributes attrs = File.GetAttributes(dir);
                    if (attrs.HasFlag(FileAttributes.ReparsePoint))
                    {
                        continue;
                    }

                    if (attrs.HasFlag(FileAttributes.Hidden))
                    {
                        string name = Path.GetFileName(dir);
                        if (!string.IsNullOrWhiteSpace(name)
                            && !string.Equals(name, "System Volume Information", StringComparison.OrdinalIgnoreCase)
                            && !string.Equals(name, "$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase))
                        {
                            hiddenDirs.Add(name);
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Erişilemeyen klasör atlanır.
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return findings;
        }

        int inspected = 0;
        InspectDirectory(rootPath, isRoot: true, hiddenDirs, findings, ref inspected, maxFiles);

        try
        {
            foreach (string subDir in Directory.EnumerateDirectories(rootPath))
            {
                if (inspected >= maxFiles)
                {
                    break;
                }

                try
                {
                    if (File.GetAttributes(subDir).HasFlag(FileAttributes.ReparsePoint))
                    {
                        continue;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                InspectDirectory(subDir, isRoot: false, hiddenDirs, findings, ref inspected, maxFiles);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Alt klasör listelenemedi.
        }

        return findings;
    }

    private static void InspectDirectory(
        string dirPath,
        bool isRoot,
        HashSet<string> hiddenRootDirs,
        List<UsbFinding> findings,
        ref int inspected,
        int maxFiles)
    {
        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(dirPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        foreach (string file in files)
        {
            if (++inspected > maxFiles)
            {
                break;
            }

            FileAttributes attrs;
            try
            {
                attrs = File.GetAttributes(file);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            if (attrs.HasFlag(FileAttributes.ReparsePoint))
            {
                continue;
            }

            string fileName = Path.GetFileName(file);
            string ext = Path.GetExtension(fileName);
            string baseName = Path.GetFileNameWithoutExtension(fileName);

            if (isRoot && string.Equals(fileName, "autorun.inf", StringComparison.OrdinalIgnoreCase))
            {
                InspectAutorun(file, findings);
                continue;
            }

            if (isRoot && hiddenRootDirs.Contains(baseName)
                && (string.Equals(ext, ".lnk", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase)))
            {
                findings.Add(new UsbFinding(
                    file,
                    UsbFindingKind.FolderImpersonation,
                    $"Gizli '{baseName}' klasörünü taklit eden '{fileName}' dosyası (USB kısayol solucanı örüntüsü)."));
            }

            if (string.Equals(ext, ".lnk", StringComparison.OrdinalIgnoreCase))
            {
                InspectLnk(file, findings);
                continue;
            }

            if (isRoot && ExecutableExtensions.Contains(ext)
                && (attrs.HasFlag(FileAttributes.Hidden) || attrs.HasFlag(FileAttributes.System)))
            {
                findings.Add(new UsbFinding(
                    file,
                    UsbFindingKind.HiddenExecutable,
                    $"USB kökünde gizli/sistem çalıştırılabilir dosya: '{fileName}'."));
            }
        }
    }

    private static void InspectAutorun(string path, List<UsbFinding> findings)
    {
        byte[] bytes = ReadBounded(path, MaxInspectBytes);
        if (bytes.Length == 0)
        {
            return;
        }

        string text = Encoding.UTF8.GetString(bytes);
        foreach (string rawLine in text.Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith(';') || line.StartsWith('['))
            {
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = line[..eq].Trim();
            string value = line[(eq + 1)..].Trim();
            if (value.Length == 0)
            {
                continue;
            }

            bool isExecDirective = string.Equals(key, "open", StringComparison.OrdinalIgnoreCase)
                || string.Equals(key, "shellexecute", StringComparison.OrdinalIgnoreCase)
                || (key.StartsWith("shell\\", StringComparison.OrdinalIgnoreCase)
                    && key.EndsWith("\\command", StringComparison.OrdinalIgnoreCase));

            if (isExecDirective)
            {
                findings.Add(new UsbFinding(
                    path,
                    UsbFindingKind.Autorun,
                    $"autorun.inf içinde otomatik yürütme yönergesi ({key}={value})."));
                return;
            }
        }
    }

    private static void InspectLnk(string path, List<UsbFinding> findings)
    {
        byte[] bytes = ReadBounded(path, MaxInspectBytes);
        if (bytes.Length == 0)
        {
            return;
        }

        string ascii = Encoding.Latin1.GetString(bytes);
        string utf16 = Encoding.Unicode.GetString(bytes);

        foreach (string token in SuspiciousLnkTokens)
        {
            if (ascii.Contains(token, StringComparison.OrdinalIgnoreCase)
                || utf16.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new UsbFinding(
                    path,
                    UsbFindingKind.MaliciousLnk,
                    $"USB kısayolu (.lnk) şüpheli kabuk/sistem aracı çağırıyor: '{token}'."));
                return;
            }
        }
    }

    private static byte[] ReadBounded(string path, int maxBytes)
    {
        try
        {
            using FileStream fs = File.OpenRead(path);
            int length = (int)Math.Min(fs.Length, maxBytes);
            if (length <= 0)
            {
                return [];
            }

            byte[] buffer = new byte[length];
            int read = fs.Read(buffer, 0, length);
            return read == length ? buffer : buffer[..read];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }
}