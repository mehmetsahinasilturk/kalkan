namespace Kalkan.Core.IO;

/// <summary>
/// Taramadan hariç tutulacak klasör/dosya yolları ve uzantılar.
/// </summary>
/// <remarks>
/// Tarama başlamadan önce doldurulur, tarama sırasında yalnızca okunur (eşzamanlı okuma güvenlidir).
/// Yol eşleşmesi büyük/küçük harf duyarsızdır ve klasör sınırına saygı duyar:
/// <c>C:\Oyun</c> istisnası <c>C:\Oyunlar\a.exe</c> dosyasını hariç tutmaz.
/// </remarks>
public sealed class ExclusionList
{
    private readonly List<string> _paths = [];
    private readonly HashSet<string> _extensions = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Hariç tutulan tam yollar (normalize edilmiş).</summary>
    public IReadOnlyList<string> Paths => _paths;

    /// <summary>Hariç tutulan uzantılar (".log" biçiminde).</summary>
    public IReadOnlyCollection<string> Extensions => _extensions;

    /// <summary>Bir klasör veya dosya yolunu istisnalara ekler.</summary>
    public void AddPath(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string normalized = Normalize(path);
        if (!_paths.Contains(normalized, StringComparer.OrdinalIgnoreCase))
        {
            _paths.Add(normalized);
        }
    }

    /// <summary>Bir uzantıyı istisnalara ekler ("log", ".log" ve "*.log" kabul edilir).</summary>
    public void AddExtension(string extension)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(extension);
        string ext = extension.Trim().TrimStart('*');
        if (!ext.StartsWith('.'))
        {
            ext = "." + ext;
        }

        if (ext.Length < 2 || ext.AsSpan(1).IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || ext.Contains('*', StringComparison.Ordinal))
        {
            throw new ArgumentException($"Geçersiz uzantı: '{extension}'.", nameof(extension));
        }

        _extensions.Add(ext);
    }

    /// <summary>Tam yolun bir yol istisnası veya uzantı istisnası kapsamında olup olmadığını döndürür.</summary>
    public bool IsExcluded(string fullPath) => IsExtensionExcluded(fullPath) || IsPathExcluded(fullPath);

    /// <summary>Tam yolun (kendisi veya üst klasörlerinden biri) yol istisnası kapsamında olup olmadığını döndürür.</summary>
    public bool IsPathExcluded(string fullPath)
    {
        ArgumentNullException.ThrowIfNull(fullPath);
        foreach (string excluded in _paths)
        {
            if (!fullPath.StartsWith(excluded, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            // Tam eşleşme, kök sürücü ("C:\") veya klasör sınırında devam eden yol.
            if (fullPath.Length == excluded.Length
                || Path.EndsInDirectorySeparator(excluded)
                || IsDirectorySeparator(fullPath[excluded.Length]))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Dosyanın uzantısının hariç tutulup tutulmadığını döndürür.</summary>
    public bool IsExtensionExcluded(string path)
        => _extensions.Count > 0 && _extensions.Contains(Path.GetExtension(path));

    private static string Normalize(string path)
        => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path.Trim().Trim('"')));

    private static bool IsDirectorySeparator(char c)
        => c == Path.DirectorySeparatorChar || c == Path.AltDirectorySeparatorChar;
}
