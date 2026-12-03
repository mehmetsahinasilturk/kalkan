namespace Kalkan.Storage.Quarantine;

/// <summary>
/// Karantinaya otomatik alınmaması gereken yollar.
/// </summary>
/// <remarks>
/// <para>
/// Windows klasöründeki bir dosyayı yanlış pozitif yüzünden taşımak sistemi açılmaz hale getirebilir.
/// Bu yüzden <c>%WINDIR%</c> altındaki dosyalar yalnızca kullanıcı açıkça istediğinde (<c>--force</c>)
/// karantinaya alınır. Microsoft imzalı dosyaların ayrıca korunması 4. Aşamadaki güven katmanıyla
/// (Authenticode doğrulaması) eklenecek.
/// </para>
/// <para>Kalkan'ın kendi veri klasörü (kasa, veritabanı) da korunur.</para>
/// </remarks>
public sealed class ProtectedPaths
{
    private readonly string[] _roots;

    /// <summary>Korumalı kökleri oluşturur.</summary>
    /// <param name="additionalRoots">Ek kökler.</param>
    /// <param name="includeWindowsDirectory">Windows klasörünü (<c>%WINDIR%</c>) ekle.</param>
    public ProtectedPaths(IEnumerable<string>? additionalRoots = null, bool includeWindowsDirectory = true)
    {
        var roots = new List<string>();
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (includeWindowsDirectory && !string.IsNullOrEmpty(windows))
        {
            roots.Add(windows);
        }

        if (additionalRoots is not null)
        {
            roots.AddRange(additionalRoots);
        }

        _roots = [.. roots.Select(Normalize).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Korumalı kök klasörler (sonunda ayraç ile).</summary>
    public IReadOnlyList<string> Roots => _roots;

    /// <summary>Yol korumalı bir kökün altındaysa <c>true</c>.</summary>
    public bool IsProtected(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        string full = Path.GetFullPath(path);
        return _roots.Any(root => full.StartsWith(root, StringComparison.OrdinalIgnoreCase));
    }

    private static string Normalize(string root)
        => Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
}
