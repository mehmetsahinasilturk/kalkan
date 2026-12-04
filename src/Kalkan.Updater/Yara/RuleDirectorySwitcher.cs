namespace Kalkan.Updater.Yara;

/// <summary>
/// Yönetilen kural klasörünü güvenli biçimde değiştirir ve geri alır.
/// </summary>
/// <remarks>
/// Düzen: <c>etkin</c> (taramada kullanılan), <c>etkin.previous</c> (bir önceki sürüm), <c>.staging-*</c> (doğrulanmakta).
/// Değiştirme sırası: eski yedeği sil → etkin klasörü yedeğe taşı → hazırlık klasörünü etkin yap.
/// Klasör taşıma aynı birimde yeniden adlandırmadır; yarıda kalırsa en kötü durumda etkin klasör yoktur ve
/// YARA yalnızca yerleşik/kullanıcı kurallarıyla çalışır. <see cref="Rollback"/> yedeği geri getirir.
/// </remarks>
public sealed class RuleDirectorySwitcher
{
    /// <summary>Etkin sürüm etiketinin yazıldığı dosya.</summary>
    public const string VersionFileName = ".version";

    /// <summary>Bir değiştirici oluşturur.</summary>
    /// <param name="activeDirectory">Taramada kullanılan klasör.</param>
    public RuleDirectorySwitcher(string activeDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(activeDirectory);
        ActiveDirectory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(activeDirectory));
        PreviousDirectory = ActiveDirectory + ".previous";
    }

    /// <summary>Etkin klasör.</summary>
    public string ActiveDirectory { get; }

    /// <summary>Bir önceki sürümün klasörü.</summary>
    public string PreviousDirectory { get; }

    /// <summary>Etkin sürüm etiketi (yoksa <c>null</c>).</summary>
    public string? ActiveVersion => ReadVersion(ActiveDirectory);

    /// <summary>Yedekteki sürüm etiketi (yoksa <c>null</c>).</summary>
    public string? PreviousVersion => ReadVersion(PreviousDirectory);

    /// <summary>Etkin klasörün yanında yeni, boş bir hazırlık klasörü oluşturur.</summary>
    public string CreateStagingDirectory()
    {
        string parent = Path.GetDirectoryName(ActiveDirectory)!;
        Directory.CreateDirectory(parent);
        string staging = Path.Combine(parent, $".staging-{Guid.NewGuid():N}");
        Directory.CreateDirectory(staging);
        return staging;
    }

    /// <summary>Doğrulanmış hazırlık klasörünü etkinleştirir; mevcut etkin klasör yedeğe alınır.</summary>
    public void Activate(string stagingDirectory, string version)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stagingDirectory);
        File.WriteAllText(Path.Combine(stagingDirectory, VersionFileName), version);

        if (Directory.Exists(ActiveDirectory))
        {
            if (Directory.Exists(PreviousDirectory))
            {
                Directory.Delete(PreviousDirectory, recursive: true);
            }

            Directory.Move(ActiveDirectory, PreviousDirectory);
        }

        Directory.Move(stagingDirectory, ActiveDirectory);
    }

    /// <summary>Bir önceki sürüme döner (etkin ve yedek yer değiştirir).</summary>
    /// <returns>Geri dönülen sürüm etiketi.</returns>
    /// <exception cref="UpdateException">Yedek yoksa.</exception>
    public string Rollback()
    {
        if (!Directory.Exists(PreviousDirectory))
        {
            throw new UpdateException("Geri dönülecek önceki sürüm yok.");
        }

        string version = PreviousVersion ?? "bilinmiyor";
        string swap = ActiveDirectory + ".swap";
        if (Directory.Exists(swap))
        {
            Directory.Delete(swap, recursive: true);
        }

        if (Directory.Exists(ActiveDirectory))
        {
            Directory.Move(ActiveDirectory, swap);
        }

        Directory.Move(PreviousDirectory, ActiveDirectory);
        if (Directory.Exists(swap))
        {
            Directory.Move(swap, PreviousDirectory);
        }

        return version;
    }

    /// <summary>Yarım kalmış hazırlık klasörlerini temizler.</summary>
    public void CleanupStaging()
    {
        string parent = Path.GetDirectoryName(ActiveDirectory)!;
        if (!Directory.Exists(parent))
        {
            return;
        }

        foreach (string staging in Directory.EnumerateDirectories(parent, ".staging-*"))
        {
            try
            {
                Directory.Delete(staging, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Bir sonraki çalışmada yeniden denenir.
            }
        }
    }

    private static string? ReadVersion(string directory)
    {
        string file = Path.Combine(directory, VersionFileName);
        return File.Exists(file) ? File.ReadAllText(file).Trim() : null;
    }
}
