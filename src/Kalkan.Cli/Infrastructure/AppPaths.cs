namespace Kalkan.Cli.Infrastructure;

/// <summary>
/// Kalkan'ın veri klasörleri.
/// </summary>
/// <remarks>
/// Servis olmadığı sürece veriler kullanıcıya özel <c>%LOCALAPPDATA%\Kalkan</c> altında tutulur.
/// 5. Aşamada (Windows Service) veritabanı ve karantina, ACL ile korunan <c>%ProgramData%\Kalkan</c>'a taşınacak.
/// <c>KALKAN_HOME</c> ortam değişkeni kökü değiştirir (testler ve taşınabilir kullanım için).
/// </remarks>
internal sealed class AppPaths
{
    /// <summary>Kök klasörü değiştiren ortam değişkeni.</summary>
    public const string HomeVariable = "KALKAN_HOME";

    public AppPaths(string root)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        Root = Path.GetFullPath(root);
        DatabasePath = Path.Combine(Root, Storage.KalkanDatabase.DefaultFileName);
        QuarantineDirectory = Path.Combine(Root, "quarantine");
        YaraRulesDirectory = Path.Combine(Root, "rules", "yara");
        LogsDirectory = Path.Combine(Root, "logs");
    }

    /// <summary>Veri kök klasörü.</summary>
    public string Root { get; }

    /// <summary>SQLite veritabanı (hash imzaları, tarama geçmişi, karantina dizini).</summary>
    public string DatabasePath { get; }

    /// <summary>Şifreli karantina kasası.</summary>
    public string QuarantineDirectory { get; }

    /// <summary>Kullanıcı/güncelleyici YARA kuralları (<c>*.yar</c>, <c>*.yara</c>).</summary>
    public string YaraRulesDirectory { get; }

    /// <summary>Günlük dosyalarının klasörü.</summary>
    public string LogsDirectory { get; }

    /// <summary>Ortam değişkenine veya varsayılan konuma göre yolları oluşturur.</summary>
    public static AppPaths FromEnvironment()
    {
        string? overrideRoot = Environment.GetEnvironmentVariable(HomeVariable);
        string root = string.IsNullOrWhiteSpace(overrideRoot)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Kalkan")
            : overrideRoot;
        return new AppPaths(root);
    }
}
