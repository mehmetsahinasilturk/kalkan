namespace Kalkan.Cli.Infrastructure;

/// <summary>
/// Kalkan'ın veri klasörleri.
/// </summary>
/// <remarks>
/// 1. Aşamada servis olmadığı için veriler kullanıcıya özel <c>%LOCALAPPDATA%\Kalkan</c> altında tutulur.
/// 5. Aşamada (Windows Service) imzalar ve karantina, ACL ile korunan <c>%ProgramData%\Kalkan</c>'a taşınacak.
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
        SignaturesDirectory = Path.Combine(Root, "signatures");
        LogsDirectory = Path.Combine(Root, "logs");
    }

    /// <summary>Veri kök klasörü.</summary>
    public string Root { get; }

    /// <summary>Kullanıcı hash listelerinin (*.txt) bulunduğu klasör.</summary>
    public string SignaturesDirectory { get; }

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
