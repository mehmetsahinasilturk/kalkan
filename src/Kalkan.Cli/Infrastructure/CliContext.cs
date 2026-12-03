namespace Kalkan.Cli.Infrastructure;

/// <summary>
/// Komutların dış dünyaya erişimi. Konsol yerine enjekte edilen yazıcılar sayesinde
/// CLI testlerde süreç başlatmadan, aynı süreç içinde çalıştırılabilir.
/// </summary>
internal sealed class CliContext
{
    /// <summary>Standart çıktı.</summary>
    public required TextWriter Out { get; init; }

    /// <summary>Hata çıktısı.</summary>
    public required TextWriter Error { get; init; }

    /// <summary>Veri klasörleri.</summary>
    public required AppPaths Paths { get; init; }

    /// <summary>Canlı ilerleme satırı ve renkler kullanılsın mı (çıktı bir dosyaya yönlendirilmemişse).</summary>
    public bool IsInteractive { get; init; }

    /// <summary>Gerçek konsola bağlı varsayılan bağlam.</summary>
    public static CliContext CreateDefault() => new()
    {
        Out = Console.Out,
        Error = Console.Error,
        Paths = AppPaths.FromEnvironment(),
        IsInteractive = !Console.IsOutputRedirected,
    };
}
