using Kalkan.Runtime;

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

    /// <summary>Kullanıcı girdisi (onay soruları için).</summary>
    public TextReader In { get; init; } = TextReader.Null;

    /// <summary>Veri klasörleri.</summary>
    public required AppPaths Paths { get; init; }

    /// <summary>Canlı ilerleme satırı ve renkler kullanılsın mı (çıktı bir dosyaya yönlendirilmemişse).</summary>
    public bool IsInteractive { get; init; }

    /// <summary>Kullanıcıya onay sorulabilir mi (girdi bir dosyadan/borudan gelmiyorsa).</summary>
    public bool CanPrompt { get; init; }

    /// <summary>Ortam değişkenlerini okur (testlerde değiştirilebilir).</summary>
    public Func<string, string?> GetEnvironmentVariable { get; init; } = Environment.GetEnvironmentVariable;

    /// <summary>Güncelleyicinin HTTP işleyicisi; <c>null</c> ise gerçek ağ (testlerde sahte sunucu verilir).</summary>
    public HttpMessageHandler? UpdateHttpHandler { get; init; }

    /// <summary>Dış süreç çalıştırıcı (freshclam); <c>null</c> ise gerçek süreç.</summary>
    public Updater.ClamAV.IProcessRunner? ProcessRunner { get; init; }

    /// <summary>Servis boru adı (testlerde değiştirilir).</summary>
    public string ServicePipeName { get; init; } = Runtime.Ipc.ServiceClient.DefaultPipeName;

    /// <summary>Gerçek konsola bağlı varsayılan bağlam.</summary>
    public static CliContext CreateDefault() => new()
    {
        Out = Console.Out,
        Error = Console.Error,
        In = Console.In,
        Paths = AppPaths.FromEnvironment(),
        IsInteractive = !Console.IsOutputRedirected,
        CanPrompt = !Console.IsInputRedirected,
    };

    /// <summary>
    /// Kullanıcıdan geri alınamaz bir işlem için açık onay ister. Yalnızca "evet" (veya "yes") kabul edilir.
    /// </summary>
    /// <returns>Onay verildiyse <c>true</c>. Soru sorulamıyorsa <c>false</c>.</returns>
    public async Task<bool> ConfirmAsync(string question)
    {
        if (!CanPrompt)
        {
            return false;
        }

        await Out.WriteAsync($"{question} Onaylamak için 'evet' yazın: ");
        await Out.FlushAsync();
        string? answer = await In.ReadLineAsync();
        return answer?.Trim().ToLowerInvariant() is "evet" or "yes";
    }
}
