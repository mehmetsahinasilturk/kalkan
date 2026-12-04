using Kalkan.Engines.ClamAV;
using Kalkan.Storage.Updates;

namespace Kalkan.Updater.ClamAV;

/// <summary>
/// ClamAV'ın resmi imzalarını <c>freshclam</c> ile günceller (ADR 0003).
/// </summary>
/// <remarks>
/// <para><b>Bütünlük:</b> freshclam her <c>.cvd</c>/<c>.cdiff</c> dosyasının ClamAV'ın RSA imzasını doğrular;
/// doğrulanamayan veritabanını kurmaz ve öncekini korur. Kalkan bu mekanizmayı yeniden yazmaz, freshclam'i
/// ayrı süreç olarak çalıştırır (lisans ve güvenlik açısından ClamAV'ın kendi aracı).</para>
/// <para><b>Sıklık:</b> Cisco'nun CDN'i sık istek yapan IP'leri geçici olarak engeller. Bu yüzden en kısa aralık
/// 1 saattir ve <c>--force</c> bu kaynakta geçerli değildir.</para>
/// <para><b>Veritabanı yeri:</b> Kalkan'ın kendi klasörü (<c>%LOCALAPPDATA%\Kalkan\clamav\db</c>). clamd bu klasörle
/// başlatılmalıdır (<c>DatabaseDirectory</c>). Güncellemeden sonra çalışan clamd'ye <c>RELOAD</c> gönderilir.</para>
/// </remarks>
public sealed class FreshclamSource : IUpdateSource
{
    /// <summary>Durum tablosundaki kaynak adı.</summary>
    public const string SourceName = "clamav";

    /// <summary>freshclam yolunu veren ortam değişkeni.</summary>
    public const string FreshclamVariable = "KALKAN_FRESHCLAM";

    private static readonly TimeSpan s_timeout = TimeSpan.FromMinutes(30);
    private readonly string? _freshclamPath;
    private readonly string _databaseDirectory;
    private readonly IProcessRunner _runner;
    private readonly ClamdClient? _clamd;

    /// <summary>Bir kaynak oluşturur.</summary>
    /// <param name="freshclamPath">freshclam.exe; <c>null</c> ise kaynak "yapılandırılmamış" olarak atlanır.</param>
    /// <param name="databaseDirectory">İmza veritabanı klasörü.</param>
    /// <param name="runner">Süreç çalıştırıcı.</param>
    /// <param name="clamd">Güncellemeden sonra RELOAD gönderilecek clamd (isteğe bağlı).</param>
    public FreshclamSource(string? freshclamPath, string databaseDirectory, IProcessRunner runner, ClamdClient? clamd = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databaseDirectory);
        ArgumentNullException.ThrowIfNull(runner);
        _freshclamPath = freshclamPath;
        _databaseDirectory = Path.GetFullPath(databaseDirectory);
        _runner = runner;
        _clamd = clamd;
    }

    /// <inheritdoc/>
    public string Name => SourceName;

    /// <inheritdoc/>
    public TimeSpan MinimumInterval => TimeSpan.FromHours(1);

    /// <inheritdoc/>
    public bool AllowForce => false;

    /// <summary>Oluşturulan freshclam yapılandırma dosyası.</summary>
    public string ConfigPath => Path.Combine(Path.GetDirectoryName(_databaseDirectory)!, "freshclam.conf");

    /// <summary>freshclam.exe'yi bilinen yerlerde arar.</summary>
    /// <param name="getEnvironment">Ortam değişkeni okuyucu.</param>
    /// <param name="extraCandidates">Ek adaylar (ör. uygulamanın yanındaki clamav klasörü).</param>
    public static string? Locate(Func<string, string?> getEnvironment, IEnumerable<string>? extraCandidates = null)
    {
        ArgumentNullException.ThrowIfNull(getEnvironment);
        var candidates = new List<string>();
        if (getEnvironment(FreshclamVariable) is { Length: > 0 } fromEnvironment)
        {
            candidates.Add(fromEnvironment);
        }

        candidates.AddRange(extraCandidates ?? []);
        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ClamAV", "freshclam.exe"));
        return candidates.FirstOrDefault(File.Exists);
    }

    /// <inheritdoc/>
    public async Task<UpdateOutcome> UpdateAsync(UpdateState? previous, CancellationToken cancellationToken)
    {
        if (_freshclamPath is null || !File.Exists(_freshclamPath))
        {
            return new UpdateOutcome(
                UpdateStatus.Skipped,
                $"freshclam bulunamadı. ClamAV'ı kurun veya {FreshclamVariable} ile freshclam.exe yolunu verin.");
        }

        Directory.CreateDirectory(_databaseDirectory);
        await File.WriteAllTextAsync(ConfigPath, BuildConfig(_databaseDirectory), cancellationToken);

        // "Güncellendi mi" kararı freshclam'in metin çıktısına değil, veritabanı dosyalarının kendisine dayanır:
        // çıktı biçimi sürümden sürüme değişir, dosyalar değişmez.
        Dictionary<string, (long Length, DateTime Written)> before = Snapshot(_databaseDirectory);

        ProcessResult result = await _runner.RunAsync(_freshclamPath, [$"--config-file={ConfigPath}", "--stdout"], s_timeout, cancellationToken);
        if (result.TimedOut)
        {
            throw new UpdateException($"freshclam {s_timeout.TotalMinutes:0} dakikada bitmedi ve durduruldu.");
        }

        if (result.Output.Contains("cool-down", StringComparison.OrdinalIgnoreCase)
            || result.Output.Contains("error code 429", StringComparison.OrdinalIgnoreCase))
        {
            throw new UpdateException("ClamAV sunucusu sık istek nedeniyle bu IP'yi geçici olarak engelledi (cool-down); daha sonra tekrar deneyin.");
        }

        // freshclam: 0 = güncellendi veya güncel, 1 = güncel (eski sürümler). Diğer kodlar hata.
        if (result.ExitCode is not (0 or 1))
        {
            throw new UpdateException($"freshclam {result.ExitCode} koduyla başarısız oldu: {LastLines(result.Output, 3)}");
        }

        Dictionary<string, (long Length, DateTime Written)> after = Snapshot(_databaseDirectory);
        int databases = after.Count;
        if (databases == 0)
        {
            throw new UpdateException("freshclam başarılı göründü ama veritabanı klasöründe imza dosyası yok.");
        }

        bool updated = after.Any(file => !before.TryGetValue(file.Key, out var old) || old != file.Value);
        string version = ReadDailyVersion(_databaseDirectory) is { } daily ? $"daily {daily}" : previous?.Version ?? "?";
        string reload = updated ? await TryReloadAsync(cancellationToken) : string.Empty;

        return new UpdateOutcome(
            updated ? UpdateStatus.Updated : UpdateStatus.UpToDate,
            (updated ? $"İmzalar güncellendi ({version}). " : $"İmzalar güncel ({version}). ") + reload,
            version,
            databases);
    }

    /// <summary>freshclam yapılandırması. Yalnızca Kalkan'ın klasörü; varsayılan resmi ayna (HTTPS).</summary>
    internal static string BuildConfig(string databaseDirectory) => string.Join(
        Environment.NewLine,
        "# Kalkan tarafından oluşturuldu; her güncellemede yeniden yazılır.",
        $"DatabaseDirectory {databaseDirectory}",
        "DatabaseMirror database.clamav.net",
        "ScriptedUpdates yes",
        "Bytecode yes",
        "ConnectTimeout 30",
        "ReceiveTimeout 600",
        string.Empty);

    private static Dictionary<string, (long Length, DateTime Written)> Snapshot(string directory)
        => Directory.EnumerateFiles(directory)
            .Where(f => Path.GetExtension(f).ToLowerInvariant() is ".cvd" or ".cld" or ".cud")
            .Select(f => new FileInfo(f))
            .ToDictionary(f => f.Name, f => (f.Length, f.LastWriteTimeUtc), StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// daily veritabanının sürümünü dosya başlığından okur. CVD/CLD başlığı 512 baytlık ASCII metindir:
    /// <c>ClamAV-VDB:oluşturma zamanı:sürüm:imza sayısı:...</c>.
    /// </summary>
    internal static string? ReadDailyVersion(string directory)
    {
        foreach (string name in new[] { "daily.cld", "daily.cvd", "daily.cud" })
        {
            string path = Path.Combine(directory, name);
            if (!File.Exists(path))
            {
                continue;
            }

            byte[] header = new byte[512];
            int read;
            using (FileStream stream = File.OpenRead(path))
            {
                read = stream.ReadAtLeast(header, header.Length, throwOnEndOfStream: false);
            }

            string[] fields = System.Text.Encoding.ASCII.GetString(header, 0, read).Split(':');
            if (fields.Length > 2 && fields[0] == "ClamAV-VDB" && fields[2].All(char.IsAsciiDigit) && fields[2].Length > 0)
            {
                return fields[2];
            }
        }

        return null;
    }

    private async Task<string> TryReloadAsync(CancellationToken cancellationToken)
    {
        if (_clamd is null)
        {
            return string.Empty;
        }

        try
        {
            return await _clamd.ReloadAsync(cancellationToken)
                ? "clamd yeni imzaları yüklüyor."
                : "clamd RELOAD isteğine beklenmeyen yanıt verdi.";
        }
        catch (ClamdException)
        {
            return "clamd çalışmıyor; açıldığında yeni imzaları yükleyecek.";
        }
    }

    private static string LastLines(string output, int count)
        => string.Join(" | ", output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeLast(count));
}
