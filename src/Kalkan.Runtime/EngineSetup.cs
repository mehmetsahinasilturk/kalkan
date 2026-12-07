using Kalkan.Core.Engines;
using Kalkan.Engines.ClamAV;
using Kalkan.Engines.Hash;
using Kalkan.Engines.Heuristics;
using Kalkan.Engines.Yara;
using Kalkan.Storage;
using Kalkan.Storage.Signatures;

namespace Kalkan.Runtime;

/// <summary>Hangi motorların hangi ayarlarla kurulacağı.</summary>
/// <param name="UseClamAv">ClamAV motoru denensin mi.</param>
/// <param name="UseYara">YARA motoru denensin mi.</param>
/// <param name="ClamdEndpoint">clamd adresi; <c>null</c> ise <c>KALKAN_CLAMD</c> veya varsayılan 127.0.0.1:3310.</param>
/// <param name="ExtraHashLists">Yalnızca bu tarama için yüklenecek hash listeleri.</param>
/// <param name="ExtraRuleFiles">Yalnızca bu tarama için yüklenecek YARA kural dosyaları.</param>
/// <param name="UseHeuristics">PE sezgisel motoru kullanılsın mı.</param>
/// <param name="AllowDeferredClamAv">ClamAV başlatmada erişilemezse devre dışı bırakmak yerine arka planda yeniden bağlanmayı etkinleştirir.</param>
internal sealed record EngineSelection(
    bool UseClamAv = true,
    bool UseYara = true,
    string? ClamdEndpoint = null,
    IReadOnlyList<string>? ExtraHashLists = null,
    IReadOnlyList<string>? ExtraRuleFiles = null,
    bool UseHeuristics = true,
    bool AllowDeferredClamAv = false);

/// <summary>
/// CLI'nin kullandığı motorları kurar ve ömürlerini yönetir.
/// </summary>
/// <remarks>
/// Hash motoru her zaman vardır: yerleşik imzalar → SQLite imzaları → komut satırı listeleri (ilk eşleşme kazanır).
/// ClamAV ve YARA isteğe bağlıdır; ulaşılamazlarsa orkestratör onları devre dışı bırakır ve tarama sürer.
/// </remarks>
internal sealed class EngineSetup : IDisposable
{
    /// <summary>clamd adresini veren ortam değişkeni.</summary>
    public const string ClamdVariable = "KALKAN_CLAMD";

    private readonly SqliteHashDatabase _sqliteHashes;

    private EngineSetup(
        IReadOnlyList<IScanEngine> engines,
        SqliteHashDatabase sqliteHashes,
        int hashSignatureCount,
        ClamAvEngine? clamAv,
        YaraEngine? yara,
        IReadOnlyList<string> warnings)
    {
        Engines = engines;
        _sqliteHashes = sqliteHashes;
        HashSignatureCount = hashSignatureCount;
        ClamAv = clamAv;
        Yara = yara;
        Warnings = warnings;
    }

    /// <summary>Kurulan motorlar (henüz başlatılmamış).</summary>
    public IReadOnlyList<IScanEngine> Engines { get; }

    /// <summary>Toplam hash imzası sayısı.</summary>
    public int HashSignatureCount { get; }

    /// <summary>ClamAV motoru (seçildiyse).</summary>
    public ClamAvEngine? ClamAv { get; }

    /// <summary>YARA motoru (seçildiyse).</summary>
    public YaraEngine? Yara { get; }

    /// <summary>Kurulum sırasında oluşan, taramayı durdurmayan sorunlar (okunamayan liste vb.).</summary>
    public IReadOnlyList<string> Warnings { get; }

    /// <summary>Motorları kurar.</summary>
    /// <exception cref="ArgumentException">clamd adresi geçersiz veya loopback değilse.</exception>
    public static EngineSetup Create(AppPaths paths, Func<string, string?> getEnvironmentVariable, KalkanDatabase database, EngineSelection selection)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(getEnvironmentVariable);
        ArgumentNullException.ThrowIfNull(database);
        ArgumentNullException.ThrowIfNull(selection);

        var warnings = new List<string>();

        // ClamAV ayarı önce doğrulanır: hatalı adres başka kaynak açılmadan reddedilsin.
        ClamAvEngine? clamAv = null;
        if (selection.UseClamAv)
        {
            string? endpoint = selection.ClamdEndpoint ?? getEnvironmentVariable(ClamdVariable);
            ClamdOptions options = string.IsNullOrWhiteSpace(endpoint) ? new ClamdOptions() : ClamdOptions.Parse(endpoint);
            clamAv = new ClamAvEngine(new ClamdClient(options), selection.AllowDeferredClamAv);
        }

        // Hash: yerleşik → kalıcı (SQLite) → bu taramaya özel listeler.
        var sqliteHashes = new SqliteHashDatabase(database);
        var hashSources = new List<IHashDatabase> { new HashDatabaseBuilder().AddBuiltIns().Build(), sqliteHashes };
        if (selection.ExtraHashLists is { Count: > 0 } lists)
        {
            var extra = new HashDatabaseBuilder();
            foreach (string list in lists)
            {
                try
                {
                    HashImportResult result = extra.ImportLines(File.ReadLines(list), "cli:" + Path.GetFileName(list));
                    if (result.Invalid > 0)
                    {
                        warnings.Add($"{list} içinde {result.Invalid} geçersiz satır atlandı (ilk: {result.InvalidSamples[0]}).");
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    warnings.Add($"Hash listesi okunamadı: {list}: {ex.Message}");
                }
            }

            hashSources.Add(extra.Build());
        }

        var hashDatabase = new CompositeHashDatabase(hashSources);
        var engines = new List<IScanEngine> { new HashEngine(hashDatabase) };
        if (selection.UseHeuristics)
        {
            engines.Add(new HeuristicEngine());
        }

        if (clamAv is not null)
        {
            engines.Add(clamAv);
        }

        YaraEngine? yara = null;
        if (selection.UseYara)
        {
            yara = new YaraEngine(LoadYaraSources(paths, selection.ExtraRuleFiles ?? [], warnings));
            engines.Add(yara);
        }

        return new EngineSetup(engines, sqliteHashes, hashDatabase.Count, clamAv, yara, warnings);
    }

    /// <summary>Raporlarda gösterilecek motor açıklamaları (ör. "YARA (12 kural)").</summary>
    public IReadOnlyList<string> Describe(IEnumerable<IScanEngine> activeEngines)
        => [.. activeEngines.Select(engine => engine switch
        {
            HashEngine => $"Hash ({Number(HashSignatureCount)} imza)",
            HeuristicEngine => "Sezgisel (PE)",
            ClamAvEngine c when c.State == EngineHealthState.Healthy => $"ClamAV ({c.Version ?? "?"})",
            ClamAvEngine => "ClamAV (bağlantı bekleniyor)",
            YaraEngine y => $"YARA ({Number(y.RuleCount)} kural)",
            _ => engine.Name,
        })];

    private static string Number(long value) => value.ToString("N0", System.Globalization.CultureInfo.GetCultureInfo("tr-TR"));

    /// <inheritdoc/>
    public void Dispose()
    {
        Yara?.Dispose();
        _sqliteHashes.Dispose();
    }

    private static List<YaraRuleSource> LoadYaraSources(AppPaths paths, IReadOnlyList<string> extraFiles, List<string> warnings)
    {
        var sources = new List<YaraRuleSource>(BuiltInYaraRules.All);

        // Sıra: yerleşik → güncelleyicinin yönettiği (YARA Forge) → kullanıcının kendi kuralları → bu taramaya özel.
        foreach (string file in RuleFiles(paths.ManagedYaraDirectory).Concat(RuleFiles(paths.YaraRulesDirectory)).Concat(extraFiles))
        {
            try
            {
                sources.Add(YaraRuleSource.FromFile(file));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                warnings.Add($"YARA kural dosyası okunamadı: {file}: {ex.Message}");
            }
        }

        return sources;
    }

    private static IEnumerable<string> RuleFiles(string directory)
        => Directory.Exists(directory)
            ? Directory.EnumerateFiles(directory, "*.*")
                .Where(f => f.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".yara", StringComparison.OrdinalIgnoreCase))
                .Order(StringComparer.OrdinalIgnoreCase)
            : [];
}
