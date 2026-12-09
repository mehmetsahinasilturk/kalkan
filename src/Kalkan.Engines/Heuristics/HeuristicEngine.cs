using Kalkan.Core.Engines;
using Kalkan.Core.Scanning;

namespace Kalkan.Engines.Heuristics;

/// <summary>Sezgisel motor ayarları.</summary>
public sealed record HeuristicOptions
{
    /// <summary>Bu boyuttan büyük PE dosyaları analiz edilmez (dosya belleğe alınır).</summary>
    public long MaxFileBytes { get; init; } = 32L * 1024 * 1024;

    /// <summary>Kod bölümü için "yüksek entropi" sınırı (bit/bayt).</summary>
    public double HighEntropyThreshold { get; init; } = 7.2;
}

/// <summary>Bir sezgisel kuralın katkısı.</summary>
/// <param name="Score">Puan.</param>
/// <param name="Reason">Kullanıcıya gösterilen gerekçe.</param>
public sealed record HeuristicHit(int Score, string Reason);

/// <summary>
/// PE dosyalarında yapısal şüphe işaretlerini puanlayan motor (4. Aşama).
/// </summary>
/// <remarks>
/// <para>
/// Hiçbir kural tek başına "zararlı" kararı vermez: motor yalnızca puanlı şüphe (<see cref="EngineResultKind.Suspicious"/>)
/// üretir. Orkestratör tüm motorların puanlarını toplar ve eşikle (varsayılan 60) karşılaştırır. Ardından güven katmanı
/// geçerli imzalı dosyalardaki sezgisel uyarıları yok sayar. Kural puanları, meşru yazılımlarda sık görülen tekil
/// işaretlerin (UPX, yüksek entropi, tek başına hook API'leri) eşiği aşmayacağı şekilde seçilmiştir.
/// </para>
/// <para>
/// .NET derlemelerinde içe aktarma kuralları uygulanmaz (yalnızca <c>mscoree.dll</c> içe aktarırlar).
/// Derleme zaman damgası kuralı bilerek yok: belirleyici (deterministic) derlemeler damgaya hash yazar.
/// </para>
/// </remarks>
public sealed class HeuristicEngine : IScanEngine
{
    private static readonly string[] s_packerSections =
    [
        "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".MPRESS1", ".MPRESS2", ".petite", ".nsp0", ".nsp1",
        ".themida", ".winlice", ".vmp0", ".vmp1", ".vmp2", ".enigma1", ".enigma2", "PEC2", ".yP", ".packed",
    ];

    /// <summary>Kullanıcının belge sandığı, ama çalıştırılabilir olan çift uzantılar.</summary>
    private static readonly string[] s_documentExtensions =
        [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar"];

    private static readonly string[] s_executableExtensions = [".exe", ".scr", ".com", ".pif", ".cpl", ".bat", ".cmd"];

    private readonly HeuristicOptions _options;

    /// <summary>Bir motor oluşturur.</summary>
    public HeuristicEngine(HeuristicOptions? options = null)
    {
        _options = options ?? new HeuristicOptions();
    }

    /// <inheritdoc/>
    public string Name => "Heuristic";

    /// <inheritdoc/>
    public EngineCost Cost => EngineCost.Medium;

    /// <inheritdoc/>
    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public async ValueTask<EngineResult> ScanAsync(ScanTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);

        var hits = new List<HeuristicHit>();
        AddNameHits(target.DisplayPath, hits);
        bool analyzedAsPe = false;

        if (target.Length >= 64)
        {
            await using Stream stream = target.OpenRead();

            // Önce yalnızca "MZ" imzası okunur: PE olmayan dosyalar (belgeler, resimler) belleğe alınmaz.
            byte[] header = new byte[2];
            if (await stream.ReadAtLeastAsync(header, 2, throwOnEndOfStream: false, cancellationToken) == 2
                && PeAnalyzer.LooksLikePe(header))
            {
                analyzedAsPe = true;
                if (target.Length > _options.MaxFileBytes)
                {
                    return hits.Count == 0
                        ? EngineResult.NotScanned($"Sezgisel analiz sınırını ({_options.MaxFileBytes / (1024 * 1024)} MB) aşıyor.")
                        : Result(hits);
                }

                byte[] image = new byte[target.Length];
                header.CopyTo(image, 0);
                int read = 2 + await stream.ReadAtLeastAsync(image.AsMemory(2), image.Length - 2, throwOnEndOfStream: false, cancellationToken);
                if (read != image.Length)
                {
                    return EngineResult.Failed("Dosya okunurken boyutu değişti.");
                }

                if (PeAnalyzer.Analyze(image) is { } pe)
                {
                    hits.AddRange(Evaluate(pe, _options));
                }
            }
        }

        if (!analyzedAsPe)
        {
            await ScriptAndDocumentAnalyzer.AnalyzeAsync(target, hits, cancellationToken);
        }

        return Result(hits);
    }

    private static EngineResult Result(List<HeuristicHit> hits)
    {
        if (hits.Count == 0)
        {
            return EngineResult.Clean;
        }

        int score = Math.Min(100, hits.Sum(h => h.Score));
        return EngineResult.Suspicious(score, [.. hits.Select(h => $"{h.Reason} (+{h.Score})")]);
    }

    /// <summary>PE yapısına bakan kurallar.</summary>
    public static IReadOnlyList<HeuristicHit> Evaluate(PeAnalysis pe, HeuristicOptions options)
    {
        ArgumentNullException.ThrowIfNull(pe);
        ArgumentNullException.ThrowIfNull(options);
        var hits = new List<HeuristicHit>();

        // Cygwin/MSYS çalışma zamanı (Git for Windows'taki msys-2.0.dll vb.) fork() taklidi için yazılabilir kod bölümü
        // ve süreç API'leri kullanır; kendine özgü ".autoloa" + ".cygwin_" bölümleriyle tanınır.
        bool cygwinRuntime = IsCygwinRuntime(pe);

        PeSection? writableCode = pe.Sections.FirstOrDefault(s => s.IsExecutable && s.IsWritable);
        if (writableCode is not null && !cygwinRuntime)
        {
            hits.Add(new HeuristicHit(25, $"Hem yazılabilir hem çalıştırılabilir bölüm '{writableCode.Name}' (kendini değiştiren/açan kod)"));
        }

        PeSection? packedCode = pe.Sections.FirstOrDefault(s => s.IsExecutable && s.RawSize >= 4096 && s.Entropy >= options.HighEntropyThreshold);
        if (packedCode is not null)
        {
            hits.Add(new HeuristicHit(20, $"Yüksek entropili kod bölümü '{packedCode.Name}' ({packedCode.Entropy:0.00}; paketlenmiş veya şifrelenmiş)"));
        }

        string? packer = pe.Sections.Select(s => s.Name).FirstOrDefault(n => s_packerSections.Contains(n, StringComparer.OrdinalIgnoreCase));
        if (packer is not null)
        {
            hits.Add(new HeuristicHit(15, $"Bilinen paketleyici/koruyucu bölümü '{packer}'"));
        }

        if (pe.Sections.Any(s => s.IsExecutable && s.RawSize == 0 && s.VirtualSize >= 64 * 1024))
        {
            hits.Add(new HeuristicHit(10, "Diskte boş, bellekte büyük çalıştırılabilir bölüm (çalışma anında açılan kod)"));
        }

        if (pe.HasEntryPoint && !pe.IsDotNet)
        {
            if (pe.EntryPointSection is null)
            {
                hits.Add(new HeuristicHit(25, "Giriş noktası hiçbir bölümün içinde değil"));
            }
            else if (!pe.EntryPointSection.IsExecutable)
            {
                hits.Add(new HeuristicHit(20, $"Giriş noktası çalıştırılamaz bölümde ('{pe.EntryPointSection.Name}')"));
            }
        }

        bool isPackedOrHighEntropy = packedCode is not null || packer is not null;

        if (!pe.HasSecurityDirectory && pe.OverlaySize >= 512 * 1024 && pe.OverlayEntropy >= options.HighEntropyThreshold)
        {
            hits.Add(new HeuristicHit(15, $"İmzasız ve yüksek entropili büyük overlay ({pe.OverlaySize / 1024} KB, entropi {pe.OverlayEntropy:0.00})"));
        }

        if (pe.HasTlsDirectory && isPackedOrHighEntropy)
        {
            hits.Add(new HeuristicHit(15, "Paketlenmiş/yüksek entropili ikilide TLS geri çağrı dizini (giriş noktası öncesi yürütme)"));
        }

        if (!pe.IsDotNet)
        {
            hits.AddRange(EvaluateImports(pe, cygwinRuntime, isPackedOrHighEntropy));
        }

        return hits;
    }

    private static bool IsCygwinRuntime(PeAnalysis pe)
        => pe.Sections.Any(s => string.Equals(s.Name, ".autoloa", StringComparison.Ordinal))
        && pe.Sections.Any(s => string.Equals(s.Name, ".cygwin_", StringComparison.Ordinal));

    private static IEnumerable<HeuristicHit> EvaluateImports(PeAnalysis pe, bool cygwinRuntime, bool isPackedOrHighEntropy)
    {
        if (pe.IsDll)
        {
            // DLL'lerde içe aktarma yokluğu (yalnızca kaynak DLL'leri) olağandır.
        }
        else if (pe.Imports.Count == 0)
        {
            yield return new HeuristicHit(15, "İçe aktarma tablosu yok (API'ler gizlice çözümleniyor olabilir)");
        }
        else if (pe.Imports.Count <= 6 && Has(pe, "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw") && Has(pe, "getprocaddress"))
        {
            yield return new HeuristicHit(15, "Neredeyse yalnızca LoadLibrary/GetProcAddress içe aktarılıyor (dinamik API çözümleme)");
        }

        bool remoteWrite = Has(pe, "writeprocessmemory", "ntwritevirtualmemory");
        bool remoteAlloc = Has(pe, "virtualallocex", "ntallocatevirtualmemory");
        bool remoteExec = Has(pe, "createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc", "setthreadcontext");
        bool unmap = Has(pe, "ntunmapviewofsection", "zwunmapviewofsection");

        if (unmap && remoteWrite && Has(pe, "setthreadcontext", "resumethread"))
        {
            yield return cygwinRuntime
                ? new HeuristicHit(10, "Süreç içi boşaltma benzeri API dizisi (Cygwin/MSYS çalışma zamanı; fork taklidi olağandır)")
                : new HeuristicHit(35, "Süreç içi boşaltma (process hollowing) API dizisi");
        }
        else if (remoteAlloc && remoteWrite && remoteExec)
        {
            yield return new HeuristicHit(30, "Başka sürece kod enjeksiyonu API dizisi (VirtualAllocEx + WriteProcessMemory + uzak iş parçacığı)");
        }

        if (Has(pe, "setwindowshookexa", "setwindowshookexw") && Has(pe, "getasynckeystate", "getkeystate", "getkeyboardstate"))
        {
            yield return new HeuristicHit(15, "Klavye kancası ve tuş durumu API'leri birlikte (tuş kaydı olabilir)");
        }

        if (Has(pe, "minidumpwritedump") && Has(pe, "openprocess", "ntopenprocess"))
        {
            yield return new HeuristicHit(25, "Süreç bellek dökümü API dizisi (OpenProcess + MiniDumpWriteDump; kimlik bilgisi toplama riski)");
        }

        if (isPackedOrHighEntropy && Has(pe, "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess"))
        {
            yield return new HeuristicHit(15, "Paketlenmiş/yüksek entropili ikilide hata ayıklayıcı tespit (anti-debug) API'si");
        }
    }

    /// <summary>Dosya adına bakan kurallar (çift uzantı, sağdan-sola yazım karakteri).</summary>
    internal static void AddNameHits(string path, List<HeuristicHit> hits)
    {
        string name = Path.GetFileName(path);
        if (name.Contains('‮', StringComparison.Ordinal))
        {
            hits.Add(new HeuristicHit(35, "Dosya adında sağdan-sola geçersiz kılma karakteri (U+202E; uzantıyı gizler)"));
        }

        string extension = Path.GetExtension(name);
        string inner = Path.GetExtension(Path.GetFileNameWithoutExtension(name));
        if (s_executableExtensions.Contains(extension, StringComparer.OrdinalIgnoreCase)
            && s_documentExtensions.Contains(inner, StringComparer.OrdinalIgnoreCase))
        {
            hits.Add(new HeuristicHit(30, $"Çift uzantı: belge gibi görünen çalıştırılabilir dosya ('{inner}{extension}')"));
        }
    }

    private static bool Has(PeAnalysis pe, params ReadOnlySpan<string> functions)
    {
        foreach (string import in pe.Imports)
        {
            int separator = import.IndexOf('!', StringComparison.Ordinal);
            ReadOnlySpan<char> function = separator >= 0 ? import.AsSpan(separator + 1) : import;
            foreach (string candidate in functions)
            {
                if (function.Equals(candidate, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
