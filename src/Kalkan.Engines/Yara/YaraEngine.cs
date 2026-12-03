using System.Buffers;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Scanning;
using Kalkan.Engines.Yara.Native;

namespace Kalkan.Engines.Yara;

/// <summary>YARA motoru ayarları.</summary>
public sealed record YaraOptions
{
    /// <summary>Bu boyuttan büyük dosyalar YARA ile taranmaz (kapsam dışı).</summary>
    public long MaxFileBytes { get; init; } = 256L * 1024 * 1024;

    /// <summary>
    /// Tek dosya için YARA-X zaman aşımı (saniye). Yerel çağrı iptal edilemediği için orkestratörün motor
    /// zaman aşımından (60 sn) kısa tutulur; böylece tarayıcı her zaman kendi kendine durur.
    /// </summary>
    public ulong TimeoutSeconds { get; init; } = 30;

    /// <summary>
    /// Kuralın <c>score</c> meta verisi bu değerin altındaysa eşleşme kesin tespit değil, puanlı şüphe sayılır.
    /// YARA Forge gibi kaynaklar düşük güvenli "avcılık" kurallarını düşük puanla işaretler.
    /// </summary>
    public int DetectionScoreThreshold { get; init; } = 70;
}

/// <summary>Bir YARA kuralı eşleşmesi.</summary>
/// <param name="Namespace">Kural ad alanı (kaynak dosya).</param>
/// <param name="Identifier">Kural adı.</param>
/// <param name="Score">Meta veri <c>score</c> (0-100); yoksa <c>null</c>.</param>
/// <param name="Severity">Meta veri <c>severity</c>; yoksa <c>null</c>.</param>
/// <param name="ThreatName">Meta veri <c>threat_name</c>; yoksa <c>null</c>.</param>
public sealed record YaraMatch(string Namespace, string Identifier, int? Score, Severity? Severity, string? ThreatName);

/// <summary>
/// YARA-X ile içerik kuralı taraması yapan motor (ADR 0004).
/// </summary>
/// <remarks>
/// <para>
/// Derlenmiş kurallar tüm iş parçacıklarınca paylaşılır; her tarama havuzdan kendi <c>YRX_SCANNER</c>'ını alır.
/// Disk dosyaları YARA-X'e yol olarak verilir (<c>yrx_scanner_scan_file</c>): içerik .NET belleğine kopyalanmaz.
/// </para>
/// <para><b>Sonuç politikası:</b></para>
/// <list type="bullet">
/// <item><c>score</c> meta verisi olmayan veya eşiğin (varsayılan 70) üzerinde olan kural: kesin tespit.</item>
/// <item>Eşiğin altındaki kurallar: puanlı şüphe (puanlar toplanır, 100 ile sınırlı).</item>
/// <item>Tespit adı: <c>threat_name</c> meta verisi, yoksa <c>YARA.&lt;kural adı&gt;</c>.</item>
/// </list>
/// </remarks>
public sealed unsafe class YaraEngine : IScanEngine, IDisposable
{
    /// <summary>Kural adı kaynaklı tespit adlarının öneki.</summary>
    public const string ThreatPrefix = "YARA.";

    private const int MaxRecordedMatches = 16;

    private readonly IReadOnlyList<YaraRuleSource> _sources;
    private readonly YaraOptions _options;
    private readonly ConcurrentBag<nint> _scanners = [];
    private YaraRuleSet? _rules;
    private int _disposed;

    /// <summary>Verilen kaynakları başlatmada derleyecek bir motor oluşturur.</summary>
    public YaraEngine(IEnumerable<YaraRuleSource> sources, YaraOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(sources);
        _sources = [.. sources];
        _options = options ?? new YaraOptions();
    }

    /// <inheritdoc/>
    public string Name => "YARA";

    /// <inheritdoc/>
    public EngineCost Cost => EngineCost.Expensive;

    /// <summary>Derlenen kural sayısı (başlatmadan sonra).</summary>
    public int RuleCount => _rules?.RuleCount ?? 0;

    /// <summary>Derlenemeyen kaynaklar (başlatmadan sonra).</summary>
    public IReadOnlyList<YaraCompileIssue> CompileIssues => _rules?.Issues ?? [];

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">YARA-X kitaplığı yoksa veya hiç kural derlenemediyse.</exception>
    public Task InitializeAsync(CancellationToken cancellationToken)
    {
        if (_rules is not null)
        {
            return Task.CompletedTask;
        }

        YaraRuleSet rules;
        try
        {
            rules = YaraRuleSet.Compile(_sources);
        }
        catch (DllNotFoundException ex)
        {
            throw new InvalidOperationException(
                $"{YaraXNative.LibraryName}.dll bulunamadı; YARA motoru devre dışı (build/Get-NativeDeps.ps1 ile indirilebilir).", ex);
        }

        if (rules.RuleCount == 0)
        {
            string detail = rules.Issues.Count > 0 ? $" İlk hata: {rules.Issues[0].Origin}: {rules.Issues[0].Message}" : string.Empty;
            rules.Dispose();
            throw new InvalidOperationException("Derlenebilen YARA kuralı yok." + detail);
        }

        _rules = rules;
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public ValueTask<EngineResult> ScanAsync(ScanTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        YaraRuleSet rules = _rules ?? throw new InvalidOperationException("YARA motoru başlatılmadı.");

        if (target.Length > _options.MaxFileBytes)
        {
            return ValueTask.FromResult(EngineResult.NotScanned($"YARA boyut sınırını ({_options.MaxFileBytes / (1024 * 1024)} MB) aşıyor."));
        }

        cancellationToken.ThrowIfCancellationRequested();
        nint scanner = RentScanner(rules);
        var collector = new MatchCollector();
        GCHandle handle = GCHandle.Alloc(collector);
        try
        {
            YrxResult result = YaraXNative.yrx_scanner_on_matching_rule(scanner, &OnMatchingRule, GCHandle.ToIntPtr(handle));
            if (result == YrxResult.Success)
            {
                result = target.FilePath is not null ? ScanFile(scanner, target.FilePath) : ScanStream(scanner, target);
            }

            return ValueTask.FromResult(result switch
            {
                YrxResult.Success => ToEngineResult(collector.Matches, _options),
                YrxResult.ScanTimeout => EngineResult.Failed($"YARA taraması {_options.TimeoutSeconds} saniyede bitmedi."),
                _ => EngineResult.Failed($"YARA hatası ({result}): {YaraXNative.LastError()}"),
            });
        }
        finally
        {
            handle.Free();
            ReturnScanner(scanner);
        }
    }

    /// <summary>Eşleşmeleri motor sonucuna dönüştürür.</summary>
    internal static EngineResult ToEngineResult(IReadOnlyList<YaraMatch> matches, YaraOptions options)
    {
        if (matches.Count == 0)
        {
            return EngineResult.Clean;
        }

        YaraMatch[] detections = [.. matches.Where(m => m.Score is null || m.Score >= options.DetectionScoreThreshold)];
        if (detections.Length > 0)
        {
            YaraMatch primary = detections.MaxBy(m => m.Severity ?? Severity.High)!;
            string others = detections.Length > 1
                ? $" (+{detections.Length - 1} kural: {string.Join(", ", detections.Where(d => d != primary).Select(d => d.Identifier))})"
                : string.Empty;
            return EngineResult.Detected(
                primary.ThreatName ?? ThreatPrefix + primary.Identifier,
                primary.Severity ?? Severity.High,
                $"Kural: {primary.Namespace}.{primary.Identifier}{others}");
        }

        int score = Math.Min(100, matches.Sum(m => m.Score ?? 0));
        return EngineResult.Suspicious(score, [.. matches.Select(m => $"YARA kuralı {m.Namespace}.{m.Identifier} (puan {m.Score})")]);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        // Tarayıcılar kurallardan önce yok edilmelidir.
        while (_scanners.TryTake(out nint scanner))
        {
            YaraXNative.yrx_scanner_destroy(scanner);
        }

        _rules?.Dispose();
        _rules = null;
    }

    private nint RentScanner(YaraRuleSet rules)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (_scanners.TryTake(out nint scanner))
        {
            return scanner;
        }

        nint created;
        if (YaraXNative.yrx_scanner_create(rules.Handle, &created) != YrxResult.Success)
        {
            throw new InvalidOperationException($"YARA tarayıcısı oluşturulamadı: {YaraXNative.LastError()}");
        }

        YaraXNative.yrx_scanner_set_timeout(created, _options.TimeoutSeconds);
        return created;
    }

    private void ReturnScanner(nint scanner)
    {
        // Geri dönüş sırasında motor kapatıldıysa tarayıcıyı hemen yok et.
        if (_disposed != 0)
        {
            YaraXNative.yrx_scanner_destroy(scanner);
            return;
        }

        _scanners.Add(scanner);
    }

    private static YrxResult ScanFile(nint scanner, string path)
    {
        byte[] utf8Path = YaraRuleSet.ToNullTerminatedUtf8(path);
        fixed (byte* pathPointer = utf8Path)
        {
            return YaraXNative.yrx_scanner_scan_file(scanner, pathPointer);
        }
    }

    private static YrxResult ScanStream(nint scanner, ScanTarget target)
    {
        int length = checked((int)target.Length);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(Math.Max(length, 1));
        try
        {
            using (Stream stream = target.OpenRead())
            {
                stream.ReadExactly(buffer, 0, length);
            }

            fixed (byte* data = buffer)
            {
                return YaraXNative.yrx_scanner_scan(scanner, data, (nuint)length);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    [UnmanagedCallersOnly]
    private static void OnMatchingRule(nint rule, nint userData)
    {
        // Yerel koddan çağrılır: istisna dışarı sızarsa süreç çöker. Bu yüzden her şey yakalanır.
        try
        {
            if (GCHandle.FromIntPtr(userData).Target is not MatchCollector collector || collector.Matches.Count >= MaxRecordedMatches)
            {
                return;
            }

            byte* text;
            nuint length;
            string identifier = YaraXNative.yrx_rule_identifier(rule, &text, &length) == YrxResult.Success
                ? Encoding.UTF8.GetString(text, checked((int)length))
                : "?";
            string ns = YaraXNative.yrx_rule_namespace(rule, &text, &length) == YrxResult.Success
                ? Encoding.UTF8.GetString(text, checked((int)length))
                : "?";

            var metadata = new MetadataCollector();
            GCHandle metadataHandle = GCHandle.Alloc(metadata);
            try
            {
                YaraXNative.yrx_rule_iter_metadata(rule, &OnMetadata, GCHandle.ToIntPtr(metadataHandle));
            }
            finally
            {
                metadataHandle.Free();
            }

            collector.Matches.Add(new YaraMatch(ns, identifier, metadata.Score, metadata.Severity, metadata.ThreatName));
        }
#pragma warning disable CA1031 // Yerel geri çağrı sınırında tüm istisnalar yakalanmalıdır.
        catch (Exception)
#pragma warning restore CA1031
        {
            // Eşleşme bilgisi okunamadı; kural yine de eşleşmiş sayılmaz. Tarama devam eder.
        }
    }

    [UnmanagedCallersOnly]
    private static void OnMetadata(YrxMetadata* metadata, nint userData)
    {
        try
        {
            if (GCHandle.FromIntPtr(userData).Target is not MetadataCollector collector)
            {
                return;
            }

            string? key = Marshal.PtrToStringUTF8(metadata->Identifier);
            switch (key?.ToLowerInvariant())
            {
                case "score" when metadata->ValueType == YrxMetadataType.I64:
                    collector.Score = (int)Math.Clamp(metadata->I64, 0, 100);
                    break;
                case "severity" when metadata->ValueType == YrxMetadataType.String:
                    collector.Severity = ParseSeverity(Marshal.PtrToStringUTF8(metadata->String));
                    break;
                case "threat_name" when metadata->ValueType == YrxMetadataType.String:
                    string? name = Marshal.PtrToStringUTF8(metadata->String);
                    collector.ThreatName = string.IsNullOrWhiteSpace(name) || name.Length > 128 ? null : name;
                    break;
            }
        }
#pragma warning disable CA1031 // Yerel geri çağrı sınırında tüm istisnalar yakalanmalıdır.
        catch (Exception)
#pragma warning restore CA1031
        {
            // Meta veri isteğe bağlıdır; okunamazsa varsayılanlar kullanılır.
        }
    }

    private static Severity? ParseSeverity(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "low" or "düşük" => Severity.Low,
        "medium" or "orta" => Severity.Medium,
        "high" or "yüksek" => Severity.High,
        "critical" or "kritik" => Severity.Critical,
        _ => null,
    };

    private sealed class MatchCollector
    {
        public List<YaraMatch> Matches { get; } = [];
    }

    private sealed class MetadataCollector
    {
        public int? Score { get; set; }

        public Severity? Severity { get; set; }

        public string? ThreatName { get; set; }
    }
}
