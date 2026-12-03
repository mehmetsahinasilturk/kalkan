using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Scanning;

namespace Kalkan.Engines.ClamAV;

/// <summary>
/// Yerel clamd sürecine içerik gönderip taratan motor (ADR 0003).
/// </summary>
/// <remarks>
/// <para>
/// clamd ayrı bir süreçtir: GPL lisansı Kalkan'a geçmez, imzaların ~1 GB belleği Kalkan'ın sürecine eklenmez
/// ve clamd çökerse Kalkan çökmez. Başlatmada clamd'ye ulaşılamazsa motor devre dışı kalır, diğer motorlar
/// çalışmaya devam eder.
/// </para>
/// <para><b>Tespit adları ve yanlış pozitif politikası:</b></para>
/// <list type="bullet">
/// <item><c>Heuristics.*</c> (ör. şifreli arşiv, kimlik avı sezgileri) kesin tespit sayılmaz; puanlı şüphe olarak
/// bildirilir ve tek başına eşiği geçmez. Bu sezgiler meşru dosyalarda da sık tetiklenir.</item>
/// <item><c>PUA.*</c> (istenmeyen olabilecek uygulama): orta seviye tespit.</item>
/// <item>Test imzaları (EICAR vb.): düşük seviye.</item>
/// <item>Diğerleri: yüksek seviye.</item>
/// </list>
/// </remarks>
public sealed class ClamAvEngine : IScanEngine
{
    /// <summary>Tespit adlarına eklenen önek.</summary>
    public const string ThreatPrefix = "ClamAV.";

    /// <summary><c>Heuristics.*</c> sonuçlarına verilen şüphe puanı (varsayılan eşik 60'ın altında).</summary>
    public const int HeuristicScore = 40;

    private readonly ClamdClient _client;

    /// <summary>Verilen istemciyi kullanan bir motor oluşturur.</summary>
    public ClamAvEngine(ClamdClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
    }

    /// <inheritdoc/>
    public string Name => "ClamAV";

    /// <inheritdoc/>
    public EngineCost Cost => EngineCost.Expensive;

    /// <summary>Başlatmada okunan clamd sürümü.</summary>
    public string? Version { get; private set; }

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">clamd'ye ulaşılamıyorsa (orkestratör motoru devre dışı bırakır).</exception>
    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (!await _client.PingAsync(cancellationToken))
            {
                throw new InvalidOperationException($"clamd ({_client.Options}) PING'e beklenen yanıtı vermedi.");
            }

            Version = await _client.GetVersionAsync(cancellationToken);
        }
        catch (ClamdException ex)
        {
            throw new InvalidOperationException(ex.Message, ex);
        }
    }

    /// <inheritdoc/>
    public async ValueTask<EngineResult> ScanAsync(ScanTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);

        if (target.Length > _client.Options.MaxStreamBytes)
        {
            return EngineResult.NotScanned($"ClamAV akış sınırını ({_client.Options.MaxStreamBytes / (1024 * 1024)} MB) aşıyor.");
        }

        ClamdScanResult result;
        try
        {
            await using Stream content = target.OpenRead();
            result = await _client.ScanStreamAsync(content, cancellationToken);
        }
        catch (ClamdException ex)
        {
            return EngineResult.Failed(ex.Message);
        }

        return Map(result);
    }

    /// <summary>clamd yanıtını motor sonucuna dönüştürür.</summary>
    internal static EngineResult Map(ClamdScanResult result) => result.Status switch
    {
        ClamdScanStatus.Clean => EngineResult.Clean,
        ClamdScanStatus.Found when result.Signature!.StartsWith("Heuristics.", StringComparison.Ordinal)
            => EngineResult.Suspicious(HeuristicScore, [$"ClamAV sezgisi: {result.Signature}"]),
        ClamdScanStatus.Found => EngineResult.Detected(ThreatPrefix + result.Signature, SeverityOf(result.Signature!)),
        _ => EngineResult.Failed($"clamd hatası: {result.RawResponse}"),
    };

    private static Severity SeverityOf(string signature)
    {
        if (signature.Contains(".Test.", StringComparison.OrdinalIgnoreCase)
            || signature.Contains("EICAR", StringComparison.OrdinalIgnoreCase))
        {
            return Severity.Low;
        }

        return signature.StartsWith("PUA.", StringComparison.Ordinal) ? Severity.Medium : Severity.High;
    }
}
