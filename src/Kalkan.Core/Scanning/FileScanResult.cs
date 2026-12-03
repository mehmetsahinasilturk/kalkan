using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;

namespace Kalkan.Core.Scanning;

/// <summary>Tek bir dosyanın (veya bellekteki hedefin) tarama sonucu.</summary>
/// <param name="Path">Dosya yolu veya görünen ad.</param>
/// <param name="Length">Bayt cinsinden boyut (bilinmiyorsa -1).</param>
/// <param name="Sha256">İçeriğin özeti; dosya okunamadıysa <c>null</c>.</param>
/// <param name="Verdict">Nihai karar.</param>
/// <param name="Findings">Her motorun ayrı sonucu (çalışma sırasıyla).</param>
/// <param name="Note">Atlama nedeni veya hata açıklaması.</param>
public sealed record FileScanResult(
    string Path,
    long Length,
    Sha256Hash? Sha256,
    Verdict Verdict,
    IReadOnlyList<EngineFinding> Findings,
    string? Note = null)
{
    /// <summary>Kesin tespit bildiren ilk motorun bulgusu; yoksa <c>null</c>.</summary>
    public EngineFinding? PrimaryDetection
        => Findings.FirstOrDefault(f => f.Result.Kind == EngineResultKind.Detected);

    /// <summary>Raporlarda gösterilecek tehdit adı.</summary>
    public string? ThreatName => Verdict switch
    {
        Verdict.Malicious => PrimaryDetection?.Result.ThreatName,
        Verdict.Suspicious => "Kalkan.Heuristic.Suspicious",
        _ => null,
    };

    /// <summary>Tüm bulgular arasındaki en yüksek risk seviyesi.</summary>
    public Severity MaxSeverity
        => Findings.Count == 0 ? Severity.None : Findings.Max(f => f.Result.Severity);

    /// <summary>Atlanmış bir dosya için sonuç oluşturur.</summary>
    public static FileScanResult Skipped(string path, long length, string reason)
        => new(path, length, null, Verdict.Skipped, [], reason);
}
