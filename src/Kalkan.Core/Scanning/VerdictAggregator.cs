using Kalkan.Core.Detection;
using Kalkan.Core.Engines;

namespace Kalkan.Core.Scanning;

/// <summary>Motor bulgularını tek bir nihai karara dönüştürür.</summary>
/// <remarks>
/// Kurallar (öncelik sırasıyla):
/// <list type="number">
/// <item>Herhangi bir motor kesin tespit bildirdiyse: <see cref="Verdict.Malicious"/>.</item>
/// <item>Sezgisel puanların toplamı eşiğe ulaştıysa: <see cref="Verdict.Suspicious"/>.</item>
/// <item>Hiçbir motor taramayı tamamlamadıysa ve en az biri hata verdiyse: <see cref="Verdict.Error"/> (dosyanın durumu bilinmiyor).
/// Kapsam dışı (<see cref="EngineResultKind.NotScanned"/>) sonuçlar ne başarı ne hata sayılır.</item>
/// <item>Aksi halde: <see cref="Verdict.Clean"/>.</item>
/// </list>
/// 4. Aşamada güven katmanı (Authenticode) bu sınıfa puan düzeltmesi olarak eklenecek.
/// </remarks>
public static class VerdictAggregator
{
    /// <summary>Bulguları birleştirir.</summary>
    public static Verdict Aggregate(IReadOnlyList<EngineFinding> findings, int suspiciousThreshold)
    {
        ArgumentNullException.ThrowIfNull(findings);

        if (findings.Count == 0)
        {
            return Verdict.Clean;
        }

        int score = 0;
        bool anyCompleted = false;
        bool anyFailed = false;

        foreach (EngineFinding finding in findings)
        {
            switch (finding.Result.Kind)
            {
                case EngineResultKind.Detected:
                    return Verdict.Malicious;
                case EngineResultKind.Suspicious:
                    score += finding.Result.Score;
                    anyCompleted = true;
                    break;
                case EngineResultKind.Clean:
                    anyCompleted = true;
                    break;
                case EngineResultKind.Failed:
                    anyFailed = true;
                    break;
                case EngineResultKind.NotScanned:
                    // Kapsam dışı: ne başarı ne hata sayılır.
                    break;
            }
        }

        if (score >= suspiciousThreshold)
        {
            return Verdict.Suspicious;
        }

        // Hiçbir motor işini bitiremediyse ve en az biri hata verdiyse dosyanın durumu bilinmiyor.
        return !anyCompleted && anyFailed ? Verdict.Error : Verdict.Clean;
    }
}
