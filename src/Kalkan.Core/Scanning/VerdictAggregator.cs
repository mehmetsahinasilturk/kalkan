using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Trust;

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
    /// <summary>Bulguları birleştirir (yalnızca nihai karar).</summary>
    public static Verdict Aggregate(IReadOnlyList<EngineFinding> findings, int suspiciousThreshold)
        => Evaluate(findings, suspiciousThreshold).Verdict;

    /// <summary>
    /// Bulguları tehdit kararı (<see cref="Verdict"/>) ve tarama kapsamı (<see cref="ScanCoverage"/>) olarak değerlendirir.
    /// </summary>
    /// <remarks>
    /// Yalnızca ucuz (Hash) motorun eşleşme bulmaması, içerik motorlarının (<c>Cost &gt; Cheap</c>) tamamı hata
    /// verdiğinde dosyayı "Temiz" ilan etmek için yeterli değildir; bu durumda <see cref="Verdict.Error"/> ve
    /// <see cref="ScanCoverage.Failed"/> döndürülür.
    /// </remarks>
    public static (Verdict Verdict, ScanCoverage Coverage) Evaluate(IReadOnlyList<EngineFinding> findings, int suspiciousThreshold)
    {
        ArgumentNullException.ThrowIfNull(findings);

        if (findings.Count == 0)
        {
            return (Verdict.Clean, ScanCoverage.Complete);
        }

        int score = 0;
        bool anyCompleted = false;
        bool anyContentCompleted = false;
        bool anyFailed = false;
        bool anyNotScanned = false;
        bool detected = false;

        foreach (EngineFinding finding in findings)
        {
            bool isContentEngine = finding.Cost > EngineCost.Cheap;
            switch (finding.Result.Kind)
            {
                case EngineResultKind.Detected:
                    detected = true;
                    anyCompleted = true;
                    if (isContentEngine)
                    {
                        anyContentCompleted = true;
                    }

                    break;
                case EngineResultKind.Suspicious:
                    score += finding.Result.Score;
                    anyCompleted = true;
                    if (isContentEngine)
                    {
                        anyContentCompleted = true;
                    }

                    break;
                case EngineResultKind.Clean:
                    anyCompleted = true;
                    if (isContentEngine)
                    {
                        anyContentCompleted = true;
                    }

                    break;
                case EngineResultKind.Failed:
                    anyFailed = true;
                    break;
                case EngineResultKind.NotScanned:
                    anyNotScanned = true;
                    break;
            }
        }

        if (detected)
        {
            ScanCoverage cov = anyFailed || anyNotScanned ? ScanCoverage.Partial : ScanCoverage.Complete;
            return (Verdict.Malicious, cov);
        }

        if (score >= suspiciousThreshold)
        {
            ScanCoverage cov = anyFailed || anyNotScanned ? ScanCoverage.Partial : ScanCoverage.Complete;
            return (Verdict.Suspicious, cov);
        }

        if (anyFailed)
        {
            // Hiçbir içerik motoru tamamlanmadıysa (ör. yalnızca Hash temiz döndü, tüm içerik motorları hata verdi)
            // dosya temiz ilan edilemez.
            if (!anyCompleted || !anyContentCompleted)
            {
                return (Verdict.Error, ScanCoverage.Failed);
            }

            return (Verdict.Clean, ScanCoverage.Partial);
        }

        if (anyNotScanned)
        {
            return (Verdict.Clean, ScanCoverage.Partial);
        }

        return (Verdict.Clean, ScanCoverage.Complete);
    }

    /// <summary>
    /// Dijital imza bilgisine göre kararı düzeltir (yanlış pozitif azaltma).
    /// </summary>
    /// <remarks>
    /// <list type="bullet">
    /// <item><b>Şüpheli</b> (yalnızca puanlı sezgi, kesin tespit yok) + geçerli imza (Microsoft veya başka güvenilir yayıncı)
    /// → <b>Temiz</b>. Sezgisel uyarıların imzalı yazılımda neredeyse tamamı yanlış pozitiftir.</item>
    /// <item><b>Zararlı</b> + <b>Microsoft imzalı</b> → <b>Şüpheli</b>. Sistem dosyasına karşı yanlış pozitif riski en yüksek
    /// senaryodur; dosya raporlanır ama otomatik karantinaya alınmaz.</item>
    /// <item><b>Zararlı</b> + başka bir yayıncının geçerli imzası → değişmez. Çalınmış sertifikalarla imzalanmış zararlılar vardır.</item>
    /// <item>İmzasız, geçersiz imzalı veya değerlendirilemeyen dosyalarda karar değişmez.</item>
    /// </list>
    /// </remarks>
    /// <returns>Yeni karar ve (değiştiyse) kullanıcıya gösterilecek açıklama.</returns>
    public static (Verdict Verdict, string? Note) ApplyTrust(Verdict verdict, FileTrust trust)
    {
        ArgumentNullException.ThrowIfNull(trust);

        return (verdict, trust.Level) switch
        {
            (Verdict.Suspicious, TrustLevel.MicrosoftSigned or TrustLevel.TrustedPublisher)
                => (Verdict.Clean, $"Sezgisel uyarı yok sayıldı: geçerli imza ({trust.Publisher ?? "bilinmeyen yayıncı"})."),
            (Verdict.Malicious, TrustLevel.MicrosoftSigned)
                => (Verdict.Suspicious, $"Microsoft imzalı dosya ({trust.Publisher}); yanlış pozitif olabilir, otomatik işlem yapılmaz."),
            _ => (verdict, null),
        };
    }
}
