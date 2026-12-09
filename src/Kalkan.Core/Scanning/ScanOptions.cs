using Kalkan.Core.IO;

namespace Kalkan.Core.Scanning;

/// <summary>Bir taramanın davranışını belirleyen ayarlar.</summary>
public sealed class ScanOptions
{
    /// <summary>Varsayılan dosya boyutu sınırı: 512 MB.</summary>
    public const long DefaultMaxFileSizeBytes = 512L * 1024 * 1024;

    /// <summary>
    /// Varsayılan paralellik: çekirdek sayısının yarısı, 2 ile 8 arasında.
    /// Tarama çoğunlukla disk G/Ç'sine bağlıdır; daha fazla iş parçacığı HDD'de performansı düşürür,
    /// kullanıcının bilgisayarını da gereksiz yere meşgul eder.
    /// </summary>
    public static int DefaultParallelism => Math.Clamp(Environment.ProcessorCount / 2, 2, 8);

    /// <summary>Aynı anda taranacak en fazla dosya sayısı.</summary>
    public int MaxDegreeOfParallelism { get; init; } = DefaultParallelism;

    /// <summary>Bu boyuttan büyük dosyalar atlanır. 0 = sınırsız.</summary>
    public long MaxFileSizeBytes { get; init; } = DefaultMaxFileSizeBytes;

    /// <summary>Tek bir motorun tek bir dosya için kullanabileceği en uzun süre.</summary>
    public TimeSpan PerEngineTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Hariç tutulacak yollar ve uzantılar.</summary>
    public ExclusionList Exclusions { get; init; } = new();

    /// <summary>Junction/sembolik bağlantı klasörlerine girilsin mi.</summary>
    public bool FollowDirectoryLinks { get; init; }

    /// <summary>Bir motor kesin tespit bildirdiğinde kalan (daha pahalı) motorlar atlansın mı.</summary>
    public bool StopOnFirstDetection { get; init; } = true;

    /// <summary>Sezgisel puanların toplamı bu eşiğe ulaşırsa dosya "Şüpheli" sayılır.</summary>
    public int SuspiciousScoreThreshold { get; init; } = 60;

    /// <summary>Özette ayrıntısıyla tutulacak en fazla sorun kaydı (bellek koruması). Sayaçlar her zaman tamdır.</summary>
    public int MaxRecordedIssues { get; init; } = 1000;

    /// <summary><c>true</c> ise "bilinen temiz" tarama önbelleği atlanır ve dosya tüm motorlarla yeniden taranır.</summary>
    public bool BypassCache { get; init; }

    /// <summary>Ayarların tutarlılığını doğrular.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Geçersiz bir değer varsa.</exception>
    public void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxDegreeOfParallelism, 1, nameof(MaxDegreeOfParallelism));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxDegreeOfParallelism, 64, nameof(MaxDegreeOfParallelism));
        ArgumentOutOfRangeException.ThrowIfNegative(MaxFileSizeBytes, nameof(MaxFileSizeBytes));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(PerEngineTimeout, TimeSpan.Zero, nameof(PerEngineTimeout));
        ArgumentOutOfRangeException.ThrowIfLessThan(SuspiciousScoreThreshold, 1, nameof(SuspiciousScoreThreshold));
        ArgumentOutOfRangeException.ThrowIfNegative(MaxRecordedIssues, nameof(MaxRecordedIssues));
        ArgumentNullException.ThrowIfNull(Exclusions, nameof(Exclusions));
    }
}
