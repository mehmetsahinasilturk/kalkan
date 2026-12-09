using Kalkan.Core.Detection;

namespace Kalkan.Core.Engines;

/// <summary>Bir motorun tek bir hedef için verdiği sonucun türü.</summary>
public enum EngineResultKind
{
    /// <summary>Motor bir şey bulmadı.</summary>
    Clean = 0,

    /// <summary>Kesin tespit (imza, hash veya kural eşleşmesi).</summary>
    Detected = 1,

    /// <summary>Puanlı şüphe (sezgisel analiz). Orkestratör puanları toplayıp eşikle karşılaştırır.</summary>
    Suspicious = 2,

    /// <summary>Motor bu hedefi tarayamadı (hata, zaman aşımı).</summary>
    Failed = 3,

    /// <summary>
    /// Hedef bu motorun kapsamı dışında (ör. ClamAV akış sınırını aşan dosya). Hata değildir;
    /// ama raporda "bu motorla tarandı" denmemesi için <see cref="Clean"/>'den ayrı tutulur.
    /// </summary>
    NotScanned = 4,
}

/// <summary>Bir motorun tek bir hedef için ürettiği sonuç.</summary>
/// <param name="Kind">Sonuç türü.</param>
/// <param name="ThreatName">Tespit adı (ör. "Kalkan.Test.EICAR"). Yalnızca <see cref="EngineResultKind.Detected"/> için dolu.</param>
/// <param name="Severity">Risk seviyesi.</param>
/// <param name="Score">Sezgisel puan (0-100). Yalnızca <see cref="EngineResultKind.Suspicious"/> için anlamlı.</param>
/// <param name="Reasons">Şüphe gerekçeleri (ör. "Yazılabilir+çalıştırılabilir section").</param>
/// <param name="Message">Ek bilgi veya hata mesajı.</param>
public sealed record EngineResult(
    EngineResultKind Kind,
    string? ThreatName = null,
    Severity Severity = Severity.None,
    int Score = 0,
    IReadOnlyList<string>? Reasons = null,
    string? Message = null)
{
    /// <summary>Temiz sonuç (paylaşılan tek örnek).</summary>
    public static EngineResult Clean { get; } = new(EngineResultKind.Clean);

    /// <summary>Kesin tespit sonucu oluşturur.</summary>
    public static EngineResult Detected(string threatName, Severity severity, string? message = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(threatName);
        return new EngineResult(EngineResultKind.Detected, threatName, severity, Message: message);
    }

    /// <summary>Puanlı şüphe sonucu oluşturur.</summary>
    public static EngineResult Suspicious(int score, IReadOnlyList<string> reasons)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(score);
        return new EngineResult(EngineResultKind.Suspicious, Severity: Severity.Medium, Score: score, Reasons: reasons);
    }

    /// <summary>Hata sonucu oluşturur.</summary>
    public static EngineResult Failed(string message)
        => new(EngineResultKind.Failed, Message: message);

    /// <summary>Kapsam dışı (taranmadı) sonucu oluşturur.</summary>
    public static EngineResult NotScanned(string reason)
        => new(EngineResultKind.NotScanned, Message: reason);
}

/// <summary>Bir motor adı ile o motorun sonucunu ve maliyet sınıfını eşleştirir.</summary>
public sealed record EngineFinding(string EngineName, EngineResult Result, EngineCost Cost = EngineCost.Expensive);
