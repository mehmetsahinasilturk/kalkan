using Kalkan.Core.Scanning;

namespace Kalkan.Core.Engines;

/// <summary>Motorun göreli maliyeti. Orkestratör motorları ucuzdan pahalıya doğru çalıştırır.</summary>
public enum EngineCost
{
    /// <summary>Sabit zamanlı arama (ör. hash veritabanı).</summary>
    Cheap = 0,

    /// <summary>İçeriğin bir kısmını okur (ör. PE başlık analizi).</summary>
    Medium = 1,

    /// <summary>Tüm içeriği tarar (ör. YARA, ClamAV).</summary>
    Expensive = 2,
}

/// <summary>
/// Tüm tarama motorlarının uyguladığı sözleşme (Hash, ClamAV, YARA, Sezgisel...).
/// </summary>
/// <remarks>
/// Uygulamalar iş parçacığı güvenli olmalıdır: orkestratör aynı motoru paralel olarak
/// birden fazla dosya için çağırır. Motor istisna fırlatırsa orkestratör bunu yakalar ve
/// <see cref="EngineResultKind.Failed"/> olarak kaydeder; diğer motorlar çalışmaya devam eder.
/// </remarks>
public interface IScanEngine
{
    /// <summary>Raporlarda görünen kısa ad (ör. "Hash", "ClamAV").</summary>
    string Name { get; }

    /// <summary>Çalıştırma sırası için göreli maliyet.</summary>
    EngineCost Cost { get; }

    /// <summary>İmza/kural yükleme gibi tek seferlik hazırlık. Tarama başlamadan önce bir kez çağrılır.</summary>
    Task InitializeAsync(CancellationToken cancellationToken);

    /// <summary>Tek bir hedefi tarar.</summary>
    ValueTask<EngineResult> ScanAsync(ScanTarget target, CancellationToken cancellationToken);
}
