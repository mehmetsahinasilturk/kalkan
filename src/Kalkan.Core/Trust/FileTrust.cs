namespace Kalkan.Core.Trust;

/// <summary>Bir dosyanın dijital imza durumu.</summary>
public enum TrustLevel
{
    /// <summary>Değerlendirilmedi (PE değil, erişilemedi veya güven katmanı yok).</summary>
    Unknown = 0,

    /// <summary>İmzasız (ne gömülü imza ne katalog imzası).</summary>
    NotSigned = 1,

    /// <summary>İmza var ama geçersiz: dosya imzadan sonra değiştirilmiş, sertifika güvenilmez veya iptal edilmiş.</summary>
    InvalidSignature = 2,

    /// <summary>Güvenilir bir kök sertifikaya zincirlenen geçerli imza (Microsoft dışı yayıncı).</summary>
    TrustedPublisher = 3,

    /// <summary>Microsoft tarafından geçerli şekilde imzalanmış (gömülü veya Windows katalog imzası).</summary>
    MicrosoftSigned = 4,
}

/// <summary>Bir dosyanın güven değerlendirmesi.</summary>
/// <param name="Level">İmza durumu.</param>
/// <param name="Publisher">İmzalayan (sertifika konusundaki kuruluş veya ortak ad).</param>
/// <param name="ViaCatalog">İmza Windows katalog dosyasından mı geldi (sistem dosyalarının çoğu böyledir).</param>
public sealed record FileTrust(TrustLevel Level, string? Publisher = null, bool ViaCatalog = false)
{
    /// <summary>Değerlendirilmemiş durum (paylaşılan tek örnek).</summary>
    public static FileTrust Unknown { get; } = new(TrustLevel.Unknown);

    /// <summary>Geçerli imzalı mı (Microsoft veya başka güvenilir yayıncı).</summary>
    public bool IsValidlySigned => Level is TrustLevel.TrustedPublisher or TrustLevel.MicrosoftSigned;
}

/// <summary>
/// Dosyanın dijital imzasını değerlendirir. Windows'ta Authenticode + katalog doğrulaması (WinVerifyTrust) ile uygulanır.
/// </summary>
/// <remarks>Uygulamalar iş parçacığı güvenli olmalı ve ağ erişimi yapmamalıdır (iptal listesi yalnızca önbellekten).</remarks>
public interface IFileTrustProvider
{
    /// <summary>Dosyayı değerlendirir. Hata durumunda <see cref="FileTrust.Unknown"/> döner, istisna fırlatmaz.</summary>
    FileTrust Evaluate(string filePath);
}
