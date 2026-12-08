namespace Kalkan.Core.Detection;

/// <summary>Bir dosya için tüm motorların sonuçları birleştirildikten sonra verilen nihai karar.</summary>
public enum Verdict
{
    /// <summary>Hiçbir motor bir şey bulmadı.</summary>
    Clean = 0,

    /// <summary>Kesin tespit yok, ancak sezgisel puan eşiği aştı.</summary>
    Suspicious = 1,

    /// <summary>En az bir motor kesin tespit bildirdi.</summary>
    Malicious = 2,

    /// <summary>Dosya taranmadı (erişim reddi, kilitli dosya, boyut sınırı, bulut yer tutucusu...).</summary>
    Skipped = 3,

    /// <summary>Tüm motorlar hata verdi veya içerik motorları taramayı tamamlayamadı; dosyanın durumu bilinmiyor.</summary>
    Error = 4,
}

/// <summary>Bir dosya taramasının motor kapsamı (tehdit kararından bağımsızdır).</summary>
public enum ScanCoverage
{
    /// <summary>Çalıştırılan tüm motorlar taramayı eksiksiz tamamladı.</summary>
    Complete = 0,

    /// <summary>En az bir motor hata verdi veya kapsam dışı kaldı (kısmi kapsama; önbelleğe alınmaz).</summary>
    Partial = 1,

    /// <summary>Hiçbir içerik motoru taramayı tamamlayamadı; sonuç güvenilir değil.</summary>
    Failed = 2,
}
