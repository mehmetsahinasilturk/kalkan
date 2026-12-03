namespace Kalkan.Core.Detection;

/// <summary>Tespitin risk seviyesi. Sayısal değerler sıralama için kullanılır (büyük = daha tehlikeli).</summary>
public enum Severity
{
    /// <summary>Risk yok.</summary>
    None = 0,

    /// <summary>Düşük risk (ör. test dosyaları, istenmeyen olabilecek yazılım).</summary>
    Low = 1,

    /// <summary>Orta risk (ör. sezgisel şüphe).</summary>
    Medium = 2,

    /// <summary>Yüksek risk (bilinen zararlı).</summary>
    High = 3,

    /// <summary>Kritik (fidye yazılımı, rootkit vb.).</summary>
    Critical = 4,
}
