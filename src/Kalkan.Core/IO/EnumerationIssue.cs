namespace Kalkan.Core.IO;

/// <summary>Dosya gezinme sırasında karşılaşılan durumun türü.</summary>
public enum EnumerationIssueKind
{
    /// <summary>Verilen kök yol yok.</summary>
    RootNotFound,

    /// <summary>Verilen yol geçersiz karakterler içeriyor.</summary>
    InvalidPath,

    /// <summary>Klasör listelenemedi: erişim reddedildi.</summary>
    AccessDenied,

    /// <summary>Klasör listelenirken G/Ç hatası (silinmiş klasör, ağ kesintisi...).</summary>
    IoError,

    /// <summary>Junction/sembolik bağlantı klasörü izlenmedi (döngü ve çift tarama koruması).</summary>
    DirectoryLinkSkipped,

    /// <summary>Bağlantı izlenirken zaten ziyaret edilmiş bir hedefe ulaşıldı (döngü).</summary>
    LinkLoopSkipped,

    /// <summary>Yalnızca bulutta duran dosya (OneDrive yer tutucusu); okumak indirmeyi tetikleyeceği için atlandı.</summary>
    CloudPlaceholderSkipped,
}

/// <summary>Dosya gezinme sırasında raporlanan durum.</summary>
public sealed record EnumerationIssue(string Path, EnumerationIssueKind Kind, string Message)
{
    /// <summary>Bu durum bir dosyanın atlanması anlamına geliyorsa <c>true</c>.</summary>
    public bool IsSkippedFile => Kind == EnumerationIssueKind.CloudPlaceholderSkipped;
}
