using Kalkan.Core.Hashing;

namespace Kalkan.Storage.Quarantine;

/// <summary>Karantina öğesinin durumu.</summary>
public enum QuarantineStatus
{
    /// <summary>Kasada duruyor.</summary>
    Active = 0,

    /// <summary>Kullanıcı tarafından geri yüklendi.</summary>
    Restored = 1,

    /// <summary>Kullanıcı onayıyla kalıcı olarak silindi.</summary>
    Deleted = 2,
}

/// <summary>Karantinaya alma isteği.</summary>
/// <param name="Path">Karantinaya alınacak dosya.</param>
/// <param name="ThreatName">Tespit adı.</param>
/// <param name="Engine">Tespit eden motor.</param>
/// <param name="ExpectedSha256">
/// Tarama sırasında hesaplanan özet. Verilirse ve dosya o andan sonra değişmişse işlem iptal edilir
/// (taranmamış bir içeriği "zararlı" diye taşımamak için).
/// </param>
public sealed record QuarantineRequest(string Path, string ThreatName, string? Engine, Sha256Hash? ExpectedSha256 = null);

/// <summary>Karantina dizinindeki bir kayıt.</summary>
public sealed record QuarantineItem(
    string Id,
    string OriginalPath,
    Sha256Hash Sha256,
    long Length,
    string ThreatName,
    string? Engine,
    DateTimeOffset QuarantinedAt,
    QuarantineStatus Status,
    DateTimeOffset? StatusChangedAt)
{
    /// <summary>Kullanıcıya gösterilen kısa kimlik (ilk 8 karakter).</summary>
    public string ShortId => Id[..8];
}

/// <summary>Karantina işleminin beklenen (kullanıcıya anlatılabilir) bir nedenle başarısız olması.</summary>
public sealed class QuarantineException : Exception
{
    /// <summary>Boş oluşturucu.</summary>
    public QuarantineException()
    {
    }

    /// <summary>Mesajla oluşturur.</summary>
    public QuarantineException(string message)
        : base(message)
    {
    }

    /// <summary>Mesaj ve iç istisnayla oluşturur.</summary>
    public QuarantineException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
