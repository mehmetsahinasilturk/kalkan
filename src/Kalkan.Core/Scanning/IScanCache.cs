using Kalkan.Core.Hashing;

namespace Kalkan.Core.Scanning;

/// <summary>
/// "Bu dosya bu imza/kural sürümüyle temiz çıktı" bilgisini saklar; değişmemiş dosyalar yeniden okunmaz.
/// </summary>
/// <remarks>
/// Anahtar: tam yol + boyut + son yazma zamanı. Önbellek yalnızca imza/kural kümesinin damgasıyla (<see cref="Stamp"/>)
/// geçerlidir; güncelleme veya motor değişimi damgayı değiştirir ve tüm kayıtlar geçersiz olur.
/// Yalnızca temiz sonuçlar saklanır; tehdit ve hata sonuçları her seferinde yeniden değerlendirilir.
/// </remarks>
public interface IScanCache
{
    /// <summary>Önbelleğin geçerli olduğu imza/kural kümesinin damgası.</summary>
    string Stamp { get; }

    /// <summary>Dosya aynı boyut ve zamanla bu damgada temiz bulunduysa <c>true</c>.</summary>
    bool IsKnownClean(string path, long length, long lastWriteUtcTicks, out Sha256Hash hash);

    /// <summary>Temiz sonucu kaydeder.</summary>
    void RecordClean(string path, long length, long lastWriteUtcTicks, Sha256Hash hash);
}
