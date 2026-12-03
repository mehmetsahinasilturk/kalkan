namespace Kalkan.Core.Hashing;

/// <summary>
/// Bir akışın SHA-256 özetini hesaplar. Orkestratör her dosyayı yalnızca bir kez hash'ler
/// ve sonucu tüm motorlarla paylaşır; motorlar kendi başlarına hash hesaplamaz.
/// </summary>
public interface IFileHasher
{
    /// <summary>Akışı baştan sona okuyup SHA-256 özetini döndürür.</summary>
    ValueTask<Sha256Hash> ComputeSha256Async(Stream content, CancellationToken cancellationToken);
}
