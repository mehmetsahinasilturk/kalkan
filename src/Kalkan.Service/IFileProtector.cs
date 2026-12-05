namespace Kalkan.Service;

/// <summary>Gerçek zamanlı izleyicinin yeni veya değişen dosyayı verdiği hedef.</summary>
internal interface IFileProtector
{
    /// <summary>Dosyayı tarar ve gerekirse tepki verir. Dosya silinmiş olabilir; bu hata değildir.</summary>
    Task ProtectAsync(string path, CancellationToken cancellationToken);
}
