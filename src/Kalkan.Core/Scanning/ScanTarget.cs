using Kalkan.Core.Hashing;

namespace Kalkan.Core.Scanning;

/// <summary>
/// Motorlara verilen taranacak nesne. Disk üzerindeki bir dosya, bellekteki bir tampon
/// veya (2. Aşamadan itibaren) bir arşivin içindeki bir girdi olabilir.
/// </summary>
/// <remarks>
/// SHA-256 önceden hesaplanmıştır. İçerik gerektiğinde <see cref="OpenRead"/> ile yeniden açılır;
/// böylece içeriğe ihtiyaç duymayan motorlar (hash) dosyayı hiç okumaz.
/// </remarks>
public sealed class ScanTarget
{
    private readonly Func<Stream> _openRead;

    /// <summary>Yeni bir hedef oluşturur.</summary>
    /// <param name="displayPath">Raporlarda gösterilecek yol veya ad.</param>
    /// <param name="filePath">Disk üzerindeki tam yol; bellekteki içerik için <c>null</c>.</param>
    /// <param name="length">Bayt cinsinden boyut.</param>
    /// <param name="sha256">İçeriğin SHA-256 özeti.</param>
    /// <param name="openRead">Her çağrıda içeriğin başından okunabilen yeni bir akış döndüren fabrika.</param>
    public ScanTarget(string displayPath, string? filePath, long length, Sha256Hash sha256, Func<Stream> openRead)
    {
        ArgumentException.ThrowIfNullOrEmpty(displayPath);
        ArgumentNullException.ThrowIfNull(openRead);
        ArgumentOutOfRangeException.ThrowIfNegative(length);

        DisplayPath = displayPath;
        FilePath = filePath;
        Length = length;
        Sha256 = sha256;
        _openRead = openRead;
    }

    /// <summary>Raporlarda gösterilecek yol veya ad.</summary>
    public string DisplayPath { get; }

    /// <summary>Disk üzerindeki tam yol; bellekteki içerik için <c>null</c>.</summary>
    public string? FilePath { get; }

    /// <summary>Bayt cinsinden boyut.</summary>
    public long Length { get; }

    /// <summary>İçeriğin SHA-256 özeti.</summary>
    public Sha256Hash Sha256 { get; }

    /// <summary>İçeriği baştan okumak için yeni bir akış açar. Çağıran akışı kapatmakla sorumludur.</summary>
    public Stream OpenRead() => _openRead();
}
