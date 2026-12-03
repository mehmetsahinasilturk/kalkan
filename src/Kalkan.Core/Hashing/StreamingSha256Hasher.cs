using System.Buffers;
using System.Security.Cryptography;

namespace Kalkan.Core.Hashing;

/// <summary>
/// Akışı 1 MB'lık parçalarla okuyarak SHA-256 hesaplar.
/// </summary>
/// <remarks>
/// <see cref="SHA256.HashData(Stream)"/> yerine kendi döngümüzü kullanıyoruz çünkü
/// çok büyük dosyalarda (ör. 4 GB ISO) her parça arasında iptal isteğini kontrol edebilmeliyiz.
/// Tampon <see cref="ArrayPool{T}"/>'tan kiralanır; paralel taramada GC baskısı oluşmaz.
/// </remarks>
public sealed class StreamingSha256Hasher : IFileHasher
{
    /// <summary>Okuma tamponu boyutu.</summary>
    public const int BufferSize = 1024 * 1024;

    /// <inheritdoc/>
    public async ValueTask<Sha256Hash> ComputeSha256Async(Stream content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);

        using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            int read;
            while ((read = await content.ReadAsync(buffer.AsMemory(0, BufferSize), cancellationToken)) > 0)
            {
                hasher.AppendData(buffer, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        return Sha256Hash.FromBytes(hasher.GetHashAndReset());
    }
}
