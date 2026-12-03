using System.Diagnostics.CodeAnalysis;
using Kalkan.Core.Hashing;

namespace Kalkan.Engines.Hash;

/// <summary>
/// Bilinen zararlı SHA-256 özetlerinin salt okunur deposu.
/// </summary>
/// <remarks>
/// 1. Aşamada bellekte (<see cref="FrozenHashDatabase"/>), 2. Aşamada SQLite + Bloom filtresi ile uygulanacak.
/// Motor yalnızca bu arayüzü bildiği için depolama değişikliği motoru etkilemez.
/// Uygulamalar eşzamanlı okumaya karşı güvenli olmalıdır.
/// </remarks>
public interface IHashDatabase
{
    /// <summary>Kayıtlı imza sayısı.</summary>
    int Count { get; }

    /// <summary>Özet veritabanında varsa imzayı döndürür.</summary>
    bool TryLookup(Sha256Hash hash, [NotNullWhen(true)] out HashSignature? signature);
}
