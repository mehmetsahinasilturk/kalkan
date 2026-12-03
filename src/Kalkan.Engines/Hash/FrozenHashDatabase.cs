using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using Kalkan.Core.Hashing;

namespace Kalkan.Engines.Hash;

/// <summary>
/// Bellekte tutulan, oluşturulduktan sonra değişmeyen hash veritabanı.
/// </summary>
/// <remarks>
/// <see cref="FrozenDictionary{TKey, TValue}"/> okuma için optimize edilmiştir ve kilitsiz olarak
/// paralel okunabilir. Güncelleme gerektiğinde yeni bir örnek oluşturulup atomik olarak değiştirilir
/// (3. Aşamadaki güncelleyici bu modeli kullanacak).
/// </remarks>
public sealed class FrozenHashDatabase : IHashDatabase
{
    private readonly FrozenDictionary<Sha256Hash, HashSignature> _signatures;

    internal FrozenHashDatabase(IEnumerable<KeyValuePair<Sha256Hash, HashSignature>> signatures)
        => _signatures = signatures.ToFrozenDictionary();

    /// <inheritdoc/>
    public int Count => _signatures.Count;

    /// <summary>Kaynaklara göre imza sayıları (rapor ve "db info" komutu için).</summary>
    public IReadOnlyDictionary<string, int> CountBySource()
        => _signatures.Values
            .GroupBy(s => s.Source, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

    /// <inheritdoc/>
    public bool TryLookup(Sha256Hash hash, [NotNullWhen(true)] out HashSignature? signature)
        => _signatures.TryGetValue(hash, out signature);
}
