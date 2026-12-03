using System.Diagnostics.CodeAnalysis;
using Kalkan.Core.Hashing;

namespace Kalkan.Engines.Hash;

/// <summary>
/// Birden çok hash veritabanını sırayla sorgular; ilk eşleşme kazanır.
/// </summary>
/// <remarks>
/// Tipik sıra: yerleşik imzalar (bellekte) → kalıcı imzalar (SQLite) → komut satırında verilen geçici listeler.
/// Yerleşik imzalar önce sorgulandığı için kullanıcı listeleri onların adını veya seviyesini değiştiremez.
/// </remarks>
public sealed class CompositeHashDatabase : IHashDatabase
{
    private readonly IHashDatabase[] _databases;

    /// <summary>Verilen sırayla sorgulanan bir bileşik veritabanı oluşturur.</summary>
    public CompositeHashDatabase(IEnumerable<IHashDatabase> databases)
    {
        ArgumentNullException.ThrowIfNull(databases);
        _databases = [.. databases];
        if (_databases.Length == 0)
        {
            throw new ArgumentException("En az bir veritabanı gerekli.", nameof(databases));
        }
    }

    /// <summary>
    /// Alt veritabanlarındaki kayıtların toplamı. Aynı hash birden çok kaynakta varsa birden çok kez sayılır;
    /// bu değer yalnızca bilgilendirme amaçlıdır.
    /// </summary>
    public int Count => _databases.Sum(d => d.Count);

    /// <inheritdoc/>
    public bool TryLookup(Sha256Hash hash, [NotNullWhen(true)] out HashSignature? signature)
    {
        foreach (IHashDatabase database in _databases)
        {
            if (database.TryLookup(hash, out signature))
            {
                return true;
            }
        }

        signature = null;
        return false;
    }
}
