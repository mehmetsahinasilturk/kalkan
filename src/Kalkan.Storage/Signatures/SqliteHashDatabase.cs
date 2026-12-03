using System.Diagnostics.CodeAnalysis;
using Kalkan.Core.Detection;
using Kalkan.Core.Hashing;
using Kalkan.Engines.Hash;
using Microsoft.Data.Sqlite;

namespace Kalkan.Storage.Signatures;

/// <summary>
/// SQLite'taki <c>hash_signatures</c> tablosunu sorgulayan salt okunur hash veritabanı.
/// </summary>
/// <remarks>
/// <para>
/// Bellek: milyonlarca imza RAM'e yüklenmez; SQLite sayfa önbelleği yeterlidir. Arama birincil anahtar
/// üzerinden B-ağacı taramasıdır (mikrosaniyeler mertebesinde) ve tarama süresinde dosya okumaya göre
/// ihmal edilebilir.
/// </para>
/// <para>
/// İş parçacığı güvenliği: her iş parçacığı kendi bağlantısını ve hazırlanmış komutunu kullanır
/// (<see cref="ThreadLocal{T}"/>). SQLite bağlantıları iş parçacıkları arasında paylaşılmamalıdır.
/// </para>
/// <para>
/// Bloom filtresi (ADR 0005'te planlanan) şimdilik eklenmedi. Birincil anahtar aramasının, dosyanın
/// tamamını okuyup hash'lemeye göre ucuz olması beklenir; bu varsayım gerçek zamanlı korumada
/// (5. Aşama, 7. Aşama performans çalışması) ölçülerek yeniden değerlendirilecek.
/// </para>
/// </remarks>
public sealed class SqliteHashDatabase : IHashDatabase, IDisposable
{
    private readonly KalkanDatabase _database;
    private readonly ThreadLocal<LookupContext> _lookups;
    private bool _disposed;

    /// <summary>Veritabanını açar ve imza sayısını okur.</summary>
    public SqliteHashDatabase(KalkanDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        _database = database;
        _lookups = new ThreadLocal<LookupContext>(() => new LookupContext(_database.OpenReadOnlyConnection()), trackAllValues: true);
        Count = new HashSignatureStore(database).Count();
    }

    /// <summary>Açılış anındaki imza sayısı.</summary>
    public int Count { get; }

    /// <inheritdoc/>
    public bool TryLookup(Sha256Hash hash, [NotNullWhen(true)] out HashSignature? signature)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        LookupContext context = _lookups.Value!;
        context.HashParameter.Value = hash.ToByteArray();
        using SqliteDataReader reader = context.Command.ExecuteReader();
        if (!reader.Read())
        {
            signature = null;
            return false;
        }

        signature = new HashSignature(hash, reader.GetString(0), (Severity)reader.GetInt32(1), reader.GetString(2));
        return true;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (LookupContext context in _lookups.Values)
        {
            context.Dispose();
        }

        _lookups.Dispose();
    }

    /// <summary>İş parçacığına özel bağlantı ve hazırlanmış sorgu.</summary>
    private sealed class LookupContext : IDisposable
    {
        private readonly SqliteConnection _connection;

        public LookupContext(SqliteConnection connection)
        {
            _connection = connection;
            Command = connection.CreateCommand();
            Command.CommandText = "SELECT threat_name, severity, source FROM hash_signatures WHERE sha256 = $hash;";
            HashParameter = Command.Parameters.Add("$hash", SqliteType.Blob);
            Command.Prepare();
        }

        public SqliteCommand Command { get; }

        public SqliteParameter HashParameter { get; }

        public void Dispose()
        {
            Command.Dispose();
            _connection.Dispose();
        }
    }
}
