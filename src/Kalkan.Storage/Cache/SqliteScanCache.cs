using System.Collections.Concurrent;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Microsoft.Data.Sqlite;

namespace Kalkan.Storage.Cache;

/// <summary>
/// <see cref="IScanCache"/>'in SQLite uygulaması. Yazmalar toplu yapılır (her dosya için ayrı işlem açmak
/// milyonlarca dosyalık taramayı yavaşlatırdı); okuma anlık yapılır.
/// </summary>
public sealed class SqliteScanCache : IScanCache
{
    /// <summary>Bir kaydın en uzun geçerlilik süresi. Eski kayıtlar yok sayılır ve temizlenir.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(30);

    private const int BatchSize = 200;

    private readonly KalkanDatabase _database;
    private readonly TimeProvider _time;
    private readonly ConcurrentQueue<Entry> _pending = new();
    private readonly Lock _flushGate = new();

    /// <summary>Verilen damgayla çalışan bir önbellek oluşturur.</summary>
    /// <param name="database">Veritabanı.</param>
    /// <param name="stamp">İmza/kural kümesinin damgası; değişirse eski kayıtlar geçersiz olur.</param>
    /// <param name="time">Test için zaman sağlayıcısı.</param>
    public SqliteScanCache(KalkanDatabase database, string stamp, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(database);
        ArgumentException.ThrowIfNullOrEmpty(stamp);
        _database = database;
        Stamp = stamp;
        _time = time ?? TimeProvider.System;
    }

    /// <inheritdoc/>
    public string Stamp { get; }

    /// <inheritdoc/>
    public bool IsKnownClean(string path, long length, long lastWriteUtcTicks, out Sha256Hash hash)
    {
        hash = default;
        try
        {
            using SqliteConnection connection = _database.OpenReadOnlyConnection();
            using SqliteCommand command = connection.CreateCommand();
            command.CommandText = """
                SELECT sha256 FROM scan_cache
                WHERE path = $path AND length = $length AND write_ticks = $ticks AND stamp = $stamp AND cached_at >= $minAge;
                """;
            command.Parameters.AddWithValue("$path", path);
            command.Parameters.AddWithValue("$length", length);
            command.Parameters.AddWithValue("$ticks", lastWriteUtcTicks);
            command.Parameters.AddWithValue("$stamp", Stamp);
            command.Parameters.AddWithValue("$minAge", _time.GetUtcNow().Add(-MaxAge).ToUnixTimeSeconds());
            if (command.ExecuteScalar() is byte[] { Length: Sha256Hash.ByteLength } bytes)
            {
                hash = Sha256Hash.FromBytes(bytes);
                return true;
            }
        }
        catch (SqliteException)
        {
            // Önbellek yalnızca hızlandırıcıdır: okunamıyorsa dosya normal şekilde taranır.
        }

        return false;
    }

    /// <inheritdoc/>
    public void RecordClean(string path, long length, long lastWriteUtcTicks, Sha256Hash hash)
    {
        _pending.Enqueue(new Entry(path, length, lastWriteUtcTicks, hash));
        if (_pending.Count >= BatchSize)
        {
            Flush();
        }
    }

    /// <summary>Bekleyen kayıtları tek işlemde yazar.</summary>
    public void Flush()
    {
        if (_pending.IsEmpty)
        {
            return;
        }

        lock (_flushGate)
        {
            try
            {
                using SqliteConnection connection = _database.OpenConnection();
                using SqliteTransaction transaction = connection.BeginTransaction();
                using SqliteCommand command = connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText = """
                    INSERT INTO scan_cache (path, length, write_ticks, sha256, stamp, cached_at)
                    VALUES ($path, $length, $ticks, $sha, $stamp, $now)
                    ON CONFLICT(path) DO UPDATE SET length = $length, write_ticks = $ticks, sha256 = $sha, stamp = $stamp, cached_at = $now;
                    """;
                SqliteParameter path = command.Parameters.Add("$path", SqliteType.Text);
                SqliteParameter length = command.Parameters.Add("$length", SqliteType.Integer);
                SqliteParameter ticks = command.Parameters.Add("$ticks", SqliteType.Integer);
                SqliteParameter sha = command.Parameters.Add("$sha", SqliteType.Blob);
                command.Parameters.AddWithValue("$stamp", Stamp);
                command.Parameters.AddWithValue("$now", _time.GetUtcNow().ToUnixTimeSeconds());
                byte[] buffer = new byte[Sha256Hash.ByteLength];
                while (_pending.TryDequeue(out Entry entry))
                {
                    path.Value = entry.Path;
                    length.Value = entry.Length;
                    ticks.Value = entry.Ticks;
                    entry.Hash.WriteTo(buffer);
                    sha.Value = buffer.ToArray();
                    command.ExecuteNonQuery();
                }

                transaction.Commit();
            }
            catch (SqliteException)
            {
                // Kayıt kaybı yalnızca bir sonraki taramanın yavaş olması demektir.
            }
        }
    }

    /// <summary>Başka damgalı veya süresi dolmuş kayıtları siler. Silinen kayıt sayısını döndürür.</summary>
    public int Purge()
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM scan_cache WHERE stamp <> $stamp OR cached_at < $minAge;";
        command.Parameters.AddWithValue("$stamp", Stamp);
        command.Parameters.AddWithValue("$minAge", _time.GetUtcNow().Add(-MaxAge).ToUnixTimeSeconds());
        return command.ExecuteNonQuery();
    }

    /// <summary>Tüm kayıtları siler.</summary>
    public void Clear()
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM scan_cache;";
        command.ExecuteNonQuery();
    }

    private readonly record struct Entry(string Path, long Length, long Ticks, Sha256Hash Hash);
}
