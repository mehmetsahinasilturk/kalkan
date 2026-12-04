using System.Globalization;
using Microsoft.Data.Sqlite;

namespace Kalkan.Storage.Updates;

/// <summary>Bir güncelleme kaynağının son çalışmasının sonucu.</summary>
public enum UpdateStatus
{
    /// <summary>Yeni içerik indirildi, doğrulandı ve etkinleştirildi.</summary>
    Updated,

    /// <summary>Kaynakta yeni bir şey yok.</summary>
    UpToDate,

    /// <summary>Çalıştırılmadı (yapılandırılmamış veya çok erken).</summary>
    Skipped,

    /// <summary>Başarısız; önceki içerik yerinde kaldı.</summary>
    Failed,
}

/// <summary>Bir güncelleme kaynağının kalıcı durumu.</summary>
/// <param name="Source">Kaynak adı (ör. "yara-forge").</param>
/// <param name="Version">Etkin içeriğin sürümü (ör. sürüm etiketi).</param>
/// <param name="ETag">Son başarılı indirmenin HTTP ETag değeri.</param>
/// <param name="LastAttempt">Son deneme.</param>
/// <param name="LastSuccess">Son başarılı (güncellendi veya güncel) çalışma.</param>
/// <param name="Status">Son çalışmanın sonucu.</param>
/// <param name="Message">Kullanıcıya gösterilecek açıklama.</param>
/// <param name="ItemCount">Etkin içerikteki kayıt/kural sayısı.</param>
public sealed record UpdateState(
    string Source,
    string? Version,
    string? ETag,
    DateTimeOffset? LastAttempt,
    DateTimeOffset? LastSuccess,
    UpdateStatus Status,
    string? Message,
    long? ItemCount);

/// <summary>Güncelleme kaynaklarının durumunu SQLite'ta saklar.</summary>
public sealed class UpdateStateStore
{
    private readonly KalkanDatabase _database;

    /// <summary>Verilen veritabanı üzerinde çalışan bir depo oluşturur.</summary>
    public UpdateStateStore(KalkanDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        _database = database;
    }

    /// <summary>Kaynağın durumu; hiç çalışmadıysa <c>null</c>.</summary>
    public UpdateState? Get(string source)
    {
        ArgumentException.ThrowIfNullOrEmpty(source);
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT source, version, etag, last_attempt, last_success, status, message, item_count
            FROM update_state WHERE source = $source;
            """;
        command.Parameters.AddWithValue("$source", source);
        using SqliteDataReader reader = command.ExecuteReader();
        return reader.Read() ? Read(reader) : null;
    }

    /// <summary>Tüm kaynakların durumu.</summary>
    public IReadOnlyList<UpdateState> GetAll()
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT source, version, etag, last_attempt, last_success, status, message, item_count
            FROM update_state ORDER BY source;
            """;
        using SqliteDataReader reader = command.ExecuteReader();
        var states = new List<UpdateState>();
        while (reader.Read())
        {
            states.Add(Read(reader));
        }

        return states;
    }

    /// <summary>Durumu yazar (ekler veya günceller).</summary>
    public void Save(UpdateState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO update_state (source, version, etag, last_attempt, last_success, status, message, item_count)
            VALUES ($source, $version, $etag, $attempt, $success, $status, $message, $count)
            ON CONFLICT (source) DO UPDATE SET
                version = excluded.version, etag = excluded.etag, last_attempt = excluded.last_attempt,
                last_success = excluded.last_success, status = excluded.status, message = excluded.message,
                item_count = excluded.item_count;
            """;
        command.Parameters.AddWithValue("$source", state.Source);
        command.Parameters.AddWithValue("$version", (object?)state.Version ?? DBNull.Value);
        command.Parameters.AddWithValue("$etag", (object?)state.ETag ?? DBNull.Value);
        command.Parameters.AddWithValue("$attempt", (object?)Format(state.LastAttempt) ?? DBNull.Value);
        command.Parameters.AddWithValue("$success", (object?)Format(state.LastSuccess) ?? DBNull.Value);
        command.Parameters.AddWithValue("$status", state.Status.ToString());
        command.Parameters.AddWithValue("$message", (object?)state.Message ?? DBNull.Value);
        command.Parameters.AddWithValue("$count", (object?)state.ItemCount ?? DBNull.Value);
        command.ExecuteNonQuery();
    }

    private static UpdateState Read(SqliteDataReader reader) => new(
        reader.GetString(0),
        reader.IsDBNull(1) ? null : reader.GetString(1),
        reader.IsDBNull(2) ? null : reader.GetString(2),
        Parse(reader, 3),
        Parse(reader, 4),
        Enum.Parse<UpdateStatus>(reader.GetString(5)),
        reader.IsDBNull(6) ? null : reader.GetString(6),
        reader.IsDBNull(7) ? null : reader.GetInt64(7));

    private static DateTimeOffset? Parse(SqliteDataReader reader, int ordinal)
        => reader.IsDBNull(ordinal) ? null : DateTimeOffset.Parse(reader.GetString(ordinal), CultureInfo.InvariantCulture);

    private static string? Format(DateTimeOffset? value) => value?.ToString("O", CultureInfo.InvariantCulture);
}
