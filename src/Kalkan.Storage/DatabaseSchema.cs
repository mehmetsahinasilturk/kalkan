using Microsoft.Data.Sqlite;

namespace Kalkan.Storage;

/// <summary>Veritabanı şeması ve ileri yönlü geçişler.</summary>
internal static class DatabaseSchema
{
    /// <summary>Kodun beklediği şema sürümü.</summary>
    public const int CurrentVersion = 3;

    /// <summary>
    /// Sürüm 1.
    /// <list type="bullet">
    /// <item><c>hash_signatures</c>: SHA-256 (32 bayt BLOB) birincil anahtar, <c>WITHOUT ROWID</c> ile kayıt başına ek indeks yok.</item>
    /// <item><c>scans</c> / <c>scan_threats</c>: tarama geçmişi.</item>
    /// <item><c>quarantine</c>: karantina kasasındaki öğelerin dizini (anahtar, özgün yol, durum).</item>
    /// </list>
    /// </summary>
    private const string Version1 = """
        CREATE TABLE hash_signatures (
            sha256      BLOB    NOT NULL PRIMARY KEY CHECK (length(sha256) = 32),
            threat_name TEXT    NOT NULL,
            severity    INTEGER NOT NULL,
            source      TEXT    NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX ix_hash_signatures_source ON hash_signatures (source);

        CREATE TABLE scans (
            id              INTEGER PRIMARY KEY,
            started_at      TEXT    NOT NULL,
            duration_ms     INTEGER NOT NULL,
            roots           TEXT    NOT NULL,
            engines         TEXT    NOT NULL,
            files_scanned   INTEGER NOT NULL,
            files_skipped   INTEGER NOT NULL,
            bytes_scanned   INTEGER NOT NULL,
            engine_errors   INTEGER NOT NULL,
            threat_count    INTEGER NOT NULL,
            was_cancelled   INTEGER NOT NULL
        );

        CREATE TABLE scan_threats (
            id          INTEGER PRIMARY KEY,
            scan_id     INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
            path        TEXT    NOT NULL,
            sha256      TEXT,
            verdict     TEXT    NOT NULL,
            threat_name TEXT,
            severity    INTEGER NOT NULL,
            engine      TEXT,
            action      TEXT    NOT NULL
        );
        CREATE INDEX ix_scan_threats_scan ON scan_threats (scan_id);

        CREATE TABLE quarantine (
            id               TEXT    NOT NULL PRIMARY KEY,
            original_path    TEXT    NOT NULL,
            sha256           TEXT    NOT NULL,
            length           INTEGER NOT NULL,
            threat_name      TEXT    NOT NULL,
            engine           TEXT,
            quarantined_at   TEXT    NOT NULL,
            key              BLOB    NOT NULL,
            iv               BLOB    NOT NULL,
            attributes       INTEGER NOT NULL,
            creation_time    TEXT    NOT NULL,
            last_write_time  TEXT    NOT NULL,
            status           TEXT    NOT NULL,
            status_changed_at TEXT
        );
        CREATE INDEX ix_quarantine_status ON quarantine (status);
        """;

    /// <summary>
    /// Sürüm 2 (3. Aşama): <c>update_state</c>, her güncelleme kaynağının son durumunu tutar
    /// (sürüm/ETag, son deneme ve son başarı zamanı, sonuç, kayıt sayısı).
    /// </summary>
    private const string Version2 = """
        CREATE TABLE update_state (
            source        TEXT    NOT NULL PRIMARY KEY,
            version       TEXT,
            etag          TEXT,
            last_attempt  TEXT,
            last_success  TEXT,
            status        TEXT    NOT NULL,
            message       TEXT,
            item_count    INTEGER
        );
        """;

    /// <summary>
    /// Sürüm 3 (7. Aşama): <c>scan_cache</c>, "temiz" sonuç önbelleği. Anahtar yoldur; boyut, son yazma zamanı ve
    /// imza/kural damgası eşleşmezse kayıt yok sayılır.
    /// </summary>
    private const string Version3 = """
        CREATE TABLE scan_cache (
            path        TEXT    NOT NULL PRIMARY KEY COLLATE NOCASE,
            length      INTEGER NOT NULL,
            write_ticks INTEGER NOT NULL,
            sha256      BLOB    NOT NULL CHECK (length(sha256) = 32),
            stamp       TEXT    NOT NULL,
            cached_at   INTEGER NOT NULL
        ) WITHOUT ROWID;
        """;

    private static readonly string[] s_migrations = [Version1, Version2, Version3];

    /// <summary>Şemayı güncel sürüme getirir.</summary>
    /// <exception cref="InvalidOperationException">Veritabanı bu Kalkan sürümünden daha yeni bir şemaya sahipse.</exception>
    public static void Migrate(SqliteConnection connection)
    {
        int version = GetVersion(connection);
        if (version > CurrentVersion)
        {
            throw new InvalidOperationException(
                $"Veritabanı şema sürümü ({version}) bu Kalkan sürümünün desteklediğinden ({CurrentVersion}) yeni. Kalkan'ı güncelleyin.");
        }

        for (int next = version + 1; next <= CurrentVersion; next++)
        {
            using SqliteTransaction transaction = connection.BeginTransaction();
            using SqliteCommand command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = s_migrations[next - 1] + $"\nPRAGMA user_version = {next};";
            command.ExecuteNonQuery();
            transaction.Commit();
        }
    }

    /// <summary>Mevcut şema sürümünü okur.</summary>
    public static int GetVersion(SqliteConnection connection)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "PRAGMA user_version;";
        return Convert.ToInt32(command.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
    }
}
