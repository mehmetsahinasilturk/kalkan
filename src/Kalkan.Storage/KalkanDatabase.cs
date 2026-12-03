using Microsoft.Data.Sqlite;

namespace Kalkan.Storage;

/// <summary>
/// Kalkan'ın SQLite veritabanı (<c>kalkan.db</c>): hash imzaları, tarama geçmişi ve karantina dizini.
/// </summary>
/// <remarks>
/// <para>
/// Her işlem kendi bağlantısını açar. Microsoft.Data.Sqlite bağlantıları havuzladığı için bu ucuzdur ve
/// iş parçacığı güvenliği sorununu ortadan kaldırır. WAL günlük kipi sayesinde bir yazar (ör. imza
/// güncellemesi) çalışırken okuyucular (tarama) beklemez.
/// </para>
/// <para>
/// Şema sürümü <c>PRAGMA user_version</c> ile izlenir. Geçişler yalnızca ileri yönlüdür ve tek bir
/// işlem (transaction) içinde uygulanır; yarım kalan geçiş veritabanını bozmaz.
/// </para>
/// </remarks>
public sealed class KalkanDatabase
{
    /// <summary>Varsayılan veritabanı dosya adı.</summary>
    public const string DefaultFileName = "kalkan.db";

    private readonly string _connectionString;
    private readonly string _readOnlyConnectionString;

    private KalkanDatabase(string path)
    {
        FilePath = path;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = true,
            DefaultTimeout = 30,
        }.ToString();
        _readOnlyConnectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadOnly,
            Cache = SqliteCacheMode.Private,
            Pooling = true,
            DefaultTimeout = 30,
        }.ToString();
    }

    /// <summary>Veritabanı dosyasının tam yolu.</summary>
    public string FilePath { get; }

    /// <summary>
    /// Veritabanını açar; yoksa oluşturur ve şemayı güncel sürüme getirir.
    /// </summary>
    /// <param name="path">Veritabanı dosyasının yolu.</param>
    public static KalkanDatabase Open(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string fullPath = Path.GetFullPath(path);
        string? directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var database = new KalkanDatabase(fullPath);
        using SqliteConnection connection = database.OpenConnection();
        DatabaseSchema.Migrate(connection);
        return database;
    }

    /// <summary>Okuma/yazma bağlantısı açar. Çağıran kapatmakla sorumludur.</summary>
    public SqliteConnection OpenConnection()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        ApplyPragmas(connection);
        return connection;
    }

    /// <summary>Salt okunur bağlantı açar (tarama sırasındaki aramalar için).</summary>
    public SqliteConnection OpenReadOnlyConnection()
    {
        var connection = new SqliteConnection(_readOnlyConnectionString);
        connection.Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "PRAGMA query_only = ON;";
        command.ExecuteNonQuery();
        return connection;
    }

    /// <summary>
    /// Havuzdaki boşta bağlantıları kapatır. Windows'ta veritabanı dosyasını silmeden veya taşımadan önce gerekir
    /// (açık tanıtıcı dosyayı kilitler).
    /// </summary>
    public void ReleasePooledConnections()
    {
        using (var connection = new SqliteConnection(_connectionString))
        {
            SqliteConnection.ClearPool(connection);
        }

        using (var connection = new SqliteConnection(_readOnlyConnectionString))
        {
            SqliteConnection.ClearPool(connection);
        }
    }

    private static void ApplyPragmas(SqliteConnection connection)
    {
        using SqliteCommand command = connection.CreateCommand();
        // WAL: eşzamanlı okuma; synchronous=NORMAL WAL ile güvenli ve hızlıdır;
        // foreign_keys SQLite'ta bağlantı başına açılmalıdır.
        command.CommandText = """
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            """;
        command.ExecuteNonQuery();
    }
}
