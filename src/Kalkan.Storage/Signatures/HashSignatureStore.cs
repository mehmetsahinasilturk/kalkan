using System.Globalization;
using Kalkan.Core.Detection;
using Kalkan.Engines.Hash;
using Microsoft.Data.Sqlite;

namespace Kalkan.Storage.Signatures;

/// <summary>
/// Kalıcı hash imzalarının yazma tarafı: içe aktarma, kaynak bazlı sayım ve silme.
/// </summary>
/// <remarks>
/// İçe aktarma tek bir işlem (transaction) içinde yapılır: dosyanın yarısı yüklenip kalanında hata çıkarsa
/// veritabanı değişmez. Aynı hash zaten kayıtlıysa mevcut kayıt korunur (<c>INSERT OR IGNORE</c>);
/// böylece sonradan gelen bir liste daha önceki bir tespit adını ezemez.
/// </remarks>
public sealed class HashSignatureStore
{
    private readonly KalkanDatabase _database;

    /// <summary>Verilen veritabanı üzerinde çalışan bir depo oluşturur.</summary>
    public HashSignatureStore(KalkanDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        _database = database;
    }

    /// <summary>Kayıtlı imza sayısı.</summary>
    public int Count()
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT count(*) FROM hash_signatures;";
        return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    /// <summary>Kaynak etiketine göre imza sayıları.</summary>
    public IReadOnlyDictionary<string, int> CountBySource()
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT source, count(*) FROM hash_signatures GROUP BY source ORDER BY source;";
        using SqliteDataReader reader = command.ExecuteReader();
        var result = new Dictionary<string, int>(StringComparer.Ordinal);
        while (reader.Read())
        {
            result[reader.GetString(0)] = reader.GetInt32(1);
        }

        return result;
    }

    /// <summary>
    /// Bir hash listesi dosyasını doğrular ve geçerli satırları veritabanına ekler.
    /// </summary>
    /// <param name="path">Liste dosyası (satır başına: <c>sha256[;ad[;seviye]]</c>).</param>
    /// <param name="source">Kaynak etiketi; <c>null</c> ise <c>user:&lt;dosya adı&gt;</c>.</param>
    /// <param name="defaultSeverity">Satırda seviye yoksa kullanılacak seviye.</param>
    public HashImportResult ImportFile(string path, string? source = null, Severity defaultSeverity = Severity.High)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return ImportLines(File.ReadLines(path), source ?? "user:" + Path.GetFileName(path), defaultSeverity);
    }

    /// <summary>Satırları tek işlemde içe aktarır.</summary>
    public HashImportResult ImportLines(IEnumerable<string> lines, string source, Severity defaultSeverity = Severity.High)
    {
        ArgumentNullException.ThrowIfNull(lines);
        ArgumentException.ThrowIfNullOrEmpty(source);

        using SqliteConnection connection = _database.OpenConnection();
        using SqliteTransaction transaction = connection.BeginTransaction();
        using SqliteCommand insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT OR IGNORE INTO hash_signatures (sha256, threat_name, severity, source)
            VALUES ($sha256, $name, $severity, $source);
            """;
        SqliteParameter hash = insert.Parameters.Add("$sha256", SqliteType.Blob);
        SqliteParameter name = insert.Parameters.Add("$name", SqliteType.Text);
        SqliteParameter severity = insert.Parameters.Add("$severity", SqliteType.Integer);
        SqliteParameter sourceParameter = insert.Parameters.Add("$source", SqliteType.Text);
        insert.Prepare();

        HashImportResult result = HashDatabaseBuilder.ReadLines(lines, source, defaultSeverity, signature =>
        {
            hash.Value = signature.Hash.ToByteArray();
            name.Value = signature.ThreatName;
            severity.Value = (int)signature.Severity;
            sourceParameter.Value = signature.Source;
            return insert.ExecuteNonQuery() == 1;
        });

        transaction.Commit();
        return result;
    }

    /// <summary>
    /// Önceden ayrıştırılmış imzaları tek işlemde ekler (güncelleyici beslemeleri için).
    /// Var olan hash'ler korunur.
    /// </summary>
    /// <returns>Eklenen ve zaten kayıtlı olan imza sayıları.</returns>
    public (int Added, int Duplicates) ImportSignatures(IEnumerable<HashSignature> signatures)
    {
        ArgumentNullException.ThrowIfNull(signatures);

        using SqliteConnection connection = _database.OpenConnection();
        using SqliteTransaction transaction = connection.BeginTransaction();
        using SqliteCommand insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT OR IGNORE INTO hash_signatures (sha256, threat_name, severity, source)
            VALUES ($sha256, $name, $severity, $source);
            """;
        SqliteParameter hash = insert.Parameters.Add("$sha256", SqliteType.Blob);
        SqliteParameter name = insert.Parameters.Add("$name", SqliteType.Text);
        SqliteParameter severity = insert.Parameters.Add("$severity", SqliteType.Integer);
        SqliteParameter source = insert.Parameters.Add("$source", SqliteType.Text);
        insert.Prepare();

        int added = 0, duplicates = 0;
        foreach (HashSignature signature in signatures)
        {
            hash.Value = signature.Hash.ToByteArray();
            name.Value = signature.ThreatName;
            severity.Value = (int)signature.Severity;
            source.Value = signature.Source;
            if (insert.ExecuteNonQuery() == 1)
            {
                added++;
            }
            else
            {
                duplicates++;
            }
        }

        transaction.Commit();
        return (added, duplicates);
    }

    /// <summary>Bir kaynağa ait imza sayısı.</summary>
    public int CountSource(string source)
    {
        ArgumentException.ThrowIfNullOrEmpty(source);
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT count(*) FROM hash_signatures WHERE source = $source;";
        command.Parameters.AddWithValue("$source", source);
        return Convert.ToInt32(command.ExecuteScalar(), CultureInfo.InvariantCulture);
    }

    /// <summary>Bir kaynağa ait tüm imzaları siler; silinen kayıt sayısını döndürür.</summary>
    public int RemoveSource(string source)
    {
        ArgumentException.ThrowIfNullOrEmpty(source);
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM hash_signatures WHERE source = $source;";
        command.Parameters.AddWithValue("$source", source);
        return command.ExecuteNonQuery();
    }
}
