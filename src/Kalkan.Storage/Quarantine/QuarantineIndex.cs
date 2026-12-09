using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Kalkan.Core.Hashing;
using Microsoft.Data.Sqlite;

namespace Kalkan.Storage.Quarantine;

/// <summary>Bir karantina kaydının şifre çözme ve geri yükleme için gereken gizli alanları.</summary>
internal sealed record QuarantineSecrets(byte[] Key, byte[] Iv, FileAttributes Attributes, DateTime CreationTimeUtc, DateTime LastWriteTimeUtc);

/// <summary>Karantina dizininin SQLite tablosu üzerindeki işlemleri.</summary>
internal sealed class QuarantineIndex
{
    private const string SelectColumns =
        "id, original_path, sha256, length, threat_name, engine, quarantined_at, status, status_changed_at";

    private static readonly byte[] s_dpapiPrefix = Encoding.ASCII.GetBytes("DP01");
    private static readonly byte[] s_dpapiEntropy = Encoding.UTF8.GetBytes("Kalkan.Quarantine.Key.v2");

    private readonly KalkanDatabase _database;

    public QuarantineIndex(KalkanDatabase database)
    {
        _database = database;
    }

    public void Insert(QuarantineItem item, QuarantineSecrets secrets)
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO quarantine (id, original_path, sha256, length, threat_name, engine, quarantined_at,
                                    key, iv, attributes, creation_time, last_write_time, status)
            VALUES ($id, $path, $sha256, $length, $threat, $engine, $at, $key, $iv, $attributes, $created, $written, $status);
            """;
        command.Parameters.AddWithValue("$id", item.Id);
        command.Parameters.AddWithValue("$path", item.OriginalPath);
        command.Parameters.AddWithValue("$sha256", item.Sha256.ToString());
        command.Parameters.AddWithValue("$length", item.Length);
        command.Parameters.AddWithValue("$threat", item.ThreatName);
        command.Parameters.AddWithValue("$engine", (object?)item.Engine ?? DBNull.Value);
        command.Parameters.AddWithValue("$at", Format(item.QuarantinedAt));
        command.Parameters.AddWithValue("$key", ProtectKey(secrets.Key));
        command.Parameters.AddWithValue("$iv", secrets.Iv);
        command.Parameters.AddWithValue("$attributes", (int)secrets.Attributes);
        command.Parameters.AddWithValue("$created", secrets.CreationTimeUtc.ToString("O", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$written", secrets.LastWriteTimeUtc.ToString("O", CultureInfo.InvariantCulture));
        command.Parameters.AddWithValue("$status", item.Status.ToString());
        command.ExecuteNonQuery();
    }

    public void Remove(string id)
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM quarantine WHERE id = $id;";
        command.Parameters.AddWithValue("$id", id);
        command.ExecuteNonQuery();
    }

    /// <summary>Durumu günceller. Silinen öğenin anahtarı da sıfırlanır; kasa dosyası bir şekilde kalsa bile çözülemez.</summary>
    public void SetStatus(string id, QuarantineStatus status, DateTimeOffset changedAt)
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = status == QuarantineStatus.Deleted
            ? "UPDATE quarantine SET status = $status, status_changed_at = $at, key = zeroblob(32) WHERE id = $id;"
            : "UPDATE quarantine SET status = $status, status_changed_at = $at WHERE id = $id;";
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$status", status.ToString());
        command.Parameters.AddWithValue("$at", Format(changedAt));
        command.ExecuteNonQuery();
    }

    public IReadOnlyList<QuarantineItem> List(bool includeInactive)
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = includeInactive
            ? $"SELECT {SelectColumns} FROM quarantine ORDER BY quarantined_at DESC;"
            : $"SELECT {SelectColumns} FROM quarantine WHERE status = 'Active' ORDER BY quarantined_at DESC;";
        using SqliteDataReader reader = command.ExecuteReader();
        var items = new List<QuarantineItem>();
        while (reader.Read())
        {
            items.Add(ReadItem(reader));
        }

        return items;
    }

    /// <summary>Tam kimlik veya benzersiz bir önekle (en az 4 karakter) öğeyi bulur.</summary>
    /// <exception cref="QuarantineException">Önek birden çok öğeyle eşleşirse.</exception>
    public QuarantineItem? Find(string idOrPrefix)
    {
        string prefix = idOrPrefix.Trim().ToLowerInvariant();
        if (prefix.Length < 4 || !prefix.All(char.IsAsciiHexDigit))
        {
            return null;
        }

        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = $"SELECT {SelectColumns} FROM quarantine WHERE id >= $prefix AND id < $upper ORDER BY id LIMIT 2;";
        command.Parameters.AddWithValue("$prefix", prefix);
        command.Parameters.AddWithValue("$upper", prefix + "~"); // '~' tüm onaltılık karakterlerden büyüktür.
        using SqliteDataReader reader = command.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        QuarantineItem item = ReadItem(reader);
        if (reader.Read())
        {
            throw new QuarantineException($"'{idOrPrefix}' birden çok karantina öğesiyle eşleşiyor; daha uzun bir kimlik verin.");
        }

        return item;
    }

    public QuarantineSecrets GetSecrets(string id)
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT key, iv, attributes, creation_time, last_write_time FROM quarantine WHERE id = $id;";
        command.Parameters.AddWithValue("$id", id);
        using SqliteDataReader reader = command.ExecuteReader();
        if (!reader.Read())
        {
            throw new QuarantineException($"Karantina kaydı bulunamadı: {id}");
        }

        return new QuarantineSecrets(
            UnprotectKey((byte[])reader.GetValue(0)),
            (byte[])reader.GetValue(1),
            (FileAttributes)reader.GetInt32(2),
            DateTime.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
            DateTime.Parse(reader.GetString(4), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));
    }

    private static byte[] ProtectKey(byte[] rawKey)
    {
        if (!OperatingSystem.IsWindows())
        {
            return rawKey;
        }

        byte[] protectedBytes = ProtectedData.Protect(rawKey, s_dpapiEntropy, DataProtectionScope.CurrentUser);
        byte[] result = new byte[s_dpapiPrefix.Length + protectedBytes.Length];
        s_dpapiPrefix.CopyTo(result, 0);
        protectedBytes.CopyTo(result, s_dpapiPrefix.Length);
        return result;
    }

    private static byte[] UnprotectKey(byte[] storedKey)
    {
        if (OperatingSystem.IsWindows()
            && storedKey.Length > s_dpapiPrefix.Length
            && storedKey.AsSpan(0, s_dpapiPrefix.Length).SequenceEqual(s_dpapiPrefix))
        {
            try
            {
                return ProtectedData.Unprotect(storedKey[s_dpapiPrefix.Length..], s_dpapiEntropy, DataProtectionScope.CurrentUser);
            }
            catch (CryptographicException ex)
            {
                throw new QuarantineException($"Karantina anahtarı çözülemedi (DPAPI): {ex.Message}", ex);
            }
        }

        // Geriye dönük uyumluluk: KALKANQ1 döneminden kalan ham 32 baytlık anahtarlar.
        return storedKey;
    }

    private static QuarantineItem ReadItem(SqliteDataReader reader) => new(
        reader.GetString(0),
        reader.GetString(1),
        Sha256Hash.Parse(reader.GetString(2)),
        reader.GetInt64(3),
        reader.GetString(4),
        reader.IsDBNull(5) ? null : reader.GetString(5),
        DateTimeOffset.Parse(reader.GetString(6), CultureInfo.InvariantCulture),
        Enum.Parse<QuarantineStatus>(reader.GetString(7)),
        reader.IsDBNull(8) ? null : DateTimeOffset.Parse(reader.GetString(8), CultureInfo.InvariantCulture));

    private static string Format(DateTimeOffset value) => value.ToString("O", CultureInfo.InvariantCulture);
}
