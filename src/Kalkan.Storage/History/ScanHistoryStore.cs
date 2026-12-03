using System.Globalization;
using Kalkan.Core.Detection;
using Kalkan.Core.Scanning;
using Microsoft.Data.Sqlite;

namespace Kalkan.Storage.History;

/// <summary>Bir tehdit için uygulanan işlem.</summary>
public enum ThreatAction
{
    /// <summary>Yalnızca raporlandı.</summary>
    Reported = 0,

    /// <summary>Karantinaya alındı.</summary>
    Quarantined = 1,

    /// <summary>Karantinaya alınamadı (kilitli, korumalı yol vb.).</summary>
    QuarantineFailed = 2,
}

/// <summary>Geçmişteki bir taramanın özeti.</summary>
public sealed record ScanHistoryEntry(
    long Id,
    DateTimeOffset StartedAt,
    TimeSpan Duration,
    string Roots,
    string Engines,
    long FilesScanned,
    long FilesSkipped,
    long BytesScanned,
    long EngineErrors,
    int ThreatCount,
    bool WasCancelled);

/// <summary>Geçmişteki bir taramada bulunan tehdit.</summary>
public sealed record ScanHistoryThreat(
    string Path,
    string? Sha256,
    string Verdict,
    string? ThreatName,
    Severity Severity,
    string? Engine,
    ThreatAction Action);

/// <summary>
/// Tarama geçmişini saklar. Kullanıcı "geçen hafta ne bulundu, ne yapıldı" sorusunu buradan yanıtlar.
/// </summary>
/// <remarks>Temiz dosyalar kaydedilmez; yalnızca özet ve tehditler tutulur.</remarks>
public sealed class ScanHistoryStore
{
    private readonly KalkanDatabase _database;

    /// <summary>Verilen veritabanı üzerinde çalışan bir depo oluşturur.</summary>
    public ScanHistoryStore(KalkanDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        _database = database;
    }

    /// <summary>Bir taramayı ve tehditlerini kaydeder.</summary>
    /// <param name="summary">Tarama özeti.</param>
    /// <param name="roots">Taranan kök yollar.</param>
    /// <param name="engines">Çalışan motorlar.</param>
    /// <param name="actions">Tehdit yolu → uygulanan işlem. Listede olmayan tehditler <see cref="ThreatAction.Reported"/> sayılır.</param>
    /// <returns>Taramanın kimliği.</returns>
    public long Record(
        ScanSummary summary,
        IEnumerable<string> roots,
        IEnumerable<string> engines,
        IReadOnlyDictionary<string, ThreatAction>? actions = null)
    {
        ArgumentNullException.ThrowIfNull(summary);
        ArgumentNullException.ThrowIfNull(roots);
        ArgumentNullException.ThrowIfNull(engines);

        using SqliteConnection connection = _database.OpenConnection();
        using SqliteTransaction transaction = connection.BeginTransaction();

        long scanId;
        using (SqliteCommand insertScan = connection.CreateCommand())
        {
            insertScan.Transaction = transaction;
            insertScan.CommandText = """
                INSERT INTO scans (started_at, duration_ms, roots, engines, files_scanned, files_skipped,
                                   bytes_scanned, engine_errors, threat_count, was_cancelled)
                VALUES ($started, $duration, $roots, $engines, $scanned, $skipped, $bytes, $errors, $threats, $cancelled)
                RETURNING id;
                """;
            insertScan.Parameters.AddWithValue("$started", summary.StartedAt.ToString("O", CultureInfo.InvariantCulture));
            insertScan.Parameters.AddWithValue("$duration", (long)summary.Duration.TotalMilliseconds);
            insertScan.Parameters.AddWithValue("$roots", string.Join(" | ", roots));
            insertScan.Parameters.AddWithValue("$engines", string.Join(", ", engines));
            insertScan.Parameters.AddWithValue("$scanned", summary.FilesScanned);
            insertScan.Parameters.AddWithValue("$skipped", summary.FilesSkipped);
            insertScan.Parameters.AddWithValue("$bytes", summary.BytesScanned);
            insertScan.Parameters.AddWithValue("$errors", summary.EngineErrors);
            insertScan.Parameters.AddWithValue("$threats", summary.Threats.Count);
            insertScan.Parameters.AddWithValue("$cancelled", summary.WasCancelled ? 1 : 0);
            scanId = Convert.ToInt64(insertScan.ExecuteScalar(), CultureInfo.InvariantCulture);
        }

        using (SqliteCommand insertThreat = connection.CreateCommand())
        {
            insertThreat.Transaction = transaction;
            insertThreat.CommandText = """
                INSERT INTO scan_threats (scan_id, path, sha256, verdict, threat_name, severity, engine, action)
                VALUES ($scan, $path, $sha256, $verdict, $name, $severity, $engine, $action);
                """;
            insertThreat.Parameters.AddWithValue("$scan", scanId);
            SqliteParameter path = insertThreat.Parameters.Add("$path", SqliteType.Text);
            SqliteParameter sha256 = insertThreat.Parameters.Add("$sha256", SqliteType.Text);
            SqliteParameter verdict = insertThreat.Parameters.Add("$verdict", SqliteType.Text);
            SqliteParameter name = insertThreat.Parameters.Add("$name", SqliteType.Text);
            SqliteParameter severity = insertThreat.Parameters.Add("$severity", SqliteType.Integer);
            SqliteParameter engine = insertThreat.Parameters.Add("$engine", SqliteType.Text);
            SqliteParameter action = insertThreat.Parameters.Add("$action", SqliteType.Text);

            foreach (FileScanResult threat in summary.Threats)
            {
                path.Value = threat.Path;
                sha256.Value = (object?)threat.Sha256?.ToString() ?? DBNull.Value;
                verdict.Value = threat.Verdict.ToString();
                name.Value = (object?)threat.ThreatName ?? DBNull.Value;
                severity.Value = (int)threat.MaxSeverity;
                engine.Value = (object?)threat.PrimaryDetection?.EngineName ?? DBNull.Value;
                action.Value = (actions is not null && actions.TryGetValue(threat.Path, out ThreatAction a) ? a : ThreatAction.Reported).ToString();
                insertThreat.ExecuteNonQuery();
            }
        }

        transaction.Commit();
        return scanId;
    }

    /// <summary>En yeni taramaları döndürür.</summary>
    public IReadOnlyList<ScanHistoryEntry> ListRecent(int limit)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(limit, 1);
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, started_at, duration_ms, roots, engines, files_scanned, files_skipped,
                   bytes_scanned, engine_errors, threat_count, was_cancelled
            FROM scans ORDER BY id DESC LIMIT $limit;
            """;
        command.Parameters.AddWithValue("$limit", limit);
        using SqliteDataReader reader = command.ExecuteReader();
        var entries = new List<ScanHistoryEntry>();
        while (reader.Read())
        {
            entries.Add(new ScanHistoryEntry(
                reader.GetInt64(0),
                DateTimeOffset.Parse(reader.GetString(1), CultureInfo.InvariantCulture),
                TimeSpan.FromMilliseconds(reader.GetInt64(2)),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetInt64(5),
                reader.GetInt64(6),
                reader.GetInt64(7),
                reader.GetInt64(8),
                reader.GetInt32(9),
                reader.GetInt64(10) != 0));
        }

        return entries;
    }

    /// <summary>Bir taramanın tehditlerini döndürür.</summary>
    public IReadOnlyList<ScanHistoryThreat> GetThreats(long scanId)
    {
        using SqliteConnection connection = _database.OpenConnection();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT path, sha256, verdict, threat_name, severity, engine, action
            FROM scan_threats WHERE scan_id = $scan ORDER BY id;
            """;
        command.Parameters.AddWithValue("$scan", scanId);
        using SqliteDataReader reader = command.ExecuteReader();
        var threats = new List<ScanHistoryThreat>();
        while (reader.Read())
        {
            threats.Add(new ScanHistoryThreat(
                reader.GetString(0),
                reader.IsDBNull(1) ? null : reader.GetString(1),
                reader.GetString(2),
                reader.IsDBNull(3) ? null : reader.GetString(3),
                (Severity)reader.GetInt32(4),
                reader.IsDBNull(5) ? null : reader.GetString(5),
                Enum.Parse<ThreatAction>(reader.GetString(6))));
        }

        return threats;
    }
}
