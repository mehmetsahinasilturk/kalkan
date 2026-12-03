using System.Security.Cryptography;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Engines.Hash;
using Kalkan.Storage;
using Kalkan.Storage.History;
using Kalkan.Storage.Signatures;
using Kalkan.Tests.TestSupport;
using Microsoft.Data.Sqlite;

namespace Kalkan.Tests.Storage;

/// <summary>SQLite şeması, kalıcı hash imzaları ve tarama geçmişi.</summary>
public sealed class DatabaseTests : IDisposable
{
    private readonly TempDirectory _temp = new();
    private readonly KalkanDatabase _database;

    public DatabaseTests()
    {
        _database = KalkanDatabase.Open(Path.Combine(_temp.Path, "kalkan.db"));
    }

    public void Dispose()
    {
        _database.ReleasePooledConnections();
        _temp.Dispose();
    }

    private static string HashOf(string text) => Sha256Hash.FromBytes(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text))).ToString();

    [Fact]
    public void Open_creates_current_schema_and_is_idempotent()
    {
        using (SqliteConnection connection = _database.OpenConnection())
        {
            DatabaseSchema.GetVersion(connection).ShouldBe(DatabaseSchema.CurrentVersion);
        }

        KalkanDatabase reopened = KalkanDatabase.Open(_database.FilePath);
        using SqliteConnection again = reopened.OpenConnection();
        DatabaseSchema.GetVersion(again).ShouldBe(DatabaseSchema.CurrentVersion);
    }

    [Fact]
    public void Newer_schema_is_refused_instead_of_corrupted()
    {
        using (SqliteConnection connection = _database.OpenConnection())
        using (SqliteCommand command = connection.CreateCommand())
        {
            command.CommandText = "PRAGMA user_version = 99;";
            command.ExecuteNonQuery();
        }

        Should.Throw<InvalidOperationException>(() => KalkanDatabase.Open(_database.FilePath))
            .Message.ShouldContain("yeni");
    }

    [Fact]
    public void Import_stores_signatures_and_lookup_finds_them()
    {
        var store = new HashSignatureStore(_database);
        string[] lines =
        [
            "# yorum",
            $"{HashOf("a")};Test.A;Critical",
            $"{HashOf("b")}",
            "gecersiz satir",
            $"{HashOf("a")};Test.A.Tekrar",
        ];

        HashImportResult result = store.ImportLines(lines, "user:liste.txt");

        result.Added.ShouldBe(2);
        result.Duplicates.ShouldBe(1);
        result.Invalid.ShouldBe(1);

        using var lookup = new SqliteHashDatabase(_database);
        lookup.Count.ShouldBe(2);
        lookup.TryLookup(Sha256Hash.Parse(HashOf("a")), out HashSignature? a).ShouldBeTrue();
        a!.ThreatName.ShouldBe("Test.A", "ilk kayıt korunur, sonraki tekrar onu ezemez");
        a.Severity.ShouldBe(Severity.Critical);
        a.Source.ShouldBe("user:liste.txt");
        lookup.TryLookup(Sha256Hash.Parse(HashOf("b")), out HashSignature? b).ShouldBeTrue();
        b!.ThreatName.ShouldBe(HashDatabaseBuilder.DefaultThreatName);
        lookup.TryLookup(Sha256Hash.Parse(HashOf("c")), out _).ShouldBeFalse();
    }

    [Fact]
    public void Remove_source_deletes_only_that_source()
    {
        var store = new HashSignatureStore(_database);
        store.ImportLines([HashOf("1"), HashOf("2")], "user:x.txt");
        store.ImportLines([HashOf("3")], "user:y.txt");

        store.RemoveSource("user:x.txt").ShouldBe(2);

        KeyValuePair<string, int> remaining = store.CountBySource().ShouldHaveSingleItem();
        remaining.Key.ShouldBe("user:y.txt");
        remaining.Value.ShouldBe(1);
    }

    [Fact]
    public async Task Parallel_lookups_are_thread_safe()
    {
        var store = new HashSignatureStore(_database);
        string[] hashes = [.. Enumerable.Range(0, 500).Select(i => HashOf("öğe" + i))];
        store.ImportLines(hashes, "user:buyuk.txt");
        using var lookup = new SqliteHashDatabase(_database);

        int[] found = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
            hashes.Count(h => lookup.TryLookup(Sha256Hash.Parse(h), out HashSignature? _)))));

        found.ShouldAllBe(count => count == 500);
    }

    [Fact]
    public void Composite_database_prefers_builtins_over_user_lists()
    {
        var store = new HashSignatureStore(_database);
        store.ImportLines([$"{BuiltInSignatures.HarmlessTestSha256};Kullanici.Adi;Critical"], "user:ezme.txt");
        using var sqlite = new SqliteHashDatabase(_database);
        var composite = new CompositeHashDatabase([new HashDatabaseBuilder().AddBuiltIns().Build(), sqlite]);

        composite.TryLookup(BuiltInSignatures.HarmlessTestSha256, out HashSignature? signature).ShouldBeTrue();

        signature!.ThreatName.ShouldBe(BuiltInSignatures.HarmlessTestThreatName);
        signature.Source.ShouldBe(BuiltInSignatures.Source);
    }

    [Fact]
    public void History_records_scan_threats_and_actions()
    {
        var store = new ScanHistoryStore(_database);
        Sha256Hash hash = BuiltInSignatures.HarmlessTestSha256;
        var threat = new FileScanResult(@"C:\veri\t.txt", 10, hash, Verdict.Malicious,
            [new EngineFinding("Hash", EngineResult.Detected("Kalkan.Test.X", Severity.Low))]);
        var summary = new ScanSummary(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(3), 42, 1, 4096, 0, [threat], [], 0, false);

        long id = store.Record(summary, [@"C:\veri"], ["Hash (2 imza)"],
            new Dictionary<string, ThreatAction> { [@"C:\veri\t.txt"] = ThreatAction.Quarantined });

        ScanHistoryEntry entry = store.ListRecent(5).ShouldHaveSingleItem();
        entry.Id.ShouldBe(id);
        entry.FilesScanned.ShouldBe(42);
        entry.ThreatCount.ShouldBe(1);
        entry.Roots.ShouldBe(@"C:\veri");

        ScanHistoryThreat recorded = store.GetThreats(id).ShouldHaveSingleItem();
        recorded.ThreatName.ShouldBe("Kalkan.Test.X");
        recorded.Action.ShouldBe(ThreatAction.Quarantined);
        recorded.Sha256.ShouldBe(hash.ToString());
    }
}
