using System.Security.Cryptography;
using System.Text;
using Kalkan.Core.Hashing;
using Kalkan.Storage;
using Kalkan.Storage.Quarantine;
using Kalkan.Tests.TestSupport;
using Microsoft.Data.Sqlite;

namespace Kalkan.Tests.Storage;

/// <summary>
/// FAZ 7: KALKANQ2 (parçalı AES-256-GCM + AAD), DPAPI anahtar koruması, bozulma/kesme reddi ve KALKANQ1 geriye dönük uyumluluk testleri.
/// </summary>
public sealed class QuarantineV2Tests : IDisposable
{
    private readonly TempDirectory _temp = new();
    private readonly TempDirectory _work = new();
    private readonly KalkanDatabase _database;
    private readonly QuarantineVault _vault;

    public QuarantineV2Tests()
    {
        _database = KalkanDatabase.Open(Path.Combine(_temp.Path, "kalkan.db"));
        _vault = new QuarantineVault(Path.Combine(_temp.Path, "vault"), _database);
    }

    public void Dispose()
    {
        _database.ReleasePooledConnections();
        _temp.Dispose();
        _work.Dispose();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task New_quarantine_uses_KALKANQ2_multi_chunk_and_protects_key_with_dpapi()
    {
        // > 64 KB (3 parça) veri ile çoklu parça AES-256-GCM gidiş-dönüşünü doğrula.
        byte[] original = RandomNumberGenerator.GetBytes(150_000);
        string src = _work.WriteFile("buyuk.bin", original);

        QuarantineItem item = await _vault.QuarantineAsync(new QuarantineRequest(src, "Test.Threat", "Test"), cancellationToken: Ct);

        string vaultFile = Path.Combine(_vault.Directory, item.Id + QuarantineVault.VaultFileExtension);
        byte[] header = new byte[8];
        await using (var fs = File.OpenRead(vaultFile))
        {
            await fs.ReadExactlyAsync(header, Ct);
        }

        Encoding.ASCII.GetString(header).ShouldBe("KALKANQ2");

        if (OperatingSystem.IsWindows())
        {
            using SqliteConnection conn = _database.OpenConnection();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT key FROM quarantine WHERE id = $id;";
            cmd.Parameters.AddWithValue("$id", item.Id);
            byte[] storedKey = (byte[])cmd.ExecuteScalar()!;
            storedKey.Length.ShouldBeGreaterThan(32);
            Encoding.ASCII.GetString(storedKey, 0, 4).ShouldBe("DP01");
        }

        string restored = await _vault.RestoreAsync(item.Id, cancellationToken: Ct);
        restored.ShouldBe(src);
        (await File.ReadAllBytesAsync(restored, Ct)).ShouldBe(original);
    }

    [Fact]
    public async Task Tampered_KALKANQ2_file_fails_gcm_auth_and_never_writes_to_destination()
    {
        string src = _work.WriteFile("onemli.dat", "gizli icerik 1234567890");
        QuarantineItem item = await _vault.QuarantineAsync(new QuarantineRequest(src, "Test.Tamper", "Test"), cancellationToken: Ct);

        string vaultFile = Path.Combine(_vault.Directory, item.Id + QuarantineVault.VaultFileExtension);
        byte[] bytes = await File.ReadAllBytesAsync(vaultFile, Ct);
        bytes[^1] ^= 0xFF; // Son baytı boz.
        await File.WriteAllBytesAsync(vaultFile, bytes, Ct);

        QuarantineException ex = await Should.ThrowAsync<QuarantineException>(() => _vault.RestoreAsync(item.Id, cancellationToken: Ct));
        ex.Message.ShouldContain("AES-GCM");
        File.Exists(src).ShouldBeFalse("Bütünlüğü doğrulanmamış veri hedef dizine yazılmamalı.");
    }

    [Fact]
    public async Task Truncated_KALKANQ2_file_is_rejected_and_leaves_destination_untouched()
    {
        byte[] original = RandomNumberGenerator.GetBytes(80_000); // 2 parça
        string src = _work.WriteFile("kesik.bin", original);
        QuarantineItem item = await _vault.QuarantineAsync(new QuarantineRequest(src, "Test.Truncate", "Test"), cancellationToken: Ct);

        string vaultFile = Path.Combine(_vault.Directory, item.Id + QuarantineVault.VaultFileExtension);
        byte[] bytes = await File.ReadAllBytesAsync(vaultFile, Ct);
        await File.WriteAllBytesAsync(vaultFile, bytes[..(bytes.Length / 2)], Ct);

        await Should.ThrowAsync<QuarantineException>(() => _vault.RestoreAsync(item.Id, cancellationToken: Ct));
        File.Exists(src).ShouldBeFalse();
    }

    [Fact]
    public async Task Legacy_KALKANQ1_file_with_plaintext_db_key_still_restores_cleanly()
    {
        byte[] original = Encoding.UTF8.GetBytes("eski-karantina-v1-icerik");
        Sha256Hash sha = Sha256Hash.FromBytes(SHA256.HashData(original));
        string id = Guid.NewGuid().ToString("N");
        byte[] key = RandomNumberGenerator.GetBytes(AesCtrTransform.KeySize);
        byte[] iv = RandomNumberGenerator.GetBytes(AesCtrTransform.IvSize);
        string dest = Path.Combine(_work.Path, "eski-geri-yukleme.txt");

        // KALKANQ1 kasa dosyasını sentetik olarak oluştur.
        byte[] cipher = [.. original];
        using (var ctr = new AesCtrTransform(key, iv))
        {
            ctr.Transform(cipher);
        }

        string vaultFile = Path.Combine(_vault.Directory, id + QuarantineVault.VaultFileExtension);
        await using (var fs = File.Create(vaultFile))
        {
            await fs.WriteAsync(Encoding.ASCII.GetBytes("KALKANQ1"), Ct);
            await fs.WriteAsync(cipher, Ct);
        }

        // Eski düz 32 baytlık anahtar satırını doğrudan SQLite'a yaz.
        using (SqliteConnection conn = _database.OpenConnection())
        using (SqliteCommand cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                INSERT INTO quarantine (id, original_path, sha256, length, threat_name, engine, quarantined_at,
                                        key, iv, attributes, creation_time, last_write_time, status)
                VALUES ($id, $path, $sha256, $length, 'Legacy.Test', 'Hash', '2026-01-01T00:00:00.0000000+00:00',
                        $key, $iv, 0, '2026-01-01T00:00:00.0000000Z', '2026-01-01T00:00:00.0000000Z', 'Active');
                """;
            cmd.Parameters.AddWithValue("$id", id);
            cmd.Parameters.AddWithValue("$path", dest);
            cmd.Parameters.AddWithValue("$sha256", sha.ToString());
            cmd.Parameters.AddWithValue("$length", original.Length);
            cmd.Parameters.AddWithValue("$key", key);
            cmd.Parameters.AddWithValue("$iv", iv);
            cmd.ExecuteNonQuery();
        }

        string restored = await _vault.RestoreAsync(id, cancellationToken: Ct);
        restored.ShouldBe(dest);
        (await File.ReadAllBytesAsync(restored, Ct)).ShouldBe(original);
    }
}