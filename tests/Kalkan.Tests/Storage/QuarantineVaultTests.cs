using System.Security.Cryptography;
using Kalkan.Core.Hashing;
using Kalkan.Engines.Hash;
using Kalkan.Storage;
using Kalkan.Storage.Quarantine;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Storage;

/// <summary>
/// Karantina kasası. Temel güvence: hiçbir hata yolunda kullanıcının dosyası kaybolmaz.
/// </summary>
public sealed class QuarantineVaultTests : IDisposable
{
    private readonly TempDirectory _home = new();
    private readonly TempDirectory _work = new();
    private readonly KalkanDatabase _database;
    private readonly QuarantineVault _vault;

    public QuarantineVaultTests()
    {
        _database = KalkanDatabase.Open(Path.Combine(_home.Path, "kalkan.db"));
        _vault = new QuarantineVault(Path.Combine(_home.Path, "quarantine"), _database);
    }

    public void Dispose()
    {
        _database.ReleasePooledConnections();
        _home.Dispose();
        _work.Dispose();
    }

    private static Sha256Hash HashOf(byte[] content) => Sha256Hash.FromBytes(SHA256.HashData(content));

    private Task<QuarantineItem> QuarantineAsync(string path, Sha256Hash? expected = null)
        => _vault.QuarantineAsync(new QuarantineRequest(path, "Kalkan.Test.X", "Hash", expected), cancellationToken: TestContext.Current.CancellationToken);

    [Fact]
    public async Task Quarantine_moves_file_into_encrypted_vault()
    {
        byte[] content = BuiltInSignatures.HarmlessTestBytes;
        string path = _work.WriteFile(@"indirilenler\ornek.exe", content);

        QuarantineItem item = await QuarantineAsync(path, HashOf(content));

        File.Exists(path).ShouldBeFalse("özgün dosya kasaya taşınmalı");
        string vaultFile = Path.Combine(_vault.Directory, item.Id + QuarantineVault.VaultFileExtension);
        byte[] stored = File.ReadAllBytes(vaultFile);
        stored.Length.ShouldBe(content.Length + 45);
        System.Text.Encoding.ASCII.GetString(stored, 8, stored.Length - 8).ShouldNotContain("KALKAN-HARMLESS", customMessage: "kasa içeriği düz metin olmamalı");

        item.OriginalPath.ShouldBe(path);
        item.Sha256.ShouldBe(HashOf(content));
        item.Status.ShouldBe(QuarantineStatus.Active);
        _vault.List().ShouldHaveSingleItem().Id.ShouldBe(item.Id);
    }

    [Fact]
    public async Task Restore_brings_back_identical_content_and_timestamps()
    {
        byte[] content = TestSamples.RandomBytes(3_000_000, seed: 11); // Birden çok tampon dolusu.
        string path = _work.WriteFile("buyuk.bin", content);
        var written = new DateTime(2024, 5, 6, 7, 8, 9, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(path, written);
        QuarantineItem item = await QuarantineAsync(path);

        string restored = await _vault.RestoreAsync(item.ShortId, cancellationToken: TestContext.Current.CancellationToken);

        restored.ShouldBe(path);
        File.ReadAllBytes(path).ShouldBe(content);
        File.GetLastWriteTimeUtc(path).ShouldBe(written);
        Directory.EnumerateFiles(_vault.Directory).ShouldBeEmpty("kasa dosyası geri yüklemeden sonra silinmeli");
        _vault.List().ShouldBeEmpty();
        _vault.List(includeInactive: true).ShouldHaveSingleItem().Status.ShouldBe(QuarantineStatus.Restored);
    }

    [Fact]
    public async Task Restore_refuses_to_overwrite_existing_file_unless_asked()
    {
        string path = _work.WriteFile("a.txt", "zararlı sanılan");
        QuarantineItem item = await QuarantineAsync(path);
        File.WriteAllText(path, "kullanıcının yeni dosyası");

        await Should.ThrowAsync<QuarantineException>(() => _vault.RestoreAsync(item.Id, cancellationToken: TestContext.Current.CancellationToken));
        File.ReadAllText(path).ShouldBe("kullanıcının yeni dosyası");

        string alternative = Path.Combine(_work.Path, "geri", "a.txt");
        (await _vault.RestoreAsync(item.Id, alternative, cancellationToken: TestContext.Current.CancellationToken)).ShouldBe(alternative);
        File.ReadAllText(alternative).ShouldBe("zararlı sanılan");
    }

    [Fact]
    public async Task Delete_is_permanent_and_only_for_active_items()
    {
        string path = _work.WriteFile("sil.txt", "x");
        QuarantineItem item = await QuarantineAsync(path);

        _vault.Delete(item.Id).Status.ShouldBe(QuarantineStatus.Deleted);

        Directory.EnumerateFiles(_vault.Directory).ShouldBeEmpty();
        _vault.List(includeInactive: true).ShouldHaveSingleItem().Status.ShouldBe(QuarantineStatus.Deleted);
        Should.Throw<QuarantineException>(() => _vault.Delete(item.Id));
        await Should.ThrowAsync<QuarantineException>(() => _vault.RestoreAsync(item.Id, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task File_changed_since_scan_is_not_quarantined()
    {
        string path = _work.WriteFile("degisen.txt", "taranan içerik");
        Sha256Hash scannedHash = HashOf(File.ReadAllBytes(path));
        File.WriteAllText(path, "sonradan değişmiş içerik");

        var ex = await Should.ThrowAsync<QuarantineException>(() => QuarantineAsync(path, scannedHash));

        ex.Message.ShouldContain("değişmiş");
        File.ReadAllText(path).ShouldBe("sonradan değişmiş içerik");
        Directory.EnumerateFiles(_vault.Directory).ShouldBeEmpty("yarım kalan kasa dosyası kalmamalı");
        _vault.List(includeInactive: true).ShouldBeEmpty();
    }

    [Fact]
    public async Task Locked_file_stays_in_place_and_nothing_is_left_behind()
    {
        string path = _work.WriteFile("kilitli.txt", "kilitli içerik");
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var ex = await Should.ThrowAsync<QuarantineException>(() => QuarantineAsync(path));
            ex.Message.ShouldContain("kullanımda");
        }

        File.ReadAllText(path).ShouldBe("kilitli içerik");
        Directory.EnumerateFiles(_vault.Directory).ShouldBeEmpty();
        _vault.List(includeInactive: true).ShouldBeEmpty();
    }

    [Fact]
    public async Task Undeletable_original_rolls_back_quarantine()
    {
        // Dosya okunabilir ama silinemez: başka bir süreç onu FileShare.Read ile açık tutuyor.
        string path = _work.WriteFile("silinemez.txt", "içerik");
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var ex = await Should.ThrowAsync<QuarantineException>(() => QuarantineAsync(path));
            ex.Message.ShouldContain("geri alındı");
        }

        File.ReadAllText(path).ShouldBe("içerik");
        Directory.EnumerateFiles(_vault.Directory).ShouldBeEmpty();
        _vault.List(includeInactive: true).ShouldBeEmpty();
    }

    [Fact]
    public async Task Read_only_file_can_be_quarantined_and_restored_read_only()
    {
        string path = _work.WriteFile("salt-okunur.txt", "ro");
        File.SetAttributes(path, FileAttributes.ReadOnly);
        QuarantineItem item = await QuarantineAsync(path);
        File.Exists(path).ShouldBeFalse();

        await _vault.RestoreAsync(item.Id, cancellationToken: TestContext.Current.CancellationToken);

        File.GetAttributes(path).HasFlag(FileAttributes.ReadOnly).ShouldBeTrue();
    }

    [Fact]
    public async Task Windows_directory_is_protected_unless_forced()
    {
        string windowsFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "kalkan-olmayan-dosya.dll");

        var ex = await Should.ThrowAsync<QuarantineException>(() => QuarantineAsync(windowsFile));

        ex.Message.ShouldContain("Korumalı");
        _vault.ProtectedPaths.IsProtected(windowsFile).ShouldBeTrue();
        _vault.ProtectedPaths.IsProtected(Path.Combine(_work.Path, "x.txt")).ShouldBeFalse();
    }

    [Fact]
    public async Task Kalkan_own_data_is_never_quarantined_even_when_forced()
    {
        var ex = await Should.ThrowAsync<QuarantineException>(() => _vault.QuarantineAsync(
            new QuarantineRequest(_database.FilePath, "x", null), allowProtectedPath: true, TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("Kalkan'ın kendi");
        File.Exists(_database.FilePath).ShouldBeTrue();
    }

    [Fact]
    public async Task Missing_file_is_reported()
    {
        var ex = await Should.ThrowAsync<QuarantineException>(() => QuarantineAsync(Path.Combine(_work.Path, "yok.txt")));
        ex.Message.ShouldContain("bulunamadı");
    }

    [Fact]
    public async Task Corrupted_vault_file_is_detected_on_restore()
    {
        string path = _work.WriteFile("bozulacak.txt", "orijinal içerik 123");
        QuarantineItem item = await QuarantineAsync(path);
        string vaultFile = Path.Combine(_vault.Directory, item.Id + QuarantineVault.VaultFileExtension);
        byte[] bytes = File.ReadAllBytes(vaultFile);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(vaultFile, bytes);

        var ex = await Should.ThrowAsync<QuarantineException>(() => _vault.RestoreAsync(item.Id, cancellationToken: TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("bozulmuş");
        File.Exists(path).ShouldBeFalse("bozuk içerik kullanıcının konumuna yazılmamalı");
        Directory.EnumerateFiles(_work.Path).ShouldBeEmpty("geçici geri yükleme dosyası kalmamalı");
        _vault.List().ShouldHaveSingleItem("öğe karantinada kalmaya devam eder");
    }

    [Fact]
    public async Task Short_id_prefix_lookup()
    {
        QuarantineItem item = await QuarantineAsync(_work.WriteFile("p.txt", "p"));

        _vault.Find(item.ShortId)!.Id.ShouldBe(item.Id);
        _vault.Find(item.Id.ToUpperInvariant())!.Id.ShouldBe(item.Id);
        _vault.Find("abc").ShouldBeNull("en az 4 karakter gerekir");
        _vault.Find("zzzz").ShouldBeNull();
    }
}
