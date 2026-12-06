using System.Security.Cryptography;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;
using Kalkan.Runtime;
using Kalkan.Service;
using Kalkan.Storage;
using Kalkan.Storage.Cache;
using Kalkan.Tests.TestSupport;
using Microsoft.Extensions.Time.Testing;

namespace Kalkan.Tests.Service;

/// <summary>7. Aşama: tarama önbelleği, fidye davranış dedektörü, USB izleyici ve yeni ayarlar.</summary>
public sealed class Phase7Tests : IDisposable
{
    private readonly TempDirectory _temp = new();
    private readonly KalkanDatabase _database;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));

    public Phase7Tests()
    {
        _database = KalkanDatabase.Open(Path.Combine(_temp.Path, "kalkan.db"));
    }

    public void Dispose()
    {
        _database.ReleasePooledConnections();
        _temp.Dispose();
    }

    private static Sha256Hash HashOf(byte b) => Sha256Hash.FromBytes(SHA256.HashData([b]));

    // ---- Önbellek ----

    [Fact]
    public void Cache_records_and_matches_only_same_length_and_time_and_stamp()
    {
        var cache = new SqliteScanCache(_database, "damga-1", _time);
        cache.RecordClean(@"C:\a\x.txt", 10, 100, HashOf(1));
        cache.Flush();

        cache.IsKnownClean(@"C:\A\X.TXT", 10, 100, out Sha256Hash hash).ShouldBeTrue();
        hash.ShouldBe(HashOf(1));
        cache.IsKnownClean(@"C:\a\x.txt", 11, 100, out _).ShouldBeFalse();
        cache.IsKnownClean(@"C:\a\x.txt", 10, 101, out _).ShouldBeFalse();

        var other = new SqliteScanCache(_database, "damga-2", _time);
        other.IsKnownClean(@"C:\a\x.txt", 10, 100, out _).ShouldBeFalse();
        other.Purge();
        cache.IsKnownClean(@"C:\a\x.txt", 10, 100, out _).ShouldBeFalse();
    }

    [Fact]
    public void Cache_entries_expire_after_thirty_days()
    {
        var cache = new SqliteScanCache(_database, "damga", _time);
        cache.RecordClean(@"C:\a\y.txt", 1, 1, HashOf(2));
        cache.Flush();
        _time.Advance(TimeSpan.FromDays(31));
        cache.IsKnownClean(@"C:\a\y.txt", 1, 1, out _).ShouldBeFalse();
    }

    [Fact]
    public async Task Orchestrator_skips_engines_for_unchanged_clean_file_and_rescans_after_change()
    {
        string file = _temp.WriteFile("belge.txt", "merhaba");
        var engine = new FakeEngine("Test");
        var orchestrator = new ScanOrchestrator([engine], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(TestContext.Current.CancellationToken);
        var cache = new SqliteScanCache(_database, "damga", _time);
        orchestrator.UseCache(cache);

        FileScanResult first = await orchestrator.ScanFileAsync(file, new ScanOptions(), TestContext.Current.CancellationToken);
        cache.Flush();
        FileScanResult second = await orchestrator.ScanFileAsync(file, new ScanOptions(), TestContext.Current.CancellationToken);

        first.Verdict.ShouldBe(Verdict.Clean);
        second.Verdict.ShouldBe(Verdict.Clean);
        engine.CallCount.ShouldBe(1);
        second.Sha256.ShouldBe(first.Sha256);

        await File.WriteAllTextAsync(file, "değişti!!", TestContext.Current.CancellationToken);
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddMinutes(5));
        await orchestrator.ScanFileAsync(file, new ScanOptions(), TestContext.Current.CancellationToken);
        engine.CallCount.ShouldBe(2);
    }

    [Fact]
    public async Task Orchestrator_does_not_cache_detections()
    {
        string file = _temp.WriteFile("kotu.bin", "x");
        var engine = FakeEngine.Detecting("Test", "Test.Threat");
        var orchestrator = new ScanOrchestrator([engine], new StreamingSha256Hasher());
        await orchestrator.InitializeAsync(TestContext.Current.CancellationToken);
        var cache = new SqliteScanCache(_database, "damga", _time);
        orchestrator.UseCache(cache);

        await orchestrator.ScanFileAsync(file, new ScanOptions(), TestContext.Current.CancellationToken);
        cache.Flush();
        FileScanResult again = await orchestrator.ScanFileAsync(file, new ScanOptions(), TestContext.Current.CancellationToken);

        again.Verdict.ShouldBe(Verdict.Malicious);
        engine.CallCount.ShouldBe(2);
    }

    // ---- Fidye dedektörü ----

    private static RansomwareDetector Detector(Func<string, bool>? encrypted = null, RansomwareSettings? settings = null)
        => new(settings ?? new RansomwareSettings(), encrypted ?? (_ => true));

    private static RansomwareAlert? Feed(RansomwareDetector detector, DateTimeOffset start, int count, Func<int, FileActivity> make)
    {
        RansomwareAlert? alert = null;
        for (int i = 0; i < count; i++)
        {
            alert ??= detector.Observe(make(i));
        }

        return alert;
    }

    [Fact]
    public void Mass_rename_to_encrypted_extension_with_high_entropy_alerts()
    {
        RansomwareDetector detector = Detector();
        DateTimeOffset t = _time.GetUtcNow();
        RansomwareAlert? alert = Feed(detector, t, 20, i => new FileActivity($@"C:\U\Docs\f{i}.locked", $@"C:\U\Docs\f{i}.docx", FileActivityKind.Renamed, t.AddMilliseconds(i * 10)));

        alert.ShouldNotBeNull();
        alert.Folder.ShouldBe(@"C:\U\Docs");
        alert.SuspiciousFiles.ShouldBeGreaterThanOrEqualTo(5);
    }

    [Fact]
    public void Mass_delete_alone_never_alerts()
    {
        RansomwareDetector detector = Detector();
        DateTimeOffset t = _time.GetUtcNow();
        Feed(detector, t, 200, i => new FileActivity($@"C:\U\Docs\f{i}.docx", null, FileActivityKind.Deleted, t)).ShouldBeNull();
    }

    [Fact]
    public void Plain_modifications_with_low_entropy_do_not_alert()
    {
        RansomwareDetector detector = Detector(_ => false);
        DateTimeOffset t = _time.GetUtcNow();
        Feed(detector, t, 200, i => new FileActivity($@"C:\U\Src\f{i}.cs", null, FileActivityKind.Modified, t)).ShouldBeNull();
    }

    [Fact]
    public void Already_compressed_extensions_are_not_entropy_evidence()
    {
        RansomwareDetector detector = Detector();
        DateTimeOffset t = _time.GetUtcNow();
        Feed(detector, t, 200, i => new FileActivity($@"C:\U\Pics\f{i}.jpg", null, FileActivityKind.Modified, t)).ShouldBeNull();
    }

    [Fact]
    public void Ransom_notes_count_heavily()
    {
        RansomwareDetector detector = Detector(settings: new RansomwareSettings { Threshold = 25 });
        DateTimeOffset t = _time.GetUtcNow();
        RansomwareAlert? alert = Feed(detector, t, 6, i => new FileActivity($@"C:\U\D{i}\HOW_TO_DECRYPT.txt", null, FileActivityKind.Created, t));
        alert.ShouldNotBeNull();
    }

    [Fact]
    public void Cooldown_suppresses_repeat_alerts_then_allows_again()
    {
        RansomwareDetector detector = Detector();
        DateTimeOffset t = _time.GetUtcNow();
        Func<DateTimeOffset, int, FileActivity> make = (at, i) => new FileActivity($@"C:\U\D\f{i}.x", $@"C:\U\D\f{i}.docx", FileActivityKind.Renamed, at);
        Feed(detector, t, 30, i => make(t, i)).ShouldNotBeNull();

        DateTimeOffset soon = t.AddMinutes(1);
        Feed(detector, soon, 30, i => make(soon, 100 + i)).ShouldBeNull();

        DateTimeOffset later = t.AddMinutes(11);
        Feed(detector, later, 30, i => make(later, 200 + i)).ShouldNotBeNull();
    }

    [Fact]
    public void Events_outside_the_window_expire()
    {
        RansomwareDetector detector = Detector();
        DateTimeOffset t = _time.GetUtcNow();
        for (int i = 0; i < 3; i++)
        {
            detector.Observe(new FileActivity($@"C:\U\D\f{i}.x", $@"C:\U\D\f{i}.docx", FileActivityKind.Renamed, t));
        }

        detector.Observe(new FileActivity(@"C:\U\D\son.txt", null, FileActivityKind.Deleted, t.AddMinutes(5)));
        detector.TrackedCount.ShouldBe(1);
    }

    [Fact]
    public void Temporary_extensions_are_ignored()
    {
        RansomwareDetector detector = Detector();
        detector.Observe(new FileActivity(@"C:\U\D\a.tmp", null, FileActivityKind.Modified, _time.GetUtcNow()));
        detector.TrackedCount.ShouldBe(0);
    }

    [Fact]
    public void Entropy_of_random_bytes_is_high_and_text_is_low()
    {
        EntropySampler.Entropy(RandomNumberGenerator.GetBytes(16384)).ShouldBeGreaterThan(7.5);
        EntropySampler.Entropy(new byte[4096]).ShouldBe(0);

        string random = _temp.WriteFile("r.bin", RandomNumberGenerator.GetBytes(8192));
        string text = _temp.WriteFile("t.txt", new string('a', 8192));
        string tiny = _temp.WriteFile("k.bin", RandomNumberGenerator.GetBytes(100));
        EntropySampler.LooksEncrypted(random).ShouldBeTrue();
        EntropySampler.LooksEncrypted(text).ShouldBeFalse();
        EntropySampler.LooksEncrypted(tiny).ShouldBeFalse();
        EntropySampler.LooksEncrypted(Path.Combine(_temp.Path, "yok.bin")).ShouldBeFalse();
    }

    // ---- USB ----

    [Fact]
    public async Task Usb_existing_drives_are_not_scanned_but_new_ones_are()
    {
        List<string> drives = [@"E:\"];
        var scanned = new List<string>();
        var monitor = new UsbMonitor(() => [.. drives], (root, _) => { scanned.Add(root); return Task.FromResult(true); }, _time);

        await monitor.PollOnceAsync(TestContext.Current.CancellationToken);
        scanned.ShouldBeEmpty();

        drives.Add(@"F:\");
        await monitor.PollOnceAsync(TestContext.Current.CancellationToken);
        await monitor.PollOnceAsync(TestContext.Current.CancellationToken);
        scanned.ShouldBe([@"F:\"]);

        drives.Remove(@"F:\");
        await monitor.PollOnceAsync(TestContext.Current.CancellationToken);
        drives.Add(@"F:\");
        await monitor.PollOnceAsync(TestContext.Current.CancellationToken);
        scanned.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Usb_retries_while_scan_gate_is_busy()
    {
        List<string> drives = [];
        int attempts = 0;
        var monitor = new UsbMonitor(() => [.. drives], (_, _) => Task.FromResult(++attempts >= 3), _time);
        await monitor.PollOnceAsync(TestContext.Current.CancellationToken);
        drives.Add(@"G:\");
        for (int i = 0; i < 6; i++)
        {
            await monitor.PollOnceAsync(TestContext.Current.CancellationToken);
        }

        attempts.ShouldBe(3);
    }

    [Fact]
    public async Task Core_usb_handler_skips_when_paused_and_reports_autorun()
    {
        using var home = new TempDirectory();
        using var core = new ProtectionCore(new AppPaths(home.Path), new KalkanSettings(), Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance, time: _time);
        core.Pause(5);
        (await core.HandleUsbInsertedAsync(_temp.Path, TestContext.Current.CancellationToken)).ShouldBeTrue();
        core.Events.Latest(100).ShouldNotContain(e => e.Kind == "usb");
    }

    // ---- Ayarlar ----

    [Fact]
    public void New_settings_have_safe_defaults_and_validate()
    {
        var settings = new KalkanSettings();
        settings.Ransomware.Enabled.ShouldBeTrue();
        settings.Ransomware.Threshold.ShouldBe(25);
        settings.Usb.ScanOnInsert.ShouldBeTrue();
        settings.Performance.UseScanCache.ShouldBeTrue();
        settings.Performance.ScanThreads.ShouldBe(0);

        string path = Path.Combine(_temp.Path, "s.json");
        Should.Throw<InvalidDataException>(() => SettingsStore.Save(path, new KalkanSettings { Ransomware = new RansomwareSettings { Threshold = 1 } }));
        Should.Throw<InvalidDataException>(() => SettingsStore.Save(path, new KalkanSettings { Performance = new PerformanceSettings { ScanThreads = 500 } }));
        Should.Throw<InvalidDataException>(() => SettingsStore.Save(path, new KalkanSettings { Ransomware = new RansomwareSettings { WatchPaths = ["goreli"] } }));
    }

    [Fact]
    public void Schema_includes_scan_cache_table()
    {
        using var connection = _database.OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT count(*) FROM sqlite_master WHERE name='scan_cache'";
        Convert.ToInt32(command.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture).ShouldBe(1);
    }

    [Fact]
    public void Developer_metadata_and_build_directories_are_ignored()
    {
        RansomwareDetector detector = Detector();
        DateTimeOffset t = _time.GetUtcNow();

        Feed(detector, t, 60, i => new FileActivity($@"C:\U\Desktop\Proje\.git\objects\eb\obj{i}", null, FileActivityKind.Modified, t)).ShouldBeNull();
        Feed(detector, t, 60, i => new FileActivity($@"C:\U\Desktop\Proje\node_modules\pkg\f{i}.bin", null, FileActivityKind.Modified, t)).ShouldBeNull();
        Feed(detector, t, 60, i => new FileActivity($@"C:\U\Desktop\Proje\obj\Debug\f{i}.cache", null, FileActivityKind.Modified, t)).ShouldBeNull();
        detector.TrackedCount.ShouldBe(0);
    }
}