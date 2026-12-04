using Kalkan.Engines.ClamAV;
using Kalkan.Storage.Updates;
using Kalkan.Tests.TestSupport;
using Kalkan.Updater;
using Kalkan.Updater.ClamAV;

namespace Kalkan.Tests.Updater;

/// <summary>freshclam entegrasyonu: sahte süreç çalıştırıcıyla (ağa çıkmadan).</summary>
public sealed class FreshclamSourceTests : IDisposable
{
    private readonly TempDirectory _temp = new();
    private readonly string _freshclam;
    private readonly string _database;

    public FreshclamSourceTests()
    {
        _freshclam = _temp.WriteFile(@"clamav\freshclam.exe", "sahte");
        _database = Path.Combine(_temp.Path, "home", "clamav", "db");
    }

    public void Dispose() => _temp.Dispose();

    private sealed class FakeRunner(Func<IReadOnlyList<string>, ProcessResult> run) : IProcessRunner
    {
        public List<IReadOnlyList<string>> Calls { get; } = [];

        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Calls.Add(arguments);
            return Task.FromResult(run(arguments));
        }
    }

    /// <summary>Gerçek CVD başlığı biçimi: "ClamAV-VDB:zaman:sürüm:imza sayısı:...".</summary>
    private void WriteDatabases(int dailyVersion)
    {
        Directory.CreateDirectory(_database);
        File.WriteAllText(Path.Combine(_database, "daily.cvd"), $"ClamAV-VDB:01 Dec 2026 08-00 +0000:{dailyVersion}:2100000:90:x:y:z:0".PadRight(512));
        File.WriteAllText(Path.Combine(_database, "main.cvd"), "ClamAV-VDB:01 Jan 2026 00-00 +0000:62:6000000:90:x:y:z:0".PadRight(512));
    }

    private FakeRunner Downloading(int dailyVersion, string output = "") => new(_ =>
    {
        WriteDatabases(dailyVersion);
        return new ProcessResult(0, output, TimedOut: false);
    });

    [Fact]
    public async Task Missing_freshclam_is_skipped()
    {
        var source = new FreshclamSource(null, _database, new FakeRunner(_ => throw new InvalidOperationException()));

        UpdateOutcome outcome = await source.UpdateAsync(null, TestContext.Current.CancellationToken);

        outcome.Status.ShouldBe(UpdateStatus.Skipped);
        outcome.Message.ShouldContain(FreshclamSource.FreshclamVariable);
    }

    [Fact]
    public async Task Successful_update_writes_config_counts_databases_and_reloads_clamd()
    {
        await using var clamd = new FakeClamdServer(_ => "stream: OK");
        // Çıktı metni bilerek boş: karar freshclam'in çıktı biçimine değil, veritabanı dosyalarına dayanır.
        FakeRunner runner = Downloading(27841);
        var source = new FreshclamSource(_freshclam, _database, runner, new ClamdClient(new ClamdOptions { Port = clamd.Port }));

        UpdateOutcome outcome = await source.UpdateAsync(null, TestContext.Current.CancellationToken);

        outcome.Status.ShouldBe(UpdateStatus.Updated, outcome.Message);
        outcome.Version.ShouldBe("daily 27841");
        outcome.ItemCount.ShouldBe(2);
        outcome.Message.ShouldContain("clamd yeni imzaları yüklüyor");
        runner.Calls.ShouldHaveSingleItem().ShouldContain($"--config-file={source.ConfigPath}");
        string config = File.ReadAllText(source.ConfigPath);
        config.ShouldContain($"DatabaseDirectory {_database}");
        config.ShouldContain("DatabaseMirror database.clamav.net");
    }

    [Fact]
    public async Task Up_to_date_does_not_reload()
    {
        WriteDatabases(27841);
        var runner = new FakeRunner(_ => new ProcessResult(0, "daily.cld database is up-to-date", TimedOut: false));
        var source = new FreshclamSource(_freshclam, _database, runner);

        UpdateOutcome outcome = await source.UpdateAsync(null, TestContext.Current.CancellationToken);

        outcome.Status.ShouldBe(UpdateStatus.UpToDate);
        outcome.Version.ShouldBe("daily 27841");
    }

    [Fact]
    public async Task Failure_exit_code_is_reported_with_last_lines()
    {
        var source = new FreshclamSource(_freshclam, _database, new FakeRunner(_ => new ProcessResult(56, "ERROR: Can't verify database integrity", false)));

        var ex = await Should.ThrowAsync<UpdateException>(() => source.UpdateAsync(null, TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("56");
        ex.Message.ShouldContain("integrity");
    }

    [Fact]
    public async Task Cdn_cooldown_is_reported_clearly()
    {
        var source = new FreshclamSource(_freshclam, _database, new FakeRunner(_ =>
            new ProcessResult(0, "WARNING: FreshClam received error code 429 from the ClamAV Content Delivery Network (CDN).", false)));

        var ex = await Should.ThrowAsync<UpdateException>(() => source.UpdateAsync(null, TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("cool-down");
    }

    [Fact]
    public async Task Success_without_database_files_is_treated_as_failure()
    {
        var source = new FreshclamSource(_freshclam, _database, new FakeRunner(_ => new ProcessResult(0, "bitti", false)));

        await Should.ThrowAsync<UpdateException>(() => source.UpdateAsync(null, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Freshclam_is_located_from_environment()
    {
        FreshclamSource.Locate(name => name == FreshclamSource.FreshclamVariable ? _freshclam : null).ShouldBe(_freshclam);
    }
}
