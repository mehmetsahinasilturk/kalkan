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

    private FakeRunner Succeeding(string output) => new(_ =>
    {
        File.WriteAllText(Path.Combine(_database, "daily.cvd"), "x");
        File.WriteAllText(Path.Combine(_database, "main.cvd"), "x");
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
        FakeRunner runner = Succeeding("daily.cld updated (version: 27841, sigs: 2100000, f-level: 90, builder: x)\nmain.cvd database is up-to-date (version: 62)");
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
        FakeRunner runner = Succeeding("daily.cld database is up-to-date (version: 27841)\nmain.cvd database is up-to-date (version: 62)");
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
