using Kalkan.Storage;
using Kalkan.Storage.Updates;
using Kalkan.Tests.TestSupport;
using Kalkan.Updater;
using Microsoft.Extensions.Time.Testing;

namespace Kalkan.Tests.Updater;

public sealed class UpdateRunnerTests : IDisposable
{
    private readonly TempDirectory _temp = new();
    private readonly KalkanDatabase _database;
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));

    public UpdateRunnerTests()
    {
        _database = KalkanDatabase.Open(Path.Combine(_temp.Path, "kalkan.db"));
    }

    public void Dispose()
    {
        _database.ReleasePooledConnections();
        _temp.Dispose();
    }

    private sealed class StubSource(string name, Func<UpdateOutcome> run, bool allowForce = true) : IUpdateSource
    {
        public int Calls { get; private set; }

        public string Name => name;

        public TimeSpan MinimumInterval => TimeSpan.FromHours(1);

        public bool AllowForce => allowForce;

        public Task<UpdateOutcome> UpdateAsync(UpdateState? previous, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(run());
        }
    }

    private UpdateRunner Runner() => new(new UpdateStateStore(_database), time: _time);

    [Fact]
    public async Task Minimum_interval_is_enforced_and_force_respects_provider_rules()
    {
        var polite = new StubSource("a", () => new UpdateOutcome(UpdateStatus.Updated, "ok", "v1", 10));
        var strict = new StubSource("b", () => new UpdateOutcome(UpdateStatus.UpToDate, "ok"), allowForce: false);
        await Runner().RunAsync([polite, strict], force: false, TestContext.Current.CancellationToken);

        _time.Advance(TimeSpan.FromMinutes(10));
        var second = await Runner().RunAsync([polite, strict], force: false, TestContext.Current.CancellationToken);
        second.ShouldAllBe(r => r.Outcome.Status == UpdateStatus.Skipped);

        var forced = await Runner().RunAsync([polite, strict], force: true, TestContext.Current.CancellationToken);
        forced[0].Outcome.Status.ShouldBe(UpdateStatus.Updated);
        forced[1].Outcome.Status.ShouldBe(UpdateStatus.Skipped, "sağlayıcı sık isteği engellediği için --force uygulanmaz");
        polite.Calls.ShouldBe(2);
        strict.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task Failure_is_isolated_and_previous_version_is_kept()
    {
        var store = new UpdateStateStore(_database);
        var good = new StubSource("a", () => new UpdateOutcome(UpdateStatus.Updated, "ok", "v1", 5));
        await Runner().RunAsync([good], false, TestContext.Current.CancellationToken);
        _time.Advance(TimeSpan.FromHours(2));

        var failing = new StubSource("a", () => throw new UpdateException("ağ hatası"));
        var other = new StubSource("c", () => new UpdateOutcome(UpdateStatus.Updated, "ok", "x", 1));
        var results = await Runner().RunAsync([failing, other], false, TestContext.Current.CancellationToken);

        results[0].Outcome.Status.ShouldBe(UpdateStatus.Failed);
        results[0].Outcome.Message.ShouldContain("Önceki içerik yerinde kaldı");
        results[1].Outcome.Status.ShouldBe(UpdateStatus.Updated);
        UpdateState state = store.Get("a")!;
        state.Version.ShouldBe("v1");
        state.ItemCount.ShouldBe(5);
        state.Status.ShouldBe(UpdateStatus.Failed);
        state.LastSuccess.ShouldBe(_time.GetUtcNow() - TimeSpan.FromHours(2));
    }

    [Fact]
    public async Task Not_configured_source_does_not_start_the_interval()
    {
        var notConfigured = new StubSource("a", () => new UpdateOutcome(UpdateStatus.Skipped, "anahtar yok"));
        await Runner().RunAsync([notConfigured], false, TestContext.Current.CancellationToken);

        new UpdateStateStore(_database).Get("a").ShouldBeNull();
        await Runner().RunAsync([notConfigured], false, TestContext.Current.CancellationToken);
        notConfigured.Calls.ShouldBe(2);
    }
}
