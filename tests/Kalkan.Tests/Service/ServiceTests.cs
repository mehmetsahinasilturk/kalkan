using System.Collections.Concurrent;
using Kalkan.Cli;
using Kalkan.Cli.Infrastructure;
using Kalkan.Core.Detection;
using Kalkan.Core.Scanning;
using Kalkan.Core.Trust;
using Kalkan.Runtime.Ipc;
using Kalkan.Service;
using Kalkan.Tests.TestSupport;
using Kalkan.Updater.ClamAV;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace Kalkan.Tests.Service;

public sealed class ServiceTests : IDisposable
{
    private readonly TempDirectory _home = new();

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        _home.Dispose();
    }

    private sealed class RecordingProtector : IFileProtector
    {
        public ConcurrentQueue<string> Paths { get; } = new();

        public Task ProtectAsync(string path, CancellationToken cancellationToken)
        {
            Paths.Enqueue(path);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeRunner(int exitCode = 0) : IProcessRunner
    {
        public List<string> Calls { get; } = [];

        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Calls.Add(fileName + " " + string.Join(' ', arguments));
            return Task.FromResult(new ProcessResult(exitCode, "çıktı", TimedOut: false));
        }
    }

    private ProtectionCore NewCore(FakeTimeProvider? time = null)
        => new(new AppPaths(_home.Path), new KalkanSettings(), NullLoggerFactory.Instance, time: time ?? new FakeTimeProvider());

    // ---- Ayarlar ----

    [Fact]
    public void Default_settings_are_valid_and_do_not_auto_quarantine()
    {
        var settings = new KalkanSettings();
        settings.Validate().ShouldBeEmpty();
        settings.Realtime.AutoQuarantine.ShouldBeFalse();
    }

    [Fact]
    public void Web_lists_update_is_on_by_default_and_extension_directory_must_be_absolute()
    {
        var defaults = new KalkanSettings();
        defaults.Updates.WebLists.ShouldBeTrue();
        defaults.Updates.WebExtensionDirectory.ShouldBeNull();

        var relative = new KalkanSettings { Updates = new UpdateSettings { WebExtensionDirectory = "eklenti" } };
        relative.Validate().ShouldNotBeEmpty();

        var absolute = new KalkanSettings { Updates = new UpdateSettings { WebExtensionDirectory = Path.Combine(_home.Path, "eklenti") } };
        absolute.Validate().ShouldBeEmpty();
    }

    [Theory]
    [InlineData("""{"schedule":{"time":"25:99"}}""")]
    [InlineData("""{"updates":{"intervalHours":0}}""")]
    [InlineData("""{"excludePaths":["goreli\\yol"]}""")]
    [InlineData("""{"excludeExtensions":["tmp"]}""")]
    [InlineData("{bozuk")]
    public void Invalid_settings_are_rejected(string json)
        => Should.Throw<InvalidDataException>(() => SettingsStore.Parse(json));

    [Fact]
    public void Settings_round_trip_through_file()
    {
        string path = Path.Combine(_home.Path, "settings.json");
        SettingsStore.Load(path).Realtime.Enabled.ShouldBeTrue(); // dosya yok → varsayılan
        var custom = new KalkanSettings { Realtime = new RealtimeSettings { AutoQuarantine = true, MaxFileSizeMegabytes = 50 } };
        SettingsStore.Save(path, custom);
        KalkanSettings loaded = SettingsStore.Load(path);
        loaded.Realtime.AutoQuarantine.ShouldBeTrue();
        loaded.Realtime.MaxFileSizeMegabytes.ShouldBe(50);
        Should.Throw<InvalidDataException>(() => SettingsStore.Save(path, new KalkanSettings { Updates = new UpdateSettings { IntervalHours = 999 } }));
    }

    // ---- Zamanlama ----

    [Fact]
    public void Schedule_returns_null_when_disabled()
        => ScheduleCalculator.NextScan(new ScheduleSettings(), DateTimeOffset.UtcNow, TimeZoneInfo.Utc).ShouldBeNull();

    [Fact]
    public void Schedule_picks_today_or_tomorrow()
    {
        var schedule = new ScheduleSettings { Enabled = true, Time = "03:00" };
        var before = new DateTimeOffset(2026, 12, 5, 1, 0, 0, TimeSpan.Zero);
        var after = new DateTimeOffset(2026, 12, 5, 4, 0, 0, TimeSpan.Zero);
        ScheduleCalculator.NextScan(schedule, before, TimeZoneInfo.Utc).ShouldBe(new DateTimeOffset(2026, 12, 5, 3, 0, 0, TimeSpan.Zero));
        ScheduleCalculator.NextScan(schedule, after, TimeZoneInfo.Utc).ShouldBe(new DateTimeOffset(2026, 12, 6, 3, 0, 0, TimeSpan.Zero));
    }

    [Fact]
    public void Schedule_respects_days()
    {
        // 5 Aralık 2026 Cumartesi; yalnızca Pazartesi çalışır.
        var schedule = new ScheduleSettings { Enabled = true, Time = "03:00", Days = [DayOfWeek.Monday] };
        DateTimeOffset? next = ScheduleCalculator.NextScan(schedule, new DateTimeOffset(2026, 12, 5, 1, 0, 0, TimeSpan.Zero), TimeZoneInfo.Utc);
        next.ShouldBe(new DateTimeOffset(2026, 12, 7, 3, 0, 0, TimeSpan.Zero));
    }

    // ---- Karantina politikası ----

    [Fact]
    public void Quarantine_policy_only_allows_non_microsoft_malicious()
    {
        QuarantinePolicy.SkipReason(Result(Verdict.Malicious, null)).ShouldBeNull();
        QuarantinePolicy.SkipReason(Result(Verdict.Suspicious, null)).ShouldNotBeNull();
        QuarantinePolicy.SkipReason(Result(Verdict.Malicious, TrustLevel.MicrosoftSigned)).ShouldNotBeNull();
    }

    private static FileScanResult Result(Verdict verdict, TrustLevel? trust)
        => new(@"C:x.exe", 1, null, verdict, [], null, trust is null ? null : new FileTrust(trust.Value));

    // ---- Duraklatma ----

    [Fact]
    public void Pause_expires_automatically_and_is_clamped()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 5, 12, 0, 0, TimeSpan.Zero));
        using ProtectionCore core = NewCore(time);
        core.IsPaused.ShouldBeFalse();

        core.Pause(null);
        core.IsPaused.ShouldBeTrue();
        time.Advance(TimeSpan.FromMinutes(14));
        core.IsPaused.ShouldBeTrue();
        time.Advance(TimeSpan.FromMinutes(2));
        core.IsPaused.ShouldBeFalse();

        DateTimeOffset until = core.Pause(100_000);
        (until - time.GetUtcNow()).ShouldBe(TimeSpan.FromMinutes(ProtectionCore.MaxPauseMinutes));
        core.Resume();
        core.IsPaused.ShouldBeFalse();
    }

    // ---- Gerçek zamanlı izleme ----

    [Fact]
    public async Task Monitor_scans_new_files_once_and_skips_excluded()
    {
        using var watched = new TempDirectory();
        var protector = new RecordingProtector();
        using var monitor = new RealtimeMonitor(
            protector,
            new RealtimeOptions { Paths = [watched.Path], IsExcluded = p => p.EndsWith(".skip", StringComparison.OrdinalIgnoreCase), Debounce = TimeSpan.FromMilliseconds(100) });
        monitor.Start();
        monitor.WatchedPaths.ShouldBe([watched.Path]);

        string file = watched.WriteFile("yeni.bin", "içerik");
        watched.WriteFile("atla.skip", "x");
        await WaitUntilAsync(() => !protector.Paths.IsEmpty);
        await Task.Delay(500, TestContext.Current.CancellationToken);

        protector.Paths.Count(p => p.Equals(file, StringComparison.OrdinalIgnoreCase)).ShouldBe(1);
        protector.Paths.ShouldNotContain(p => p.EndsWith(".skip", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Monitor_ignores_missing_directories()
    {
        using var monitor = new RealtimeMonitor(new RecordingProtector(), new RealtimeOptions { Paths = [Path.Combine(_home.Path, "yok")] });
        monitor.Start();
        monitor.WatchedPaths.ShouldBeEmpty();
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (int i = 0; i < 100 && !condition(); i++)
        {
            await Task.Delay(100, TestContext.Current.CancellationToken);
        }

        condition().ShouldBeTrue("beklenen koşul zamanında gerçekleşmedi");
    }

    // ---- Boru sunucusu + CLI ----

    private (PipeServer Server, string Pipe, ProtectionCore Core, List<IReadOnlyList<string>> Scans) StartPipe(bool admin)
    {
        ProtectionCore core = NewCore();
        string pipe = "kalkan-test-" + Guid.NewGuid().ToString("N");
        var scans = new List<IReadOnlyList<string>>();
        var server = new PipeServer(
            core,
            paths => { scans.Add(paths); return true; },
            () => true,
            s => { core.ApplySettings(s); return Task.CompletedTask; },
            NullLogger.Instance,
            pipe,
            _ => admin);
        server.Start();
        return (server, pipe, core, scans);
    }

    [Fact]
    public async Task Pipe_status_is_open_to_everyone_but_pause_needs_admin()
    {
        (PipeServer server, string pipe, ProtectionCore core, _) = StartPipe(admin: false);
        using (server)
        using (core)
        {
            var client = new ServiceClient(pipe);
            IpcResponse status = await client.SendAsync(new IpcRequest { Command = IpcCommands.Status }, TestContext.Current.CancellationToken);
            status.Ok.ShouldBeTrue();
            status.Status!.Paused.ShouldBeFalse();

            IpcResponse pause = await client.SendAsync(new IpcRequest { Command = IpcCommands.Pause }, TestContext.Current.CancellationToken);
            pause.Ok.ShouldBeFalse();
            pause.Error!.ShouldContain("yönetici");
            core.IsPaused.ShouldBeFalse();
        }
    }

    [Fact]
    public async Task Pipe_admin_can_pause_scan_and_rejects_bad_input()
    {
        (PipeServer server, string pipe, ProtectionCore core, List<IReadOnlyList<string>> scans) = StartPipe(admin: true);
        using (server)
        using (core)
        {
            var client = new ServiceClient(pipe);
            CancellationToken ct = TestContext.Current.CancellationToken;

            (await client.SendAsync(new IpcRequest { Command = IpcCommands.Pause, Count = 5 }, ct)).Status!.Paused.ShouldBeTrue();
            (await client.SendAsync(new IpcRequest { Command = IpcCommands.Resume }, ct)).Status!.Paused.ShouldBeFalse();

            (await client.SendAsync(new IpcRequest { Command = IpcCommands.Scan, Paths = ["goreli"] }, ct)).Ok.ShouldBeFalse();
            (await client.SendAsync(new IpcRequest { Command = IpcCommands.Scan, Paths = [_home.Path] }, ct)).Ok.ShouldBeTrue();
            scans.Count.ShouldBe(1);

            var bad = new KalkanSettings { Updates = new UpdateSettings { IntervalHours = 0 } };
            (await client.SendAsync(new IpcRequest { Command = IpcCommands.SetSettings, Settings = bad }, ct)).Ok.ShouldBeFalse();
            (await client.SendAsync(new IpcRequest { Command = "bilinmeyen" }, ct)).Ok.ShouldBeFalse();
        }
    }

    [Fact]
    public async Task Cli_service_commands_talk_to_the_pipe()
    {
        (PipeServer server, string pipe, ProtectionCore core, _) = StartPipe(admin: true);
        using (server)
        using (core)
        {
            var output = new StringWriter();
            var error = new StringWriter();
            var context = new CliContext { Out = output, Error = error, Paths = new AppPaths(_home.Path), ServicePipeName = pipe };
            CancellationToken ct = TestContext.Current.CancellationToken;

            (await KalkanCli.RunAsync(["service", "pause", "--minutes", "5"], context, ct)).ShouldBe(ExitCodes.Clean, error.ToString());
            (await KalkanCli.RunAsync(["service", "status"], context, ct)).ShouldBe(ExitCodes.Clean, error.ToString());
            output.ToString().ShouldContain("DURAKLATILDI");
            (await KalkanCli.RunAsync(["service", "resume"], context, ct)).ShouldBe(ExitCodes.Clean);
            (await KalkanCli.RunAsync(["service", "pause", "--minutes", "0"], context, ct)).ShouldBe(ExitCodes.Error);
            (await KalkanCli.RunAsync(["service", "events"], context, ct)).ShouldBe(ExitCodes.Clean);
            (await KalkanCli.RunAsync(["service", "settings"], context, ct)).ShouldBe(ExitCodes.Clean);
            output.ToString().ShouldContain("autoQuarantine");
        }
    }

    [Fact]
    public async Task Cli_install_calls_sc_with_separate_arguments()
    {
        string binary = _home.WriteFile("kalkan-service.exe", "x");
        var runner = new FakeRunner();
        var output = new StringWriter();
        var context = new CliContext { Out = output, Error = new StringWriter(), Paths = new AppPaths(_home.Path), ProcessRunner = runner };

        (await KalkanCli.RunAsync(["service", "install", "--binary", binary], context, TestContext.Current.CancellationToken)).ShouldBe(ExitCodes.Clean);
        runner.Calls[0].ShouldStartWith("sc.exe create Kalkan binPath= ");
        runner.Calls[0].ShouldContain("start= auto");

        (await KalkanCli.RunAsync(["service", "stop"], context, TestContext.Current.CancellationToken)).ShouldBe(ExitCodes.Clean);
        runner.Calls[^1].ShouldBe("sc.exe stop Kalkan");

        var failing = new CliContext { Out = output, Error = new StringWriter(), Paths = new AppPaths(_home.Path), ProcessRunner = new FakeRunner(5) };
        (await KalkanCli.RunAsync(["service", "start"], failing, TestContext.Current.CancellationToken)).ShouldBe(ExitCodes.Error);
        (await KalkanCli.RunAsync(["service", "install", "--binary", Path.Combine(_home.Path, "yok.exe")], failing, TestContext.Current.CancellationToken)).ShouldBe(ExitCodes.Error);
    }
}
