using Kalkan.Core.Scanning;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage.Quarantine;
using Kalkan.Tests.TestSupport;
using Kalkan.UI;
using Kalkan.UI.Services;
using Kalkan.UI.ViewModels;
using Kalkan.Updater.Web;

namespace Kalkan.Tests.UI;

public sealed class WebProtectionUiTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private sealed class FakeWebService(string extDir) : IWebProtectionService
    {
        private readonly List<string> _allowed = ["guvenli.example.test"];
        private bool _built;

        public bool UpdateShouldFail { get; set; }

        public WebProtectionStats GetStats(string? extensionDirectory) => new(
            MalwareCount: 12,
            PhishingCount: 34,
            AdsCount: 560,
            AllowedDomains: [.. _allowed],
            LastUpdated: new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero),
            WebDirectory: extDir,
            DefaultExtensionDirectory: extDir,
            ExtensionReady: _built);

        public Task<IReadOnlyList<WebUpdateResult>> UpdateListsAsync(CancellationToken cancellationToken)
        {
            IReadOnlyList<WebUpdateResult> results = UpdateShouldFail
                ? [new("URLhaus", WebCategory.Malware, false, 0, "ağ hatası")]
                : [
                    new("URLhaus", WebCategory.Malware, true, 12, null),
                    new("Phishing Army", WebCategory.Phishing, true, 34, null),
                ];
            return Task.FromResult(results);
        }

        public WebVerdict CheckUrl(string urlOrHost)
        {
            var filter = new WebFilter();
            filter.AddDomains(WebCategory.Phishing, ["phish.example.test"]);
            filter.AddDomains(WebCategory.Ads, ["ads.example.test"]);
            filter.AddAllowed(_allowed);
            return filter.Check(urlOrHost);
        }

        public WebProtectionStats BuildExtension(string outputDirectory)
        {
            _built = true;
            return GetStats(outputDirectory);
        }

        public IReadOnlyList<string> AddAllowedDomain(string urlOrDomain)
        {
            string normalized = WebFilter.TryGetHost(urlOrDomain) ?? throw new ArgumentException("Geçersiz alan adı.");
            if (!_allowed.Contains(normalized, StringComparer.Ordinal))
            {
                _allowed.Add(normalized);
            }

            return [.. _allowed];
        }

        public IReadOnlyList<string> RemoveAllowedDomain(string domain)
        {
            _allowed.Remove(domain);
            return [.. _allowed];
        }
    }

    private sealed class DummyGateway : IServiceGateway
    {
        public Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken)
            => Task.FromResult(IpcResponse.Success());
    }

    private sealed class DummyScanRunner : IScanRunner
    {
        public Task<ScanSummary> RunAsync(IReadOnlyList<string> paths, IProgress<ScanProgress> progress, CancellationToken cancellationToken)
            => Task.FromResult(new ScanSummary(DateTimeOffset.UtcNow, TimeSpan.Zero, 0, 0, 0, 0, [], [], 0, false));
    }

    private sealed class DummyQuarantine : IQuarantineService
    {
        public IReadOnlyList<QuarantineItem> List() => [];

        public Task<QuarantineItem> QuarantineAsync(FileScanResult threat, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<string> RestoreAsync(string id, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public void Delete(string id)
        {
        }
    }

    [Fact]
    public void Web_model_loads_stats_and_checks_urls()
    {
        var model = new WebProtectionViewModel(new FakeWebService(Path.Combine(_temp.Path, "ext")));
        model.Refresh();

        model.MalwareCountText.ShouldBe("12");
        model.PhishingCountText.ShouldBe("34");
        model.AdsCountText.ShouldBe("560");
        model.AllowedDomains.ShouldContain("guvenli.example.test");

        model.CheckInput = "https://login.phish.example.test";
        model.CheckUrl();
        model.CheckResultLevel.ShouldBe("Blocked");
        model.CheckResultTitle.ShouldContain("Kimlik avı");

        model.CheckInput = "https://ads.example.test";
        model.CheckUrl();
        model.CheckResultLevel.ShouldBe("Warning");

        model.CheckInput = "https://xn--pypal-4ve.com";
        model.CheckUrl();
        model.CheckResultLevel.ShouldBe("Warning");
        model.CheckResultTitle.ShouldContain("Punycode");

        model.CheckInput = "https://example.org";
        model.CheckUrl();
        model.CheckResultLevel.ShouldBe("Safe");
    }

    [Fact]
    public async Task Web_model_updates_lists_builds_extension_and_manages_allowlist()
    {
        var model = new WebProtectionViewModel(new FakeWebService(Path.Combine(_temp.Path, "ext")));
        model.Refresh();
        model.ExtensionReady.ShouldBeFalse();

        await model.UpdateAndBuildCommand.ExecuteAsync();
        model.ExtensionReady.ShouldBeTrue();
        model.ExtensionStatusText.ShouldBe("Eklenti Hazır");

        model.NewAllowedDomain = "https://banka.example.test/giris";
        await model.AddAllowedCommand.ExecuteAsync();
        model.AllowedDomains.ShouldContain("banka.example.test");
        model.NewAllowedDomain.ShouldBeEmpty();

        model.SelectedAllowedDomain = "banka.example.test";
        await model.RemoveAllowedCommand.ExecuteAsync();
        model.AllowedDomains.ShouldNotContain("banka.example.test");
    }

    [Fact]
    public void Local_web_service_round_trips_allowlist_and_builds_extension()
    {
        var paths = new AppPaths(Path.Combine(_temp.Path, "home"));
        var service = new LocalWebProtectionService(paths);
        string extDir = Path.Combine(_temp.Path, "out-ext");

        service.AddAllowedDomain("https://ornek.test/sayfa").ShouldContain("ornek.test");
        WebProtectionStats stats = service.BuildExtension(extDir);

        stats.ExtensionReady.ShouldBeTrue();
        File.Exists(Path.Combine(extDir, "popup.html")).ShouldBeTrue();
        File.Exists(Path.Combine(extDir, "icons", "icon128.png")).ShouldBeTrue();
        File.Exists(Path.Combine(extDir, "stats.json")).ShouldBeTrue();
    }

    [Fact]
    public void Main_window_switches_to_web_tab_on_sta_thread()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                var gateway = new DummyGateway();
                string regRoot = @"Software\KalkanTest-" + Guid.NewGuid().ToString("N");
                var models = new UiViewModels(
                    new MainViewModel(gateway, false, () => { }),
                    new ScanViewModel(new DummyScanRunner(), new DummyQuarantine()),
                    new QuarantineViewModel(new DummyQuarantine(), _ => false),
                    new SettingsViewModel(gateway, new RegistryIntegration(regRoot + @"\C", regRoot + @"\R"), @"C:\K\kalkan-ui.exe"),
                    new WebProtectionViewModel(new FakeWebService(Path.Combine(_temp.Path, "ext"))));
                WpfTestHost.EnsureResourcesLoaded();
                var window = new MainWindow(models, hideOnClose: false);
                window.ShowWebTab();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join(TimeSpan.FromSeconds(60)).ShouldBeTrue();

        failure.ShouldBeNull();
    }
}