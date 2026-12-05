using System.Text.Json;
using Kalkan.Cli;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Tests.TestSupport;
using Kalkan.Updater;
using Kalkan.Updater.Web;

namespace Kalkan.Tests.Web;

public sealed class WebProtectionTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public void Parser_reads_hosts_and_plain_formats_and_skips_junk()
    {
        const string text = """
            # yorum
            127.0.0.1 localhost
            0.0.0.0 Ads.Example.com   # satır sonu yorumu
            0.0.0.0 a.example.net b.example.net
            plain.example.org
            *.wild.example.org
            bad_name.example.org
            1.2.3.4
            -x.example.org
            tek
            """;

        DomainParser.Parse(text).ShouldBe(["ads.example.com", "a.example.net", "b.example.net", "plain.example.org"]);
    }

    [Theory]
    [InlineData("http://evil.test/path?q=1", "evil.test")]
    [InlineData("https://a.b.evil.test", "evil.test")]
    [InlineData("a.b.evil.test", "evil.test")]
    [InlineData("EVIL.TEST.", "evil.test")]
    public void Subdomains_of_listed_domains_are_blocked(string input, string expected)
    {
        var filter = new WebFilter();
        filter.AddDomains(WebCategory.Phishing, ["evil.test"]);

        WebVerdict verdict = filter.Check(input);

        verdict.Blocked.ShouldBeTrue();
        verdict.Category.ShouldBe(WebCategory.Phishing);
        verdict.Domain.ShouldBe(expected);
    }

    [Fact]
    public void Similar_names_and_unlisted_hosts_are_allowed()
    {
        var filter = new WebFilter();
        filter.AddDomains(WebCategory.Ads, ["evil.test"]);

        filter.Check("https://notevil.test").Blocked.ShouldBeFalse();
        filter.Check("https://evil.test.example.org").Blocked.ShouldBeFalse();
        filter.Check("").Blocked.ShouldBeFalse();
        filter.Check("not a url at all ::").Blocked.ShouldBeFalse();
    }

    [Fact]
    public void Malware_wins_over_ads_and_test_domain_is_built_in()
    {
        var filter = new WebFilter();
        filter.AddDomains(WebCategory.Ads, ["both.test"]);
        filter.AddDomains(WebCategory.Malware, ["both.test"]);

        filter.Check("both.test").Category.ShouldBe(WebCategory.Malware);
        filter.Check("https://" + WebFilter.TestDomain).Category.ShouldBe(WebCategory.Malware);
    }

    [Fact]
    public void Protected_and_user_allowed_domains_are_never_blocked()
    {
        var filter = new WebFilter();
        filter.AddDomains(WebCategory.Malware, ["microsoft.com", "update.microsoft.com", "github.com", "listed.test", "ok.listed.test"]);
        filter.AddAllowed(["ok.listed.test"]);

        filter.Check("https://update.microsoft.com").Blocked.ShouldBeFalse();
        filter.Check("https://raw.githubusercontent.com").Blocked.ShouldBeFalse();
        filter.Check("https://x.ok.listed.test").Blocked.ShouldBeFalse();
        filter.Check("https://other.listed.test").Blocked.ShouldBeTrue();
        filter.Count(WebCategory.Malware).ShouldBe(1 + 2); // test alanı + listed.test + ok.listed.test
    }

    [Fact]
    public void Store_round_trips_lists_and_reads_allow_file()
    {
        var store = new WebListStore(Path.Combine(_temp.Path, "web"));
        store.Save(WebCategory.Ads, ["b.test", "a.test", "a.test"]);
        File.WriteAllText(Path.Combine(store.Directory, WebListStore.AllowFileName), "a.test\n");

        WebFilter filter = store.Load();

        filter.GetDomains(WebCategory.Ads).ShouldBe(["a.test", "b.test"]);
        filter.Check("a.test").Blocked.ShouldBeFalse();
        filter.Check("b.test").Blocked.ShouldBeTrue();
    }

    private static string Hosts(int count, string prefix) =>
        string.Join('\n', Enumerable.Range(0, count).Select(i => $"0.0.0.0 {prefix}{i}.example.test"));

    [Fact]
    public async Task Updater_writes_valid_lists_and_isolates_failures()
    {
        var good = new WebListSource("iyi", new Uri("https://lists.test/good"), WebCategory.Ads, 5);
        var small = new WebListSource("küçük", new Uri("https://lists.test/small"), WebCategory.Phishing, 50);
        var missing = new WebListSource("yok", new Uri("https://lists.test/missing"), WebCategory.Malware, 1);
        var handler = new FakeHttpHandler()
            .OnText("https://lists.test/good", Hosts(20, "ad"))
            .OnText("https://lists.test/small", Hosts(3, "ph"));
        var store = new WebListStore(Path.Combine(_temp.Path, "web"));
        store.Save(WebCategory.Phishing, ["old.example.test"]);
        using var downloader = new SecureDownloader(Path.Combine(_temp.Path, "tmp"), handler);

        IReadOnlyList<WebUpdateResult> results = await new WebListUpdater(downloader, store)
            .UpdateAsync([good, small, missing], TestContext.Current.CancellationToken);

        results.Select(r => r.Updated).ShouldBe([true, false, false]);
        store.Load().Count(WebCategory.Ads).ShouldBe(20);
        store.Load().GetDomains(WebCategory.Phishing).ShouldBe(["old.example.test"]); // bozuk liste eskisini ezmedi
        results[2].Error.ShouldNotBeNull();
    }

    [Fact]
    public async Task Updater_rejects_http_sources()
    {
        var source = new WebListSource("http", new Uri("http://lists.test/x"), WebCategory.Ads, 1);
        var store = new WebListStore(Path.Combine(_temp.Path, "web"));
        using var downloader = new SecureDownloader(Path.Combine(_temp.Path, "tmp"), new FakeHttpHandler().OnText("http://lists.test/x", "0.0.0.0 a.example.test"));

        IReadOnlyList<WebUpdateResult> results = await new WebListUpdater(downloader, store).UpdateAsync([source], TestContext.Current.CancellationToken);

        results[0].Updated.ShouldBeFalse();
        File.Exists(store.PathFor(WebCategory.Ads)).ShouldBeFalse();
    }

    [Fact]
    public void Extension_has_valid_manifest_chunked_rules_and_threat_map()
    {
        var filter = new WebFilter();
        filter.AddDomains(WebCategory.Ads, Enumerable.Range(0, 1200).Select(i => $"ad{i}.example.test"));
        filter.AddDomains(WebCategory.Phishing, ["phish.example.test"]);
        string directory = Path.Combine(_temp.Path, "ext");

        BrowserExtensionBuilder.Build(filter, directory, "0.2.0");

        using JsonDocument manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(directory, "manifest.json")));
        manifest.RootElement.GetProperty("manifest_version").GetInt32().ShouldBe(3);
        manifest.RootElement.GetProperty("version").GetString().ShouldBe("0.2.0");
        using JsonDocument ads = JsonDocument.Parse(File.ReadAllText(Path.Combine(directory, "rules_ads.json")));
        ads.RootElement.GetArrayLength().ShouldBe(3); // 1200 / 500 → 3 kural
        ads.RootElement[0].GetProperty("condition").GetProperty("requestDomains").GetArrayLength().ShouldBe(BrowserExtensionBuilder.DomainsPerRule);
        ads.RootElement[0].GetProperty("condition").GetProperty("resourceTypes").EnumerateArray().Select(e => e.GetString()).ShouldNotContain("main_frame");
        using JsonDocument threats = JsonDocument.Parse(File.ReadAllText(Path.Combine(directory, "threats.json")));
        threats.RootElement.GetProperty("phish.example.test").GetString().ShouldBe("phishing");
        threats.RootElement.GetProperty(WebFilter.TestDomain).GetString().ShouldBe("malware");
        foreach (string file in new[] { "background.js", "blocked.html", "blocked.js", "cosmetic.css", "KURULUM.txt", "rules_threats.json" })
        {
            File.Exists(Path.Combine(directory, file)).ShouldBeTrue(file);
        }
    }

    [Fact]
    public async Task Cli_update_check_and_extension_work_end_to_end()
    {
        string root = Path.Combine(_temp.Path, "home");
        var output = new StringWriter();
        var error = new StringWriter();
        var context = new CliContext { Out = output, Error = error, Paths = new AppPaths(root), UpdateHttpHandler = new FakeHttpHandler() };
        CancellationToken token = TestContext.Current.CancellationToken;

        // Ağ yok → tüm kaynaklar başarısız, çıkış kodu hata.
        (await KalkanCli.RunAsync(["web", "update"], context, token)).ShouldBe(ExitCodes.Error);

        new WebListStore(context.Paths.WebDirectory).Save(WebCategory.Phishing, ["phish.example.test"]);
        (await KalkanCli.RunAsync(["web", "check", "https://login.phish.example.test/x"], context, token)).ShouldBe(ExitCodes.ThreatsFound);
        (await KalkanCli.RunAsync(["web", "check", "https://example.org"], context, token)).ShouldBe(ExitCodes.Clean);
        (await KalkanCli.RunAsync(["web", "status"], context, token)).ShouldBe(ExitCodes.Clean);
        (await KalkanCli.RunAsync(["web", "extension"], context, token)).ShouldBe(ExitCodes.Clean, error.ToString());
        File.Exists(Path.Combine(context.Paths.WebDirectory, "extension", "manifest.json")).ShouldBeTrue();
    }
}
