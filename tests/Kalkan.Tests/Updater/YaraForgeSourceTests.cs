using System.Text;
using Kalkan.Storage.Updates;
using Kalkan.Tests.TestSupport;
using Kalkan.Updater;
using Kalkan.Updater.Yara;

namespace Kalkan.Tests.Updater;

/// <summary>
/// YARA Forge güncellemesi: sahte GitHub yanıtlarıyla. Doğrulama YARA-X ile derleme yaptığı için yerel kitaplık gerekir.
/// </summary>
public sealed class YaraForgeSourceTests : IDisposable
{
    private const string AssetUrl = "https://github.com/YARAHQ/yara-forge/releases/download/T/yara-forge-rules-core.zip";
    private readonly TempDirectory _temp = new();
    private readonly string _active;

    public YaraForgeSourceTests()
    {
        _active = Path.Combine(_temp.Path, "rules", "yara-forge");
    }

    public void Dispose() => _temp.Dispose();

    /// <summary>Derlenebilen, birbirinden farklı adlı <paramref name="count"/> zararsız kural.</summary>
    private static string Rules(int count, string prefix = "Kural")
    {
        var builder = new StringBuilder();
        for (int i = 0; i < count; i++)
        {
            builder.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"rule {prefix}_{i} {{ meta: score = 75 strings: $a = \"kalkan-test-{prefix}-{i}\" condition: $a }}");
        }

        return builder.ToString();
    }

    private static string ReleaseJson(string tag, byte[] zip, bool includeDigest = true)
    {
        string digest = includeDigest ? $",\"digest\":\"sha256:{FakeHttpHandler.Sha256Hex(zip)}\"" : string.Empty;
        return $$"""
            {"tag_name":"{{tag}}","assets":[
              {"name":"yara-forge-rule-issues.yml","browser_download_url":"https://github.com/x/issues.yml","digest":"sha256:00"},
              {"name":"yara-forge-rules-core.zip","browser_download_url":"{{AssetUrl}}"{{digest}}}
            ]}
            """;
    }

    private (YaraForgeSource Source, FakeHttpHandler Handler, SecureDownloader Downloader) Create(string tag, byte[] zip, bool includeDigest = true, byte[]? served = null)
    {
        var handler = new FakeHttpHandler()
            .OnText(YaraForgeSource.LatestReleaseUrl.ToString(), ReleaseJson(tag, zip, includeDigest))
            .OnBytes(AssetUrl, served ?? zip);
        var downloader = new SecureDownloader(Path.Combine(_temp.Path, "staging"), handler);
        return (new YaraForgeSource(downloader, new RuleDirectorySwitcher(_active)), handler, downloader);
    }

    [Fact]
    public async Task Verified_package_is_activated_and_previous_version_is_kept()
    {
        TestTargets.RequireYara();
        byte[] v1 = FakeHttpHandler.Zip(("packages/core/yara-rules-core.yar", Rules(120)));
        var (first, _, d1) = Create("20261101", v1);
        using (d1)
        {
            UpdateOutcome outcome = await first.UpdateAsync(null, TestContext.Current.CancellationToken);
            outcome.Status.ShouldBe(UpdateStatus.Updated, outcome.Message);
            outcome.ItemCount.ShouldBe(120);
        }

        byte[] v2 = FakeHttpHandler.Zip(("packages/core/yara-rules-core.yar", Rules(130, "Yeni")));
        var (second, _, d2) = Create("20261108", v2);
        using (d2)
        {
            (await second.UpdateAsync(null, TestContext.Current.CancellationToken)).Status.ShouldBe(UpdateStatus.Updated);
        }

        var switcher = new RuleDirectorySwitcher(_active);
        switcher.ActiveVersion.ShouldBe("20261108 (core)");
        switcher.PreviousVersion.ShouldBe("20261101 (core)");

        switcher.Rollback().ShouldBe("20261101 (core)");
        switcher.ActiveVersion.ShouldBe("20261101 (core)");
        File.ReadAllText(Directory.EnumerateFiles(_active, "*.yar").Single()).ShouldContain("Kural_0");
    }

    [Fact]
    public async Task Same_release_is_reported_up_to_date_without_downloading_the_package()
    {
        TestTargets.RequireYara();
        byte[] zip = FakeHttpHandler.Zip(("rules.yar", Rules(110)));
        var (source, handler, downloader) = Create("T1", zip);
        using (downloader)
        {
            await source.UpdateAsync(null, TestContext.Current.CancellationToken);
            handler.Requests.Clear();

            UpdateOutcome again = await source.UpdateAsync(null, TestContext.Current.CancellationToken);

            again.Status.ShouldBe(UpdateStatus.UpToDate);
            handler.Requests.ShouldHaveSingleItem().ToString().ShouldBe(YaraForgeSource.LatestReleaseUrl.ToString());
        }
    }

    [Fact]
    public async Task Package_without_published_digest_is_refused()
    {
        byte[] zip = FakeHttpHandler.Zip(("rules.yar", Rules(110)));
        var (source, _, downloader) = Create("T1", zip, includeDigest: false);
        using (downloader)
        {
            var ex = await Should.ThrowAsync<UpdateException>(() => source.UpdateAsync(null, TestContext.Current.CancellationToken));
            ex.Message.ShouldContain("SHA-256 özeti yayımlanmamış");
            Directory.Exists(_active).ShouldBeFalse();
        }
    }

    [Fact]
    public async Task Tampered_package_is_refused_and_active_rules_stay()
    {
        TestTargets.RequireYara();
        byte[] good = FakeHttpHandler.Zip(("rules.yar", Rules(110)));
        var (first, _, d1) = Create("T1", good);
        using (d1)
        {
            await first.UpdateAsync(null, TestContext.Current.CancellationToken);
        }

        byte[] announced = FakeHttpHandler.Zip(("rules.yar", Rules(120, "Yeni")));
        byte[] tampered = FakeHttpHandler.Zip(("rules.yar", Rules(120, "Kotu")));
        var (second, _, d2) = Create("T2", announced, served: tampered);
        using (d2)
        {
            var ex = await Should.ThrowAsync<UpdateException>(() => second.UpdateAsync(null, TestContext.Current.CancellationToken));
            ex.Message.ShouldContain("SHA-256 uyuşmuyor");
        }

        new RuleDirectorySwitcher(_active).ActiveVersion.ShouldBe("T1 (core)");
    }

    [Fact]
    public async Task Package_with_uncompilable_rules_is_not_activated()
    {
        TestTargets.RequireYara();
        byte[] broken = FakeHttpHandler.Zip(("rules.yar", Rules(110) + "rule Bozuk { condition: tanimsiz }"));
        var (source, _, downloader) = Create("T1", broken);
        using (downloader)
        {
            var ex = await Should.ThrowAsync<UpdateException>(() => source.UpdateAsync(null, TestContext.Current.CancellationToken));
            ex.Message.ShouldContain("derlenemedi");
        }

        Directory.Exists(_active).ShouldBeFalse();
        Directory.EnumerateDirectories(Path.GetDirectoryName(_active)!, ".staging-*").ShouldBeEmpty();
    }

    [Fact]
    public async Task Package_with_too_few_rules_is_not_activated()
    {
        TestTargets.RequireYara();
        var (source, _, downloader) = Create("T1", FakeHttpHandler.Zip(("rules.yar", Rules(3))));
        using (downloader)
        {
            var ex = await Should.ThrowAsync<UpdateException>(() => source.UpdateAsync(null, TestContext.Current.CancellationToken));
            ex.Message.ShouldContain("en az");
        }
    }

    [Fact]
    public void Extraction_ignores_paths_and_non_rule_files()
    {
        string destination = Directory.CreateDirectory(Path.Combine(_temp.Path, "hedef")).FullName;
        string zipPath = Path.Combine(_temp.Path, "p.zip");
        File.WriteAllBytes(zipPath, FakeHttpHandler.Zip(
            ("../../kacak.yar", "rule A { condition: false }"),
            ("klasor/b.yara", "rule B { condition: false }"),
            ("beni-oku.txt", "kural değil"),
            ("calistir.exe", "MZ")));

        YaraForgeSource.ExtractRuleFiles(zipPath, destination);

        string[] files = [.. Directory.EnumerateFiles(destination).Select(Path.GetFileName)!];
        files.Length.ShouldBe(2);
        files.ShouldAllBe(f => f.EndsWith(".yar", StringComparison.Ordinal));
        File.Exists(Path.Combine(_temp.Path, "kacak.yar")).ShouldBeFalse("zip yol geçişi (../) dışarı yazamamalı");
    }

    [Fact]
    public void Release_parsing_requires_https_asset()
    {
        string json = """{"tag_name":"T","assets":[{"name":"yara-forge-rules-core.zip","browser_download_url":"http://x/y.zip","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}]}""";

        Should.Throw<UpdateException>(() => YaraForgeSource.ParseRelease(json, "yara-forge-rules-core.zip"));
    }
}
