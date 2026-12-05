using System.Security.Cryptography;
using System.Text;
using Kalkan.Cli;
using Kalkan.Cli.Infrastructure;
using Kalkan.Core.Hashing;
using Kalkan.Runtime;
using Kalkan.Tests.TestSupport;
using Kalkan.Updater;
using Kalkan.Updater.SelfUpdate;

namespace Kalkan.Tests.Updater;

/// <summary>8. Aşama: kendi kendini güncelleme (manifest, paket doğrulama, güvenli açma).</summary>
public sealed class SelfUpdateTests : IDisposable
{
    private const string ManifestUrl = "https://updates.example.test/kalkan-update.json";
    private const string PackageUrl = "https://updates.example.test/kalkan-9.9.9-win-x64.zip";

    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private static string Sha(string text) => Sha256Hash.FromBytes(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToString();

    private static byte[] Package(bool corrupt = false, bool extra = false, string? evilEntry = null)
    {
        const string exe = "kalkan-exe";
        const string script = "install";
        string sums = $"{Sha(exe)}  kalkan.exe\n{Sha(script)}  Install-Kalkan.ps1\n";
        var entries = new List<(string, string)>
        {
            ("kalkan.exe", corrupt ? "değiştirilmiş" : exe),
            ("Install-Kalkan.ps1", script),
            ("SHA256SUMS.txt", sums),
        };
        if (extra)
        {
            entries.Add(("fazla.dll", "listede yok"));
        }

        if (evilEntry is not null)
        {
            entries.Add((evilEntry, "kötü"));
        }

        return FakeHttpHandler.Zip([.. entries]);
    }

    private static string Manifest(byte[] package, string version = "9.9.9")
        => $$"""{"version":"{{version}}","url":"{{PackageUrl}}","sha256":"{{Sha256Hash.FromBytes(SHA256.HashData(package))}}","size":{{package.Length}},"notes":"deneme"}""";

    private SelfUpdater Updater(FakeHttpHandler handler) => new(new SecureDownloader(Path.Combine(_temp.Path, "tmp"), handler));

    [Fact]
    public void Versions_parse_with_prefix_and_suffix()
    {
        SelfUpdater.ParseVersion("1.2.3+abc").ShouldBe(new Version(1, 2, 3));
        SelfUpdater.ParseVersion("v2.0.0-beta").ShouldBe(new Version(2, 0, 0));
        SelfUpdater.ParseVersion("saçma").ShouldBeNull();
    }

    [Fact]
    public async Task Check_offers_only_higher_versions()
    {
        byte[] package = Package();
        var handler = new FakeHttpHandler().OnText(ManifestUrl, Manifest(package));
        SelfUpdater updater = Updater(handler);

        SelfUpdateOffer? offer = await updater.CheckAsync(new Uri(ManifestUrl), new Version(0, 1, 0), TestContext.Current.CancellationToken);
        offer.ShouldNotBeNull();
        offer.Version.ShouldBe(new Version(9, 9, 9));

        (await updater.CheckAsync(new Uri(ManifestUrl), new Version(9, 9, 9), TestContext.Current.CancellationToken)).ShouldBeNull();
        (await updater.CheckAsync(new Uri(ManifestUrl), new Version(10, 0, 0), TestContext.Current.CancellationToken)).ShouldBeNull();
    }

    [Theory]
    [InlineData("""{"version":"x","url":"https://a.test/p.zip","sha256":"00","size":5}""")]
    [InlineData("""{"version":"2.0.0","url":"http://a.test/p.zip","sha256":"aa","size":5}""")]
    [InlineData("""{"version":"2.0.0","url":"https://a.test/p.zip","sha256":"zz","size":5}""")]
    [InlineData("değil json")]
    public async Task Check_rejects_bad_manifests(string json)
    {
        var handler = new FakeHttpHandler().OnText(ManifestUrl, json);
        await Should.ThrowAsync<UpdateException>(() => Updater(handler).CheckAsync(new Uri(ManifestUrl), new Version(0, 1), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Http_manifest_url_is_refused()
    {
        var handler = new FakeHttpHandler();
        await Should.ThrowAsync<UpdateException>(() => Updater(handler).CheckAsync(new Uri("http://updates.example.test/m.json"), new Version(0, 1), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Download_verifies_and_extracts_package()
    {
        byte[] package = Package();
        var handler = new FakeHttpHandler().OnText(ManifestUrl, Manifest(package)).OnBytes(PackageUrl, package);
        SelfUpdater updater = Updater(handler);
        SelfUpdateOffer offer = (await updater.CheckAsync(new Uri(ManifestUrl), new Version(0, 1), TestContext.Current.CancellationToken))!;

        StagedUpdate staged = await updater.DownloadAndStageAsync(offer, Path.Combine(_temp.Path, "stage"), TestContext.Current.CancellationToken);

        File.Exists(staged.InstallScript).ShouldBeTrue();
        File.Exists(Path.Combine(staged.Directory, "kalkan.exe")).ShouldBeTrue();
    }

    [Fact]
    public async Task Download_rejects_hash_mismatch_in_manifest()
    {
        byte[] package = Package();
        string wrong = Manifest(Package(corrupt: true));
        var handler = new FakeHttpHandler().OnText(ManifestUrl, wrong).OnBytes(PackageUrl, package);
        SelfUpdater updater = Updater(handler);
        SelfUpdateOffer offer = (await updater.CheckAsync(new Uri(ManifestUrl), new Version(0, 1), TestContext.Current.CancellationToken))!;

        await Should.ThrowAsync<UpdateException>(() => updater.DownloadAndStageAsync(offer, Path.Combine(_temp.Path, "stage"), TestContext.Current.CancellationToken));
        Directory.Exists(Path.Combine(_temp.Path, "stage", "9.9.9")).ShouldBeFalse();
    }

    [Fact]
    public async Task Download_rejects_file_not_matching_checksum_list()
    {
        byte[] package = Package(corrupt: true);
        var handler = new FakeHttpHandler().OnText(ManifestUrl, Manifest(package)).OnBytes(PackageUrl, package);
        SelfUpdater updater = Updater(handler);
        SelfUpdateOffer offer = (await updater.CheckAsync(new Uri(ManifestUrl), new Version(0, 1), TestContext.Current.CancellationToken))!;

        UpdateException ex = await Should.ThrowAsync<UpdateException>(() => updater.DownloadAndStageAsync(offer, Path.Combine(_temp.Path, "stage"), TestContext.Current.CancellationToken));
        ex.Message.ShouldContain("kalkan.exe");
        Directory.Exists(Path.Combine(_temp.Path, "stage", "9.9.9")).ShouldBeFalse();
    }

    [Fact]
    public async Task Download_rejects_unlisted_extra_files()
    {
        byte[] package = Package(extra: true);
        var handler = new FakeHttpHandler().OnText(ManifestUrl, Manifest(package)).OnBytes(PackageUrl, package);
        SelfUpdater updater = Updater(handler);
        SelfUpdateOffer offer = (await updater.CheckAsync(new Uri(ManifestUrl), new Version(0, 1), TestContext.Current.CancellationToken))!;

        await Should.ThrowAsync<UpdateException>(() => updater.DownloadAndStageAsync(offer, Path.Combine(_temp.Path, "stage"), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Download_rejects_zip_slip_entries()
    {
        byte[] package = Package(evilEntry: "../kacak.txt");
        var handler = new FakeHttpHandler().OnText(ManifestUrl, Manifest(package)).OnBytes(PackageUrl, package);
        SelfUpdater updater = Updater(handler);
        SelfUpdateOffer offer = (await updater.CheckAsync(new Uri(ManifestUrl), new Version(0, 1), TestContext.Current.CancellationToken))!;

        await Should.ThrowAsync<UpdateException>(() => updater.DownloadAndStageAsync(offer, Path.Combine(_temp.Path, "stage"), TestContext.Current.CancellationToken));
        File.Exists(Path.Combine(_temp.Path, "stage", "kacak.txt")).ShouldBeFalse();
    }

    [Fact]
    public async Task Cli_reports_up_to_date_and_downloads_on_request()
    {
        byte[] package = Package();
        var handler = new FakeHttpHandler().OnText(ManifestUrl, Manifest(package)).OnBytes(PackageUrl, package);
        var output = new StringWriter();
        var error = new StringWriter();
        var context = new CliContext { Out = output, Error = error, Paths = new AppPaths(_temp.Path), UpdateHttpHandler = handler };

        (await KalkanCli.RunAsync(["self-update", "--manifest-url", ManifestUrl], context, TestContext.Current.CancellationToken)).ShouldBe(ExitCodes.Clean, error.ToString());
        output.ToString().ShouldContain("Yeni sürüm var");
        Directory.Exists(Path.Combine(_temp.Path, "selfupdate", "9.9.9")).ShouldBeFalse();

        (await KalkanCli.RunAsync(["self-update", "--download", "--manifest-url", ManifestUrl], context, TestContext.Current.CancellationToken)).ShouldBe(ExitCodes.Clean, error.ToString());
        output.ToString().ShouldContain("Install-Kalkan.ps1");
        File.Exists(Path.Combine(_temp.Path, "selfupdate", "9.9.9", "Install-Kalkan.ps1")).ShouldBeTrue();
    }

    [Fact]
    public async Task Cli_rejects_http_manifest_url_and_reports_network_failure()
    {
        var error = new StringWriter();
        var context = new CliContext { Out = new StringWriter(), Error = error, Paths = new AppPaths(_temp.Path), UpdateHttpHandler = new FakeHttpHandler() };

        (await KalkanCli.RunAsync(["self-update", "--manifest-url", "http://x.test/m.json"], context, TestContext.Current.CancellationToken)).ShouldBe(ExitCodes.Error);
        (await KalkanCli.RunAsync(["self-update", "--manifest-url", ManifestUrl], context, TestContext.Current.CancellationToken)).ShouldBe(ExitCodes.Error);
        error.ToString().ShouldContain("denetlenemedi");
    }
}
