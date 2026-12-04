using System.Net;
using Kalkan.Core.Hashing;
using Kalkan.Tests.TestSupport;
using Kalkan.Updater;

namespace Kalkan.Tests.Updater;

public sealed class SecureDownloaderTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    private SecureDownloader Create(FakeHttpHandler handler) => new(_temp.Path, handler);

    private static DownloadRequest Request(string url, Sha256Hash? expected = null, long max = 1024 * 1024, string? etag = null)
        => new(new Uri(url), max, expected, etag, "test");

    [Fact]
    public async Task Downloads_and_hashes_content()
    {
        byte[] content = TestSamples.RandomBytes(5000);
        using SecureDownloader downloader = Create(new FakeHttpHandler().OnBytes("https://ornek.test/a.bin", content, "\"v1\""));

        DownloadResult result = await downloader.DownloadAsync(Request("https://ornek.test/a.bin"), TestContext.Current.CancellationToken);

        File.ReadAllBytes(result.FilePath!).ShouldBe(content);
        result.Sha256!.Value.ToString().ShouldBe(FakeHttpHandler.Sha256Hex(content));
        result.ETag.ShouldBe("\"v1\"");
    }

    [Theory]
    [InlineData("http://ornek.test/a.bin")]
    [InlineData("ftp://ornek.test/a.bin")]
    public async Task Rejects_non_https_urls_before_connecting(string url)
    {
        var handler = new FakeHttpHandler().OnText(url, "x");
        using SecureDownloader downloader = Create(handler);

        var ex = await Should.ThrowAsync<UpdateException>(() => downloader.DownloadAsync(Request(url), TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("HTTPS");
        handler.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Rejects_redirect_that_ends_on_http()
    {
        var handler = new FakeHttpHandler().On("https://ornek.test/a.bin", request =>
        {
            // Sunucu son adresi HTTP'ye düşürmüş gibi davran.
            request.RequestUri = new Uri("http://kotu.test/a.bin");
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("x"), RequestMessage = request };
        });
        using SecureDownloader downloader = Create(handler);

        await Should.ThrowAsync<UpdateException>(() => downloader.DownloadAsync(Request("https://ornek.test/a.bin"), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Hash_mismatch_is_rejected_and_file_removed()
    {
        using SecureDownloader downloader = Create(new FakeHttpHandler().OnText("https://ornek.test/a.bin", "değiştirilmiş içerik"));
        Sha256Hash expected = Sha256Hash.Parse(FakeHttpHandler.Sha256Hex("özgün içerik"u8.ToArray()));

        var ex = await Should.ThrowAsync<UpdateException>(() =>
            downloader.DownloadAsync(Request("https://ornek.test/a.bin", expected), TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("SHA-256 uyuşmuyor");
        Directory.EnumerateFiles(_temp.Path).ShouldBeEmpty();
    }

    [Fact]
    public async Task Oversized_response_is_rejected()
    {
        using SecureDownloader downloader = Create(new FakeHttpHandler().OnBytes("https://ornek.test/a.bin", new byte[4096]));

        await Should.ThrowAsync<UpdateException>(() =>
            downloader.DownloadAsync(Request("https://ornek.test/a.bin", max: 1000), TestContext.Current.CancellationToken));
        Directory.EnumerateFiles(_temp.Path).ShouldBeEmpty();
    }

    [Fact]
    public async Task Not_modified_returns_without_file()
    {
        using SecureDownloader downloader = Create(new FakeHttpHandler().OnText("https://ornek.test/a.bin", "x", "\"v1\""));

        DownloadResult result = await downloader.DownloadAsync(Request("https://ornek.test/a.bin", etag: "\"v1\""), TestContext.Current.CancellationToken);

        result.NotModified.ShouldBeTrue();
        result.FilePath.ShouldBeNull();
    }

    [Fact]
    public async Task Http_errors_do_not_leak_the_url()
    {
        // URL gizli anahtar içerebilir; hata mesajında yalnızca görünen ad olmalı.
        using SecureDownloader downloader = Create(new FakeHttpHandler().OnStatus("https://ornek.test/GIZLI-ANAHTAR/a.csv", HttpStatusCode.Unauthorized));

        var ex = await Should.ThrowAsync<UpdateException>(() =>
            downloader.DownloadAsync(Request("https://ornek.test/GIZLI-ANAHTAR/a.csv"), TestContext.Current.CancellationToken));

        ex.Message.ShouldContain("401");
        ex.Message.ShouldNotContain("GIZLI-ANAHTAR");
    }
}
