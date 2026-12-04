using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Kalkan.Tests.TestSupport;

/// <summary>
/// Ağa çıkmadan HTTP yanıtı üreten sahte işleyici. Güncelleyici testleri gerçek sunuculara bağlanmaz.
/// </summary>
internal sealed class FakeHttpHandler : HttpMessageHandler
{
    private readonly Dictionary<string, Func<HttpRequestMessage, HttpResponseMessage>> _routes = new(StringComparer.Ordinal);

    /// <summary>Yapılan isteklerin adresleri.</summary>
    public List<Uri> Requests { get; } = [];

    /// <summary>Bir adres için yanıt tanımlar.</summary>
    public FakeHttpHandler On(string url, Func<HttpRequestMessage, HttpResponseMessage> respond)
    {
        _routes[url] = respond;
        return this;
    }

    public FakeHttpHandler OnBytes(string url, byte[] content, string? etag = null)
        => On(url, request =>
        {
            if (etag is not null && request.Headers.IfNoneMatch.Any(e => e.Tag == etag))
            {
                return new HttpResponseMessage(HttpStatusCode.NotModified);
            }

            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(content) };
            if (etag is not null)
            {
                response.Headers.ETag = new System.Net.Http.Headers.EntityTagHeaderValue(etag);
            }

            return response;
        });

    public FakeHttpHandler OnText(string url, string content, string? etag = null) => OnBytes(url, Encoding.UTF8.GetBytes(content), etag);

    public FakeHttpHandler OnStatus(string url, HttpStatusCode status) => On(url, _ => new HttpResponseMessage(status));

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request.RequestUri!);
        HttpResponseMessage response = _routes.TryGetValue(request.RequestUri!.ToString(), out var respond)
            ? respond(request)
            : new HttpResponseMessage(HttpStatusCode.NotFound);
        response.RequestMessage ??= request;
        return Task.FromResult(response);
    }

    /// <summary>Verilen dosyaları içeren bir zip arşivi üretir.</summary>
    public static byte[] Zip(params (string Name, string Content)[] entries)
    {
        using var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach ((string name, string content) in entries)
            {
                ZipArchiveEntry entry = archive.CreateEntry(name);
                using Stream stream = entry.Open();
                stream.Write(Encoding.UTF8.GetBytes(content));
            }
        }

        return buffer.ToArray();
    }

    public static string Sha256Hex(byte[] content) => Convert.ToHexStringLower(SHA256.HashData(content));
}
