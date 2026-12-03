using System.Security.Cryptography;
using System.Text;
using Kalkan.Core.Hashing;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Core;

public sealed class StreamingSha256HasherTests
{
    private readonly StreamingSha256Hasher _hasher = new();

    [Theory]
    [InlineData("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")]
    [InlineData("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]
    public async Task Computes_known_test_vectors(string input, string expected)
    {
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(input));

        Sha256Hash hash = await _hasher.ComputeSha256Async(stream, TestContext.Current.CancellationToken);

        hash.ToString().ShouldBe(expected);
    }

    [Fact]
    public async Task Multi_chunk_stream_matches_one_shot_hash()
    {
        // 1 MB'lık tamponun 3,5 katı: parça sınırlarının doğru birleştirildiğini doğrular.
        byte[] data = TestSamples.RandomBytes((StreamingSha256Hasher.BufferSize * 7) / 2);
        using var stream = new MemoryStream(data);

        Sha256Hash hash = await _hasher.ComputeSha256Async(stream, TestContext.Current.CancellationToken);

        hash.ShouldBe(Sha256Hash.FromBytes(SHA256.HashData(data)));
    }

    [Fact]
    public async Task Honors_cancellation()
    {
        using var stream = new MemoryStream(TestSamples.RandomBytes(1024));
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Should.ThrowAsync<OperationCanceledException>(async () => await _hasher.ComputeSha256Async(stream, cts.Token));
    }
}
