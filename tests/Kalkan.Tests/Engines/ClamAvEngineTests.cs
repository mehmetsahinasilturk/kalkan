using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Engines.ClamAV;
using Kalkan.Engines.Hash;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Engines;

/// <summary>
/// ClamAV motoru: sahte clamd sunucusuyla protokol ve eşleme testleri. Gerçek clamd ile uçtan uca test
/// <see cref="RealClamdTests"/> içindedir (CI'da çalışır).
/// </summary>
public sealed class ClamAvEngineTests
{
    private static ClamdOptions OptionsFor(FakeClamdServer server, int chunkSize = 64 * 1024)
        => new() { Port = server.Port, ChunkSize = chunkSize, CommandTimeout = TimeSpan.FromSeconds(10) };

    [Theory]
    [InlineData("127.0.0.1:3310", "127.0.0.1", 3310)]
    [InlineData("localhost:4000", "127.0.0.1", 4000)]
    [InlineData("localhost", "127.0.0.1", 3310)]
    [InlineData("[::1]:3311", "::1", 3311)]
    [InlineData("::1", "::1", 3310)]
    [InlineData("3312", "127.0.0.1", 3312)]
    public void Parse_accepts_loopback_endpoints(string text, string address, int port)
    {
        ClamdOptions options = ClamdOptions.Parse(text);

        options.Address.ToString().ShouldBe(address);
        options.Port.ShouldBe(port);
    }

    [Theory]
    [InlineData("10.0.0.5:3310")]
    [InlineData("192.168.1.10")]
    [InlineData("clamav.example.com:3310")]
    [InlineData("127.0.0.1:99999")]
    [InlineData("127.0.0.1:abc")]
    public void Parse_rejects_remote_or_invalid_endpoints(string text)
    {
        // Gizlilik kuralı: dosya içeriği başka bir makineye gönderilemez.
        Should.Throw<ArgumentException>(() => ClamdOptions.Parse(text));
    }

    [Fact]
    public void Client_rejects_non_loopback_options_built_in_code()
    {
        var remote = new ClamdOptions { Address = System.Net.IPAddress.Parse("8.8.8.8") };

        Should.Throw<ArgumentException>(() => new ClamdClient(remote));
    }

    [Theory]
    [InlineData("stream: OK", ClamdScanStatus.Clean, null)]
    [InlineData("stream: Win.Test.EICAR_HDB-1 FOUND", ClamdScanStatus.Found, "Win.Test.EICAR_HDB-1")]
    [InlineData("stream: Heuristics.Encrypted.Zip FOUND", ClamdScanStatus.Found, "Heuristics.Encrypted.Zip")]
    [InlineData("INSTREAM size limit exceeded. ERROR", ClamdScanStatus.Error, null)]
    [InlineData("stream: Can't allocate memory ERROR", ClamdScanStatus.Error, null)]
    [InlineData("stream:  FOUND", ClamdScanStatus.Error, null)]
    public void Response_parsing(string response, ClamdScanStatus status, string? signature)
    {
        ClamdScanResult result = ClamdClient.ParseScanResponse(response);

        result.Status.ShouldBe(status);
        result.Signature.ShouldBe(signature);
    }

    [Fact]
    public async Task Detects_eicar_sent_over_instream()
    {
        byte[] eicar = TestSamples.EicarBytes();
        await using var server = new FakeClamdServer(content =>
            content.AsSpan().SequenceEqual(eicar) ? "stream: Win.Test.EICAR_HDB-1 FOUND" : "stream: OK");
        var engine = new ClamAvEngine(new ClamdClient(OptionsFor(server)));
        await engine.InitializeAsync(TestContext.Current.CancellationToken);

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(eicar), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Detected);
        result.ThreatName.ShouldBe("ClamAV.Win.Test.EICAR_HDB-1");
        result.Severity.ShouldBe(Severity.Low);
        engine.Version.ShouldBe("ClamAV 1.5.5/27000/Fake");
    }

    [Fact]
    public async Task Large_content_is_split_into_chunks_and_reassembled_exactly()
    {
        byte[] content = TestSamples.RandomBytes(300_000, seed: 3);
        await using var server = new FakeClamdServer(_ => "stream: OK");
        var client = new ClamdClient(OptionsFor(server, chunkSize: 64 * 1024));

        ClamdScanResult result = await client.ScanStreamAsync(new MemoryStream(content), TestContext.Current.CancellationToken);

        result.Status.ShouldBe(ClamdScanStatus.Clean);
        server.ReceivedContents.ShouldHaveSingleItem().ShouldBe(content);
        server.ReceivedChunkSizes.ShouldBe([65536, 65536, 65536, 65536, 37856]);
    }

    [Fact]
    public async Task Empty_content_is_valid()
    {
        await using var server = new FakeClamdServer(_ => "stream: OK");
        var client = new ClamdClient(OptionsFor(server));

        ClamdScanResult result = await client.ScanStreamAsync(new MemoryStream([]), TestContext.Current.CancellationToken);

        result.Status.ShouldBe(ClamdScanStatus.Clean);
        server.ReceivedContents.ShouldHaveSingleItem().ShouldBeEmpty();
    }

    [Fact]
    public async Task Heuristic_detections_are_only_suspicious()
    {
        await using var server = new FakeClamdServer(_ => "stream: Heuristics.Phishing.Email.SpoofedDomain FOUND");
        var engine = new ClamAvEngine(new ClamdClient(OptionsFor(server)));

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes([1, 2, 3]), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Suspicious);
        result.Score.ShouldBe(ClamAvEngine.HeuristicScore);
        result.Score.ShouldBeLessThan(60, "ClamAV sezgisi tek başına varsayılan eşiği geçmemeli");
    }

    [Theory]
    [InlineData("PUA.Win.Packer.Upx-1", Severity.Medium)]
    [InlineData("Win.Trojan.Agent-123", Severity.High)]
    public void Severity_mapping(string signature, Severity expected)
    {
        EngineResult result = ClamAvEngine.Map(new ClamdScanResult(ClamdScanStatus.Found, signature, $"stream: {signature} FOUND"));

        result.Kind.ShouldBe(EngineResultKind.Detected);
        result.Severity.ShouldBe(expected);
    }

    [Fact]
    public async Task Clamd_error_response_becomes_failed_result()
    {
        await using var server = new FakeClamdServer(_ => "INSTREAM size limit exceeded. ERROR");
        var engine = new ClamAvEngine(new ClamdClient(OptionsFor(server)));

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes([1]), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Failed);
        result.Message!.ShouldContain("size limit");
    }

    [Fact]
    public async Task Content_over_stream_limit_is_not_scanned_and_not_sent()
    {
        await using var server = new FakeClamdServer(_ => "stream: OK");
        var options = OptionsFor(server) with { MaxStreamBytes = 1024 };
        var engine = new ClamAvEngine(new ClamdClient(options));

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(new byte[2048]), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.NotScanned);
        server.ReceivedContents.ShouldBeEmpty();
    }

    [Fact]
    public async Task Initialization_fails_cleanly_when_clamd_is_not_running()
    {
        // Dinlenmeyen bir port: önce açıp hemen kapatarak boş bir port al.
        int unusedPort;
        await using (var temp = new FakeClamdServer(_ => "stream: OK"))
        {
            unusedPort = temp.Port;
        }

        var engine = new ClamAvEngine(new ClamdClient(new ClamdOptions { Port = unusedPort, ConnectTimeout = TimeSpan.FromSeconds(2) }));

        var ex = await Should.ThrowAsync<InvalidOperationException>(() => engine.InitializeAsync(TestContext.Current.CancellationToken));
        ex.Message.ShouldContain("bağlanılamadı");
    }

    [Fact]
    public async Task Unresponsive_clamd_times_out_as_failed_result()
    {
        await using var server = new FakeClamdServer(_ => "stream: OK", respond: false);
        var options = new ClamdOptions { Port = server.Port, CommandTimeout = TimeSpan.FromMilliseconds(500) };
        var engine = new ClamAvEngine(new ClamdClient(options));

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes([1, 2, 3]), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Failed);
        result.Message!.ShouldContain("yanıt vermedi");
    }

    [Fact]
    public async Task Parallel_scans_use_independent_connections()
    {
        await using var server = new FakeClamdServer(content => content.Length % 2 == 0 ? "stream: OK" : "stream: Test.Odd FOUND");
        var engine = new ClamAvEngine(new ClamdClient(OptionsFor(server)));

        EngineResult[] results = await Task.WhenAll(Enumerable.Range(1, 40).Select(async i =>
            await engine.ScanAsync(TestTargets.FromBytes(new byte[i]), TestContext.Current.CancellationToken)));

        for (int i = 1; i <= 40; i++)
        {
            results[i - 1].Kind.ShouldBe(i % 2 == 0 ? EngineResultKind.Clean : EngineResultKind.Detected, $"boyut {i}");
        }
    }

    [Fact]
    public async Task Harmless_test_file_is_reported_with_engine_prefix()
    {
        byte[] harmless = BuiltInSignatures.HarmlessTestBytes;
        await using var server = new FakeClamdServer(content =>
            content.AsSpan().SequenceEqual(harmless) ? "stream: Kalkan.Test.Harmless.UNOFFICIAL FOUND" : "stream: OK");
        var engine = new ClamAvEngine(new ClamdClient(OptionsFor(server)));

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(harmless), TestContext.Current.CancellationToken);

        result.ThreatName.ShouldBe("ClamAV.Kalkan.Test.Harmless.UNOFFICIAL");
        result.Severity.ShouldBe(Severity.Low);
    }
}
