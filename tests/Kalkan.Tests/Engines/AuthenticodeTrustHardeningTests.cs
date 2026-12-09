using System.Runtime.Versioning;
using Kalkan.Core.Detection;
using Kalkan.Core.Scanning;
using Kalkan.Core.Trust;
using Kalkan.Engines.Trust;
using Kalkan.Engines.Trust.Native;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Engines;

/// <summary>
/// FAZ 9: Authenticode önbellekli iptal denetimi, MD2/MD4 reddi ve VerdictAggregator.ApplyTrust güvenlik testleri.
/// </summary>
public sealed class AuthenticodeTrustHardeningTests : IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    [SupportedOSPlatform("windows")]
    public void WinVerifyTrust_flags_enable_cached_revocation_and_disable_weak_hashes_without_network()
    {
        uint flags = AuthenticodeTrustProvider.VerificationProvFlags;

        (flags & AuthenticodeTrustProvider.WtdRevocationCheckChain).ShouldNotBe(0u);
        (flags & WinTrustNative.WtdCacheOnlyUrlRetrieval).ShouldNotBe(0u);
        (flags & AuthenticodeTrustProvider.WtdDisableMd2AndMd4).ShouldNotBe(0u);
        (flags & WinTrustNative.WtdRevocationCheckNone).ShouldBe(0u);
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Windows_system_binary_is_verified_as_MicrosoftSigned_with_cached_revocation_enabled()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string kernel32 = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
        var provider = new AuthenticodeTrustProvider();

        FileTrust trust = provider.Evaluate(kernel32);

        trust.Level.ShouldBe(TrustLevel.MicrosoftSigned);
        trust.IsValidlySigned.ShouldBeTrue();
    }

    [Fact]
    [SupportedOSPlatform("windows")]
    public void Unsigned_temp_file_returns_NotSigned()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string file = _temp.WriteFile("imzasiz.bin", "merhaba");
        var provider = new AuthenticodeTrustProvider();

        FileTrust trust = provider.Evaluate(file);

        trust.Level.ShouldBe(TrustLevel.NotSigned);
        trust.IsValidlySigned.ShouldBeFalse();
    }

    [Fact]
    public void ApplyTrust_never_downgrades_Malicious_for_non_Microsoft_TrustedPublisher()
    {
        var trust = new FileTrust(TrustLevel.TrustedPublisher, "Ornek Yayinci Ltd.");

        (Verdict verdict, string? note) = VerdictAggregator.ApplyTrust(Verdict.Malicious, trust);

        verdict.ShouldBe(Verdict.Malicious);
        note.ShouldBeNull();
    }

    [Theory]
    [InlineData(Verdict.Malicious)]
    [InlineData(Verdict.Suspicious)]
    public void ApplyTrust_never_downgrades_verdict_for_InvalidSignature(Verdict input)
    {
        var trust = new FileTrust(TrustLevel.InvalidSignature, "0x800B010C");

        (Verdict verdict, string? note) = VerdictAggregator.ApplyTrust(input, trust);

        verdict.ShouldBe(input);
        note.ShouldBeNull();
    }
}