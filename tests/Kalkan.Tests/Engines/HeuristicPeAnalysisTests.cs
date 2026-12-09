using System.Reflection.PortableExecutable;
using Kalkan.Engines.Heuristics;

namespace Kalkan.Tests.Engines;

/// <summary>
/// FAZ 10: PE overlay entropisi, TLS+packer, anti-debug+packer, bellek dökümü API'leri ve bozuk PE dayanıklılık testleri.
/// </summary>
public sealed class HeuristicPeAnalysisTests
{
    private static readonly HeuristicOptions s_options = new();

    private static PeAnalysis BasePe(
        IReadOnlyList<PeSection>? sections = null,
        IReadOnlySet<string>? imports = null,
        long overlaySize = 0,
        bool hasSecurityDirectory = false,
        double overlayEntropy = 0,
        bool hasTlsDirectory = false)
    {
        var text = new PeSection(".text", SectionCharacteristics.MemExecute | SectionCharacteristics.ContainsCode, 8192, 8192, 6.0);
        IReadOnlyList<PeSection> list = sections ?? [text];
        return new PeAnalysis(
            Is64Bit: true,
            IsDll: false,
            IsDotNet: false,
            Sections: list,
            EntryPointSection: list[0],
            HasEntryPoint: true,
            Imports: imports ?? new HashSet<string>(["kernel32.dll!exitprocess"]),
            ImportedLibraryCount: 1,
            TimeDateStamp: DateTimeOffset.UnixEpoch,
            OverlaySize: overlaySize,
            HasSecurityDirectory: hasSecurityDirectory,
            OverlayEntropy: overlayEntropy,
            HasTlsDirectory: hasTlsDirectory);
    }

    [Fact]
    public void Unsigned_high_entropy_overlay_scores_while_signed_overlay_does_not()
    {
        PeAnalysis unsignedPe = BasePe(overlaySize: 600 * 1024, hasSecurityDirectory: false, overlayEntropy: 7.8);
        PeAnalysis signedPe = BasePe(overlaySize: 600 * 1024, hasSecurityDirectory: true, overlayEntropy: 7.8);

        IReadOnlyList<HeuristicHit> unsignedHits = HeuristicEngine.Evaluate(unsignedPe, s_options);
        IReadOnlyList<HeuristicHit> signedHits = HeuristicEngine.Evaluate(signedPe, s_options);

        unsignedHits.ShouldContain(h => h.Reason.Contains("overlay", StringComparison.OrdinalIgnoreCase));
        signedHits.ShouldBeEmpty();
    }

    [Fact]
    public void Tls_directory_only_scores_when_combined_with_packed_or_high_entropy_code()
    {
        PeAnalysis normalWithTls = BasePe(hasTlsDirectory: true);
        var packedSection = new PeSection("UPX1", SectionCharacteristics.MemExecute | SectionCharacteristics.ContainsCode, 8192, 8192, 7.6);
        PeAnalysis packedWithTls = BasePe(sections: [packedSection], hasTlsDirectory: true);

        HeuristicEngine.Evaluate(normalWithTls, s_options).ShouldBeEmpty();
        HeuristicEngine.Evaluate(packedWithTls, s_options).ShouldContain(h => h.Reason.Contains("TLS", StringComparison.Ordinal));
    }

    [Fact]
    public void Memory_dump_api_sequence_adds_heuristic_score()
    {
        var imports = new HashSet<string>(["kernel32.dll!openprocess", "dbghelp.dll!minidumpwritedump"]);
        PeAnalysis pe = BasePe(imports: imports);

        IReadOnlyList<HeuristicHit> hits = HeuristicEngine.Evaluate(pe, s_options);

        hits.ShouldContain(h => h.Score == 25 && h.Reason.Contains("MiniDumpWriteDump", StringComparison.Ordinal));
    }

    [Fact]
    public void Anti_debug_api_only_scores_when_combined_with_packed_or_high_entropy_code()
    {
        var imports = new HashSet<string>(["kernel32.dll!isdebuggerpresent"]);
        PeAnalysis cleanPe = BasePe(imports: imports);
        var highEntropy = new PeSection(".text", SectionCharacteristics.MemExecute | SectionCharacteristics.ContainsCode, 8192, 8192, 7.7);
        PeAnalysis packedPe = BasePe(sections: [highEntropy], imports: imports);

        HeuristicEngine.Evaluate(cleanPe, s_options).ShouldBeEmpty();
        HeuristicEngine.Evaluate(packedPe, s_options).ShouldContain(h => h.Reason.Contains("anti-debug", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Combined_high_risk_signals_exceed_threshold_while_single_signal_stays_below()
    {
        var packedRwx = new PeSection("UPX1", SectionCharacteristics.MemExecute | SectionCharacteristics.MemWrite | SectionCharacteristics.ContainsCode, 8192, 8192, 7.8);
        var imports = new HashSet<string>(["kernel32.dll!openprocess", "dbghelp.dll!minidumpwritedump", "kernel32.dll!isdebuggerpresent"]);
        PeAnalysis combined = BasePe(sections: [packedRwx], imports: imports, overlaySize: 600 * 1024, overlayEntropy: 7.9, hasTlsDirectory: true);

        int totalScore = HeuristicEngine.Evaluate(combined, s_options).Sum(h => h.Score);
        totalScore.ShouldBeGreaterThanOrEqualTo(60);

        PeAnalysis single = BasePe(overlaySize: 600 * 1024, overlayEntropy: 7.9);
        HeuristicEngine.Evaluate(single, s_options).Sum(h => h.Score).ShouldBeLessThan(60);
    }

    [Fact]
    public void Malformed_or_truncated_MZ_bytes_return_null_without_throwing()
    {
        byte[] truncated = [(byte)'M', (byte)'Z', 0x90, 0x00, 0xFF, 0xFF];
        PeAnalyzer.Analyze(truncated).ShouldBeNull();
    }
}