using Kalkan.Core.Engines;
using Kalkan.Engines.Heuristics;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Engines;

/// <summary>
/// Sezgisel PE motoru. Şüpheli yapılar sentetik PE görüntüleriyle sınanır; gerçek zararlı yazılım kullanılmaz.
/// Yanlış pozitif tarafı gerçek Windows ve .NET dosyalarıyla sınanır.
/// </summary>
public sealed class HeuristicEngineTests
{
    private static readonly (string, string[])[] s_normalImports =
    [
        ("KERNEL32.dll", ["GetModuleHandleW", "ExitProcess", "GetCommandLineW", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle", "GetLastError"]),
        ("USER32.dll", ["MessageBoxW"]),
    ];

    private static async Task<EngineResult> ScanAsync(byte[] content, string name = "ornek.exe")
        => await new HeuristicEngine().ScanAsync(TestTargets.FromBytes(content, name), TestContext.Current.CancellationToken);

    private static TestPeBuilder Normal() => new TestPeBuilder()
        .Section(".text", TestPeBuilder.Code, TestPeBuilder.PlainCode(8192))
        .Section(".rdata", TestPeBuilder.Data, new byte[2048])
        .Imports(s_normalImports);

    [Fact]
    public async Task Ordinary_executable_is_clean()
    {
        EngineResult result = await ScanAsync(Normal().Build());

        result.Kind.ShouldBe(EngineResultKind.Clean, string.Join("; ", result.Reasons ?? []));
    }

    [Fact]
    public void Analyzer_reads_sections_entry_point_and_imports()
    {
        PeAnalysis pe = PeAnalyzer.Analyze(Normal().Build()).ShouldNotBeNull();

        pe.Is64Bit.ShouldBeTrue();
        pe.IsDll.ShouldBeFalse();
        pe.Sections.Select(s => s.Name).ShouldBe([".text", ".rdata", ".idata"]);
        pe.EntryPointSection!.Name.ShouldBe(".text");
        pe.Imports.ShouldContain("kernel32.dll!createfilew");
        pe.Imports.ShouldContain("user32.dll!messageboxw");
        pe.ImportedLibraryCount.ShouldBe(2);
    }

    [Fact]
    public async Task Packed_writable_code_with_packer_section_reaches_suspicious_threshold()
    {
        byte[] pe = new TestPeBuilder()
            .Section("UPX0", TestPeBuilder.Code | System.Reflection.PortableExecutable.SectionCharacteristics.MemWrite, [], virtualSize: 256 * 1024)
            .Section("UPX1", TestPeBuilder.Code | System.Reflection.PortableExecutable.SectionCharacteristics.MemWrite, TestSamples.RandomBytes(32 * 1024, seed: 9))
            .EntryIn("UPX1")
            .Imports(s_normalImports)
            .Build();

        EngineResult result = await ScanAsync(pe);

        result.Kind.ShouldBe(EngineResultKind.Suspicious);
        result.Score.ShouldBe(70); // W+X 25 + entropi 20 + paketleyici 15 + boş bölüm 10
        result.Reasons!.ShouldContain(r => r.Contains("paketleyici", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Cygwin_runtime_markers_do_not_reach_suspicious_threshold()
    {
        // msys-2.0.dll (Git for Windows): yazılabilir ".autoloa" + ".cygwin_" ve fork taklidi için süreç API'leri.
        byte[] pe = new TestPeBuilder()
            .Section(".text", TestPeBuilder.Code, TestPeBuilder.PlainCode(8192))
            .Section(".autoloa", TestPeBuilder.Code | System.Reflection.PortableExecutable.SectionCharacteristics.MemWrite, TestPeBuilder.PlainCode(512))
            .Section(".cygwin_", TestPeBuilder.Data, new byte[256])
            .AsDll()
            .Imports(("kernel32.dll", ["ExitProcess"]), ("ntdll.dll", ["NtUnmapViewOfSection"]), ("kernel32.dll", ["WriteProcessMemory", "SetThreadContext", "ResumeThread"]))
            .Build();

        EngineResult result = await ScanAsync(pe);

        (result.Kind == EngineResultKind.Clean || result.Score < 60).ShouldBeTrue();
    }

    [Fact]
    public async Task Writable_autoload_section_without_cygwin_marker_is_still_flagged()
    {
        byte[] pe = new TestPeBuilder()
            .Section(".text", TestPeBuilder.Code, TestPeBuilder.PlainCode(8192))
            .Section(".autoloa", TestPeBuilder.Code | System.Reflection.PortableExecutable.SectionCharacteristics.MemWrite, TestPeBuilder.PlainCode(512))
            .Imports(s_normalImports)
            .Build();

        EngineResult result = await ScanAsync(pe);

        result.Kind.ShouldBe(EngineResultKind.Suspicious);
        result.Reasons!.ShouldContain(r => r.Contains("yazılabilir", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Upx_alone_stays_below_threshold()
    {
        // Meşru araçların çoğu UPX ile paketlenir; bu tek işaret tek başına alarm üretmemeli.
        byte[] pe = new TestPeBuilder()
            .Section("UPX1", TestPeBuilder.Code, TestPeBuilder.PlainCode(8192))
            .Imports(s_normalImports)
            .Build();

        EngineResult result = await ScanAsync(pe);

        result.Score.ShouldBeLessThan(60);
    }

    [Fact]
    public async Task Process_injection_api_sequence_is_flagged()
    {
        byte[] pe = Normal()
            .Imports(("KERNEL32.dll", ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]))
            .Build();

        EngineResult result = await ScanAsync(pe);

        result.Kind.ShouldBe(EngineResultKind.Suspicious);
        result.Reasons!.ShouldContain(r => r.Contains("enjeksiyonu", StringComparison.Ordinal));
        result.Score.ShouldBe(30);
    }

    [Fact]
    public async Task Process_hollowing_sequence_is_flagged()
    {
        byte[] pe = Normal()
            .Imports(("ntdll.dll", ["NtUnmapViewOfSection"]), ("KERNEL32.dll", ["WriteProcessMemory", "SetThreadContext", "ResumeThread", "VirtualAllocEx"]))
            .Build();

        (await ScanAsync(pe)).Reasons!.ShouldContain(r => r.Contains("hollowing", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Entry_point_outside_sections_is_flagged()
    {
        byte[] pe = Normal().EntryRva(0x50000).Build();

        (await ScanAsync(pe)).Reasons!.ShouldContain(r => r.Contains("Giriş noktası hiçbir bölümün", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Entry_point_in_data_section_is_flagged()
    {
        byte[] pe = Normal().EntryIn(".rdata").Build();

        (await ScanAsync(pe)).Reasons!.ShouldContain(r => r.Contains("çalıştırılamaz bölümde", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Executable_without_imports_and_dynamic_resolution_are_flagged()
    {
        byte[] noImports = new TestPeBuilder().Section(".text", TestPeBuilder.Code, TestPeBuilder.PlainCode(4096)).Build();
        byte[] dynamic = new TestPeBuilder()
            .Section(".text", TestPeBuilder.Code, TestPeBuilder.PlainCode(4096))
            .Imports(("KERNEL32.dll", ["LoadLibraryA", "GetProcAddress"]))
            .Build();

        (await ScanAsync(noImports)).Reasons!.ShouldContain(r => r.Contains("İçe aktarma tablosu yok", StringComparison.Ordinal));
        (await ScanAsync(dynamic)).Reasons!.ShouldContain(r => r.Contains("LoadLibrary/GetProcAddress", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Resource_only_dll_without_imports_is_not_flagged()
    {
        byte[] dll = new TestPeBuilder().Section(".rsrc", TestPeBuilder.Data, new byte[4096]).AsDll().EntryRva(0).Build();

        (await ScanAsync(dll, "kaynak.dll")).Kind.ShouldBe(EngineResultKind.Clean);
    }

    [Theory]
    [InlineData("fatura.pdf.exe")]
    [InlineData("Fotograf.JPG.scr")]
    public async Task Double_extension_is_flagged_even_for_non_pe_content(string name)
    {
        EngineResult result = await ScanAsync("bu bir PE değil, yine de adı aldatıcı"u8.ToArray(), name);

        result.Kind.ShouldBe(EngineResultKind.Suspicious);
        result.Score.ShouldBe(30);
    }

    [Fact]
    public async Task Right_to_left_override_in_name_is_flagged()
    {
        EngineResult result = await ScanAsync(Normal().Build(), "rapor‮fdp.exe");

        result.Reasons!.ShouldContain(r => r.Contains("U+202E", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("rapor.exe")]
    [InlineData("setup.v2.exe")]
    [InlineData("belge.pdf")]
    public async Task Normal_names_are_not_flagged(string name)
    {
        (await ScanAsync(Normal().Build(), name)).Kind.ShouldBe(EngineResultKind.Clean);
    }

    [Fact]
    public async Task Malformed_mz_file_does_not_throw_or_alarm()
    {
        byte[] broken = [(byte)'M', (byte)'Z', .. TestSamples.RandomBytes(500, seed: 4)];

        (await ScanAsync(broken, "bozuk.exe")).Kind.ShouldBe(EngineResultKind.Clean);
    }

    [Fact]
    public async Task Oversized_pe_is_not_scanned()
    {
        var engine = new HeuristicEngine(new HeuristicOptions { MaxFileBytes = 1024 });

        EngineResult result = await engine.ScanAsync(TestTargets.FromBytes(Normal().Build(), "buyuk.exe"), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.NotScanned);
    }

    [Fact]
    public void Entropy_values()
    {
        PeAnalyzer.Entropy(new byte[1000]).ShouldBe(0);
        PeAnalyzer.Entropy(TestSamples.RandomBytes(100_000)).ShouldBeGreaterThan(7.9);
        PeAnalyzer.Entropy(TestPeBuilder.PlainCode(4096)).ShouldBeLessThan(5);
    }

    [Fact]
    public async Task Kalkan_own_assemblies_are_clean()
    {
        string path = typeof(HeuristicEngine).Assembly.Location;

        EngineResult result = await new HeuristicEngine().ScanAsync(TestTargets.FromFile(path), TestContext.Current.CancellationToken);

        result.Kind.ShouldBe(EngineResultKind.Clean, string.Join("; ", result.Reasons ?? []));
    }

    [Theory]
    [InlineData("notepad.exe")]
    [InlineData("kernel32.dll")]
    [InlineData("ntdll.dll")]
    [InlineData("cmd.exe")]
    public async Task Windows_system_files_stay_below_the_suspicious_threshold(string name)
    {
        string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), name);
        Assert.SkipUnless(File.Exists(path), $"{path} bu sistemde yok.");

        EngineResult result = await new HeuristicEngine().ScanAsync(TestTargets.FromFile(path), TestContext.Current.CancellationToken);

        result.Score.ShouldBeLessThan(60, string.Join("; ", result.Reasons ?? []));
    }
}
