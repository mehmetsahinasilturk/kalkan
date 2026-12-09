using System.Reflection.PortableExecutable;
using System.Text;

namespace Kalkan.Engines.Heuristics;

/// <summary>Bir PE bölümünün (section) özeti.</summary>
/// <param name="Name">Bölüm adı (ör. ".text", "UPX0").</param>
/// <param name="Characteristics">Bölüm bayrakları.</param>
/// <param name="RawSize">Diskteki boyut.</param>
/// <param name="VirtualSize">Bellekteki boyut.</param>
/// <param name="Entropy">Shannon entropisi (0-8 bit/bayt). 7.2 üstü genellikle sıkıştırılmış veya şifrelenmiş veridir.</param>
public sealed record PeSection(string Name, SectionCharacteristics Characteristics, int RawSize, int VirtualSize, double Entropy)
{
    /// <summary>Çalıştırılabilir bölüm mü.</summary>
    public bool IsExecutable => Characteristics.HasFlag(SectionCharacteristics.MemExecute) || Characteristics.HasFlag(SectionCharacteristics.ContainsCode);

    /// <summary>Yazılabilir bölüm mü.</summary>
    public bool IsWritable => Characteristics.HasFlag(SectionCharacteristics.MemWrite);
}

/// <summary>PE dosyasının sezgisel analiz için gereken özeti.</summary>
/// <param name="Is64Bit">PE32+ mı.</param>
/// <param name="IsDll">DLL mi.</param>
/// <param name="IsDotNet">.NET derlemesi mi (CLR başlığı var).</param>
/// <param name="Sections">Bölümler.</param>
/// <param name="EntryPointSection">Giriş noktasının bulunduğu bölüm; bölüm dışındaysa <c>null</c>.</param>
/// <param name="HasEntryPoint">Giriş noktası adresi sıfırdan farklı mı (DLL'lerde sıfır olabilir).</param>
/// <param name="Imports">İçe aktarılan işlevler, küçük harfli "dll!işlev" biçiminde (sıra numaralılar "dll!#n").</param>
/// <param name="ImportedLibraryCount">İçe aktarılan DLL sayısı.</param>
/// <param name="TimeDateStamp">Derleme zaman damgası (UTC).</param>
/// <param name="OverlaySize">Son bölümden sonra dosyaya eklenmiş veri (yükleyiciler, imza).</param>
/// <param name="HasSecurityDirectory">Authenticode imza dizini var mı.</param>
/// <param name="OverlayEntropy">Overlay verisinin Shannon entropisi (ilk 1 MB örneklem; overlay yoksa 0).</param>
/// <param name="HasTlsDirectory">PE TLS geri çağrı dizini var mı.</param>
public sealed record PeAnalysis(
    bool Is64Bit,
    bool IsDll,
    bool IsDotNet,
    IReadOnlyList<PeSection> Sections,
    PeSection? EntryPointSection,
    bool HasEntryPoint,
    IReadOnlySet<string> Imports,
    int ImportedLibraryCount,
    DateTimeOffset TimeDateStamp,
    long OverlaySize,
    bool HasSecurityDirectory,
    double OverlayEntropy = 0,
    bool HasTlsDirectory = false);

/// <summary>
/// PE (Windows çalıştırılabilir) dosyalarını güvenli biçimde ayrıştırır.
/// </summary>
/// <remarks>
/// Başlıklar <see cref="PEReader"/> ile okunur (sınır denetimli, bozuk dosyada istisna fırlatır).
/// İçe aktarma tablosu Kalkan tarafından elle ayrıştırılır; her okuma bellekteki görüntünün sınırları içinde
/// tutulur ve tanımlayıcı/işlev sayıları sınırlıdır. Bu yüzden kötü niyetli olarak bozulmuş bir dosya analizciyi
/// sonsuz döngüye sokamaz veya bellek dışına okutamaz. Dosya asla çalıştırılmaz veya yüklenmez.
/// </remarks>
public static class PeAnalyzer
{
    private const int MaxImportDescriptors = 512;
    private const int MaxImportedFunctions = 8192;
    private const int MaxNameLength = 256;

    /// <summary>İçerik "MZ" ile mi başlıyor (PE adayı).</summary>
    public static bool LooksLikePe(ReadOnlySpan<byte> header) => header.Length >= 2 && header[0] == (byte)'M' && header[1] == (byte)'Z';

    /// <summary>Bellekteki görüntüyü ayrıştırır.</summary>
    /// <returns>PE değilse veya ayrıştırılamıyorsa <c>null</c>.</returns>
    public static PeAnalysis? Analyze(byte[] image)
    {
        ArgumentNullException.ThrowIfNull(image);
        if (!LooksLikePe(image))
        {
            return null;
        }

        try
        {
            using var reader = new PEReader(new MemoryStream(image, writable: false), PEStreamOptions.PrefetchEntireImage);
            PEHeaders headers = reader.PEHeaders;
            if (headers.PEHeader is not { } pe)
            {
                return null;
            }

            var sections = new List<PeSection>(headers.SectionHeaders.Length);
            long lastRawEnd = headers.PEHeaderStartOffset;
            int entryRva = pe.AddressOfEntryPoint;
            PeSection? entrySection = null;

            foreach (SectionHeader header in headers.SectionHeaders)
            {
                int rawStart = header.PointerToRawData;
                int rawSize = header.SizeOfRawData;
                double entropy = rawStart >= 0 && rawSize > 0 && rawStart < image.Length
                    ? Entropy(image.AsSpan(rawStart, (int)Math.Min(rawSize, image.Length - (long)rawStart)))
                    : 0;
                var section = new PeSection(header.Name, header.SectionCharacteristics, rawSize, header.VirtualSize, entropy);
                sections.Add(section);
                lastRawEnd = Math.Max(lastRawEnd, (long)rawStart + rawSize);

                int span = Math.Max(header.VirtualSize, rawSize);
                if (entryRva != 0 && entryRva >= header.VirtualAddress && entryRva < (long)header.VirtualAddress + span)
                {
                    entrySection = section;
                }
            }

            (HashSet<string> imports, int libraries) = ReadImports(reader, pe, headers);
            long overlaySize = Math.Max(0, image.Length - lastRawEnd);
            double overlayEntropy = overlaySize > 0 && lastRawEnd >= 0 && lastRawEnd < image.Length
                ? Entropy(image.AsSpan((int)lastRawEnd, (int)Math.Min(overlaySize, 1024 * 1024)))
                : 0;
            return new PeAnalysis(
                Is64Bit: pe.Magic == PEMagic.PE32Plus,
                IsDll: headers.IsDll,
                IsDotNet: pe.CorHeaderTableDirectory.Size > 0,
                Sections: sections,
                EntryPointSection: entrySection,
                HasEntryPoint: entryRva != 0,
                Imports: imports,
                ImportedLibraryCount: libraries,
                TimeDateStamp: DateTimeOffset.FromUnixTimeSeconds((uint)headers.CoffHeader.TimeDateStamp),
                OverlaySize: overlaySize,
                HasSecurityDirectory: pe.CertificateTableDirectory.Size > 0,
                OverlayEntropy: overlayEntropy,
                HasTlsDirectory: pe.ThreadLocalStorageTableDirectory.Size > 0);
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
            // Bozuk veya PE olmayan "MZ" dosyası (DOS/NE programı vb.): analiz yapılmaz, şüphe de üretilmez.
            return null;
        }
    }

    /// <summary>Shannon entropisi (bit/bayt).</summary>
    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (byte b in data)
        {
            counts[b]++;
        }

        double entropy = 0;
        double length = data.Length;
        foreach (int count in counts)
        {
            if (count > 0)
            {
                double p = count / length;
                entropy -= p * Math.Log2(p);
            }
        }

        return entropy;
    }

    private static (HashSet<string> Imports, int Libraries) ReadImports(PEReader reader, PEHeader pe, PEHeaders headers)
    {
        var imports = new HashSet<string>(StringComparer.Ordinal);
        DirectoryEntry directory = pe.ImportTableDirectory;
        if (directory.RelativeVirtualAddress == 0 || directory.Size == 0)
        {
            return (imports, 0);
        }

        bool is64 = pe.Magic == PEMagic.PE32Plus;
        int libraries = 0;
        for (int i = 0; i < MaxImportDescriptors; i++)
        {
            int descriptorRva = directory.RelativeVirtualAddress + (i * 20);
            if (!TryReadUInt32(reader, headers, descriptorRva, out uint originalFirstThunk)
                || !TryReadUInt32(reader, headers, descriptorRva + 12, out uint nameRva)
                || !TryReadUInt32(reader, headers, descriptorRva + 16, out uint firstThunk))
            {
                break;
            }

            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0)
            {
                break; // Tablonun sonu.
            }

            string dll = (ReadAsciiZ(reader, headers, (int)nameRva) ?? "?").ToLowerInvariant();
            libraries++;
            int thunk = (int)(originalFirstThunk != 0 ? originalFirstThunk : firstThunk);
            int entrySize = is64 ? 8 : 4;

            for (int j = 0; imports.Count < MaxImportedFunctions; j++)
            {
                ulong value;
                if (is64)
                {
                    if (!TryReadUInt64(reader, headers, thunk + (j * entrySize), out value))
                    {
                        break;
                    }
                }
                else
                {
                    if (!TryReadUInt32(reader, headers, thunk + (j * entrySize), out uint value32))
                    {
                        break;
                    }

                    value = value32;
                }

                if (value == 0)
                {
                    break;
                }

                ulong ordinalFlag = is64 ? 0x8000_0000_0000_0000UL : 0x8000_0000UL;
                if ((value & ordinalFlag) != 0)
                {
                    imports.Add($"{dll}!#{value & 0xFFFF}");
                }
                else if (ReadAsciiZ(reader, headers, (int)(value & 0x7FFF_FFFF) + 2) is { } function)
                {
                    imports.Add($"{dll}!{function.ToLowerInvariant()}");
                }
            }
        }

        return (imports, libraries);
    }

    private static bool TryGetBlock(PEReader reader, PEHeaders headers, int rva, int length, out ReadOnlySpan<byte> span)
    {
        span = default;
        if (rva <= 0 || headers.GetContainingSectionIndex(rva) < 0)
        {
            return false;
        }

        PEMemoryBlock block = reader.GetSectionData(rva);
        if (block.Length < length)
        {
            return false;
        }

        span = block.GetContent(0, length).AsSpan();
        return true;
    }

    private static bool TryReadUInt32(PEReader reader, PEHeaders headers, int rva, out uint value)
    {
        value = 0;
        if (!TryGetBlock(reader, headers, rva, 4, out ReadOnlySpan<byte> span))
        {
            return false;
        }

        value = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(span);
        return true;
    }

    private static bool TryReadUInt64(PEReader reader, PEHeaders headers, int rva, out ulong value)
    {
        value = 0;
        if (!TryGetBlock(reader, headers, rva, 8, out ReadOnlySpan<byte> span))
        {
            return false;
        }

        value = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(span);
        return true;
    }

    private static string? ReadAsciiZ(PEReader reader, PEHeaders headers, int rva)
    {
        if (rva <= 0 || headers.GetContainingSectionIndex(rva) < 0)
        {
            return null;
        }

        PEMemoryBlock block = reader.GetSectionData(rva);
        int length = Math.Min(block.Length, MaxNameLength);
        if (length <= 0)
        {
            return null;
        }

        ReadOnlySpan<byte> bytes = block.GetContent(0, length).AsSpan();
        int end = bytes.IndexOf((byte)0);
        if (end <= 0)
        {
            return null;
        }

        foreach (byte b in bytes[..end])
        {
            if (b is < 0x20 or > 0x7E)
            {
                return null; // Yazdırılamayan karakter: geçerli bir işlev adı değil.
            }
        }

        return Encoding.ASCII.GetString(bytes[..end]);
    }
}
