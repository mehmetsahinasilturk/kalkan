using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Text;

namespace Kalkan.Tests.TestSupport;

/// <summary>
/// Sezgisel motor testleri için en küçük geçerli PE32+ görüntüsünü üretir. Üretilen dosyalar çalıştırılmaz;
/// yalnızca yapısal özellikleri (bölüm bayrakları, entropi, giriş noktası, içe aktarmalar) taşır. Gerçek zararlı
/// yazılım veya zararlı kod içermez: bölüm içerikleri sabit desenler veya rastgele baytlardır.
/// </summary>
internal sealed class TestPeBuilder
{
    private const int FileAlignment = 0x200;
    private const int SectionAlignment = 0x1000;
    private const int HeadersSize = 0x400;
    private const int PeOffset = 0x80;

    private readonly List<(string Name, SectionCharacteristics Characteristics, byte[] Data, int VirtualSize)> _sections = [];
    private readonly List<(string Dll, string[] Functions)> _imports = [];
    private string? _entrySection;
    private int? _entryRva;
    private bool _isDll;

    public static SectionCharacteristics Code => SectionCharacteristics.ContainsCode | SectionCharacteristics.MemExecute | SectionCharacteristics.MemRead;

    public static SectionCharacteristics Data => SectionCharacteristics.ContainsInitializedData | SectionCharacteristics.MemRead;

    public TestPeBuilder Section(string name, SectionCharacteristics characteristics, byte[] data, int? virtualSize = null)
    {
        _sections.Add((name, characteristics, data, virtualSize ?? Math.Max(data.Length, 1)));
        return this;
    }

    public TestPeBuilder Imports(params (string Dll, string[] Functions)[] imports)
    {
        _imports.AddRange(imports);
        return this;
    }

    public TestPeBuilder EntryIn(string sectionName)
    {
        _entrySection = sectionName;
        return this;
    }

    public TestPeBuilder EntryRva(int rva)
    {
        _entryRva = rva;
        return this;
    }

    public TestPeBuilder AsDll()
    {
        _isDll = true;
        return this;
    }

    /// <summary>Düşük entropili, kod benzeri sabit desen.</summary>
    public static byte[] PlainCode(int length)
    {
        byte[] data = new byte[length];
        byte[] pattern = [0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xD9, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x90, 0xC3, 0xCC];
        for (int i = 0; i < length; i++)
        {
            data[i] = pattern[i % pattern.Length];
        }

        return data;
    }

    public byte[] Build()
    {
        var sections = new List<(string Name, SectionCharacteristics Characteristics, byte[] Data, int VirtualSize)>(_sections);
        int importSectionIndex = -1;
        int importDirectorySize = 0;
        if (_imports.Count > 0)
        {
            importSectionIndex = sections.Count;
            sections.Add((".idata", Data | SectionCharacteristics.MemWrite, [], 0)); // İçerik aşağıda RVA bilinince üretilir.
        }

        // Bölümler sanal boyutlarına göre art arda yerleşir (üst üste binmez).
        int[] rvas = new int[sections.Count];
        int nextRva = SectionAlignment;
        for (int i = 0; i < sections.Count; i++)
        {
            rvas[i] = nextRva;
            nextRva += Align(Math.Max(Math.Max(sections[i].VirtualSize, sections[i].Data.Length), 1), SectionAlignment);
        }

        if (importSectionIndex >= 0)
        {
            byte[] importData = BuildImports(rvas[importSectionIndex], out importDirectorySize);
            sections[importSectionIndex] = (".idata", sections[importSectionIndex].Characteristics, importData, importData.Length);
        }

        int[] rawPointers = new int[sections.Count];
        int[] rawSizes = new int[sections.Count];
        int cursor = HeadersSize;
        for (int i = 0; i < sections.Count; i++)
        {
            rawPointers[i] = sections[i].Data.Length == 0 ? 0 : cursor;
            rawSizes[i] = Align(sections[i].Data.Length, FileAlignment);
            cursor += rawSizes[i];
        }

        int sizeOfImage = sections.Count == 0 ? SectionAlignment : Align(rvas[^1] + Math.Max(Math.Max(sections[^1].VirtualSize, sections[^1].Data.Length), 1), SectionAlignment);
        int entry = _entryRva ?? (_entrySection is not null
            ? rvas[sections.FindIndex(s => s.Name == _entrySection)]
            : sections.FindIndex(s => s.Characteristics.HasFlag(SectionCharacteristics.MemExecute)) is int code and >= 0 ? rvas[code] : 0);

        byte[] image = new byte[cursor];
        Span<byte> span = image;
        span[0] = (byte)'M';
        span[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(span[0x3C..], PeOffset);
        "PE\0\0"u8.CopyTo(span[PeOffset..]);

        Span<byte> coff = span[(PeOffset + 4)..];
        BinaryPrimitives.WriteUInt16LittleEndian(coff, 0x8664);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[2..], (ushort)sections.Count);
        BinaryPrimitives.WriteUInt32LittleEndian(coff[4..], 0x5F5E1000);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[16..], 240);
        BinaryPrimitives.WriteUInt16LittleEndian(coff[18..], (ushort)(0x0022 | (_isDll ? 0x2000 : 0)));

        Span<byte> opt = span[(PeOffset + 24)..];
        BinaryPrimitives.WriteUInt16LittleEndian(opt, 0x20B);
        BinaryPrimitives.WriteInt32LittleEndian(opt[16..], entry);
        BinaryPrimitives.WriteInt32LittleEndian(opt[20..], SectionAlignment);
        BinaryPrimitives.WriteInt64LittleEndian(opt[24..], 0x140000000);
        BinaryPrimitives.WriteInt32LittleEndian(opt[32..], SectionAlignment);
        BinaryPrimitives.WriteInt32LittleEndian(opt[36..], FileAlignment);
        BinaryPrimitives.WriteUInt16LittleEndian(opt[40..], 6);
        BinaryPrimitives.WriteUInt16LittleEndian(opt[48..], 6);
        BinaryPrimitives.WriteInt32LittleEndian(opt[56..], sizeOfImage);
        BinaryPrimitives.WriteInt32LittleEndian(opt[60..], HeadersSize);
        BinaryPrimitives.WriteUInt16LittleEndian(opt[68..], 3);
        BinaryPrimitives.WriteUInt16LittleEndian(opt[70..], 0x8160);
        BinaryPrimitives.WriteInt64LittleEndian(opt[72..], 0x100000);
        BinaryPrimitives.WriteInt64LittleEndian(opt[80..], 0x1000);
        BinaryPrimitives.WriteInt64LittleEndian(opt[88..], 0x100000);
        BinaryPrimitives.WriteInt64LittleEndian(opt[96..], 0x1000);
        BinaryPrimitives.WriteInt32LittleEndian(opt[108..], 16);
        if (importSectionIndex >= 0)
        {
            // Veri dizini 1: içe aktarma tablosu.
            BinaryPrimitives.WriteInt32LittleEndian(opt[(112 + 8)..], rvas[importSectionIndex]);
            BinaryPrimitives.WriteInt32LittleEndian(opt[(112 + 12)..], importDirectorySize);
        }

        Span<byte> table = span[(PeOffset + 24 + 240)..];
        for (int i = 0; i < sections.Count; i++)
        {
            Span<byte> header = table[(i * 40)..];
            Encoding.ASCII.GetBytes(sections[i].Name.PadRight(8, '\0')[..8]).CopyTo(header);
            BinaryPrimitives.WriteInt32LittleEndian(header[8..], sections[i].VirtualSize);
            BinaryPrimitives.WriteInt32LittleEndian(header[12..], rvas[i]);
            BinaryPrimitives.WriteInt32LittleEndian(header[16..], rawSizes[i]);
            BinaryPrimitives.WriteInt32LittleEndian(header[20..], rawPointers[i]);
            BinaryPrimitives.WriteUInt32LittleEndian(header[36..], (uint)sections[i].Characteristics);
            sections[i].Data.CopyTo(span[rawPointers[i]..]);
        }

        return image;
    }

    private byte[] BuildImports(int baseRva, out int directorySize)
    {
        directorySize = (_imports.Count + 1) * 20;
        var data = new List<byte>(new byte[directorySize]);
        var descriptors = new List<(int Ilt, int Name)>();

        foreach ((string dll, string[] functions) in _imports)
        {
            int iltOffset = data.Count;
            data.AddRange(new byte[(functions.Length + 1) * 8]);
            for (int f = 0; f < functions.Length; f++)
            {
                int hintNameRva = baseRva + data.Count;
                data.AddRange([0, 0]);
                data.AddRange(Encoding.ASCII.GetBytes(functions[f]));
                data.Add(0);
                if (data.Count % 2 == 1)
                {
                    data.Add(0);
                }

                byte[] thunk = BitConverter.GetBytes((long)hintNameRva);
                for (int b = 0; b < 8; b++)
                {
                    data[iltOffset + (f * 8) + b] = thunk[b];
                }
            }

            int nameOffset = data.Count;
            data.AddRange(Encoding.ASCII.GetBytes(dll));
            data.Add(0);
            descriptors.Add((baseRva + iltOffset, baseRva + nameOffset));
        }

        byte[] result = [.. data];
        for (int i = 0; i < descriptors.Count; i++)
        {
            Span<byte> descriptor = result.AsSpan(i * 20, 20);
            BinaryPrimitives.WriteInt32LittleEndian(descriptor, descriptors[i].Ilt);
            BinaryPrimitives.WriteInt32LittleEndian(descriptor[12..], descriptors[i].Name);
            BinaryPrimitives.WriteInt32LittleEndian(descriptor[16..], descriptors[i].Ilt);
        }

        return result;
    }

    private static int Align(int value, int alignment) => (value + alignment - 1) / alignment * alignment;
}
