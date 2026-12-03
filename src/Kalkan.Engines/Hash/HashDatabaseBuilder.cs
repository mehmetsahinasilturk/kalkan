using System.Diagnostics.CodeAnalysis;
using Kalkan.Core.Detection;
using Kalkan.Core.Hashing;

namespace Kalkan.Engines.Hash;

/// <summary>Bir hash listesi içe aktarmanın sonucu.</summary>
/// <param name="Added">Eklenen yeni imza sayısı.</param>
/// <param name="Duplicates">Zaten var olduğu için atlanan satır sayısı.</param>
/// <param name="Invalid">Geçersiz satır sayısı.</param>
/// <param name="InvalidSamples">Hata ayıklama için ilk birkaç geçersiz satır ("satır N: neden").</param>
public sealed record HashImportResult(int Added, int Duplicates, int Invalid, IReadOnlyList<string> InvalidSamples);

/// <summary>
/// Hash imzalarını toplayıp değişmez bir <see cref="FrozenHashDatabase"/> üretir.
/// </summary>
/// <remarks>
/// Liste biçimi (satır başına bir kayıt, UTF-8):
/// <code>
/// # yorum satırı
/// &lt;sha256&gt;
/// &lt;sha256&gt;;&lt;TehditAdı&gt;
/// &lt;sha256&gt;;&lt;TehditAdı&gt;;&lt;Low|Medium|High|Critical&gt;
/// </code>
/// Aynı hash iki kez gelirse ilk kayıt korunur. Yerleşik imzalar önce eklendiği için
/// bir kullanıcı listesi onları ezemez.
/// </remarks>
public sealed class HashDatabaseBuilder
{
    /// <summary>Ad verilmeyen satırlar için kullanılan tespit adı.</summary>
    public const string DefaultThreatName = "Kalkan.Hash.KnownMalware";

    /// <summary>Tespit adının en fazla uzunluğu.</summary>
    public const int MaxThreatNameLength = 128;

    private const int MaxInvalidSamples = 10;

    private readonly Dictionary<Sha256Hash, HashSignature> _signatures = [];

    /// <summary>Şu ana kadar eklenmiş imza sayısı.</summary>
    public int Count => _signatures.Count;

    /// <summary>Tek bir imza ekler. Hash zaten varsa <c>false</c> döner.</summary>
    public bool Add(HashSignature signature)
    {
        ArgumentNullException.ThrowIfNull(signature);
        return _signatures.TryAdd(signature.Hash, signature);
    }

    /// <summary>Kalkan ile gelen yerleşik imzaları ekler.</summary>
    public HashDatabaseBuilder AddBuiltIns()
    {
        foreach (HashSignature signature in BuiltInSignatures.All)
        {
            Add(signature);
        }

        return this;
    }

    /// <summary>Bir liste dosyasını içe aktarır.</summary>
    /// <param name="path">Dosya yolu.</param>
    /// <param name="defaultSeverity">Satırda seviye yoksa kullanılacak seviye.</param>
    public HashImportResult ImportFile(string path, Severity defaultSeverity = Severity.High)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return ImportLines(File.ReadLines(path), "user:" + Path.GetFileName(path), defaultSeverity);
    }

    /// <summary>Satırları içe aktarır.</summary>
    /// <param name="lines">Liste satırları.</param>
    /// <param name="source">Kaynak etiketi.</param>
    /// <param name="defaultSeverity">Satırda seviye yoksa kullanılacak seviye.</param>
    public HashImportResult ImportLines(IEnumerable<string> lines, string source, Severity defaultSeverity = Severity.High)
        => ReadLines(lines, source, defaultSeverity, Add);

    /// <summary>
    /// Liste satırlarını ayrıştırır ve her geçerli imzayı <paramref name="sink"/>'e verir.
    /// Bellek içi oluşturucu ve SQLite deposu aynı ayrıştırıcıyı kullanır; biçim tek yerde tanımlıdır.
    /// </summary>
    /// <param name="lines">Liste satırları.</param>
    /// <param name="source">Kaynak etiketi.</param>
    /// <param name="defaultSeverity">Satırda seviye yoksa kullanılacak seviye.</param>
    /// <param name="sink">İmzayı kaydeder; yeni eklendiyse <c>true</c>, zaten varsa <c>false</c> döner.</param>
    public static HashImportResult ReadLines(
        IEnumerable<string> lines,
        string source,
        Severity defaultSeverity,
        Func<HashSignature, bool> sink)
    {
        ArgumentNullException.ThrowIfNull(lines);
        ArgumentException.ThrowIfNullOrEmpty(source);
        ArgumentNullException.ThrowIfNull(sink);

        int added = 0, duplicates = 0, invalid = 0, lineNumber = 0;
        var samples = new List<string>();

        foreach (string rawLine in lines)
        {
            lineNumber++;
            ReadOnlySpan<char> line = rawLine.AsSpan().Trim();
            if (line.IsEmpty || line[0] == '#')
            {
                continue;
            }

            if (!TryParseLine(line, source, defaultSeverity, out HashSignature? signature, out string? error))
            {
                invalid++;
                if (samples.Count < MaxInvalidSamples)
                {
                    samples.Add($"satır {lineNumber}: {error}");
                }

                continue;
            }

            if (sink(signature))
            {
                added++;
            }
            else
            {
                duplicates++;
            }
        }

        return new HashImportResult(added, duplicates, invalid, samples);
    }

    /// <summary>Değişmez veritabanını üretir. Oluşturucu sonrasında da kullanılmaya devam edilebilir.</summary>
    public FrozenHashDatabase Build() => new(_signatures);

    private static bool TryParseLine(
        ReadOnlySpan<char> line,
        string source,
        Severity defaultSeverity,
        [NotNullWhen(true)] out HashSignature? signature,
        [NotNullWhen(false)] out string? error)
    {
        signature = null;
        error = null;

        Span<Range> parts = stackalloc Range[4];
        int count = line.Split(parts, ';');
        if (count > 3)
        {
            error = "en fazla 3 alan olabilir (hash;ad;seviye)";
            return false;
        }

        if (!Sha256Hash.TryParse(line[parts[0]], out Sha256Hash hash))
        {
            error = "geçersiz SHA-256";
            return false;
        }

        string threatName = DefaultThreatName;
        if (count >= 2)
        {
            ReadOnlySpan<char> name = line[parts[1]].Trim();
            if (!name.IsEmpty)
            {
                if (name.Length > MaxThreatNameLength || !IsValidThreatName(name))
                {
                    error = "geçersiz tehdit adı (harf, rakam ve . _ - : / kullanılabilir)";
                    return false;
                }

                threatName = name.ToString();
            }
        }

        Severity severity = defaultSeverity;
        if (count == 3)
        {
            ReadOnlySpan<char> severityText = line[parts[2]].Trim();
            if (!severityText.IsEmpty
                && (!Enum.TryParse(severityText, ignoreCase: true, out severity)
                    || !Enum.IsDefined(severity)
                    || severity == Severity.None))
            {
                error = "geçersiz seviye (Low, Medium, High, Critical)";
                return false;
            }
        }

        signature = new HashSignature(hash, threatName, severity, source);
        return true;
    }

    private static bool IsValidThreatName(ReadOnlySpan<char> name)
    {
        foreach (char c in name)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ':' or '/'))
            {
                return false;
            }
        }

        return true;
    }
}
