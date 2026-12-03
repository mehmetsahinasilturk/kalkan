using System.Text;
using Kalkan.Engines.Yara.Native;

namespace Kalkan.Engines.Yara;

/// <summary>Derlenecek bir YARA kaynağı.</summary>
/// <param name="Origin">Hata mesajlarında görünen köken (genellikle dosya yolu).</param>
/// <param name="Namespace">Kuralların ad alanı; farklı dosyalardaki aynı adlı kurallar çakışmasın diye dosya başına ayrıdır.</param>
/// <param name="Text">Kural metni.</param>
public sealed record YaraRuleSource(string Origin, string Namespace, string Text)
{
    /// <summary>Bir kural dosyasını okur; ad alanı dosya adından türetilir.</summary>
    public static YaraRuleSource FromFile(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        string fullPath = Path.GetFullPath(path);
        return new YaraRuleSource(fullPath, ToNamespace(Path.GetFileNameWithoutExtension(fullPath)), File.ReadAllText(fullPath, Encoding.UTF8));
    }

    /// <summary>Dosya adını YARA ad alanı olarak kullanılabilir hale getirir (yalnızca harf, rakam, alt çizgi).</summary>
    public static string ToNamespace(string name)
    {
        var builder = new StringBuilder(name.Length);
        foreach (char c in name)
        {
            builder.Append(char.IsAsciiLetterOrDigit(c) ? c : '_');
        }

        if (builder.Length == 0 || char.IsAsciiDigit(builder[0]))
        {
            builder.Insert(0, "ns_");
        }

        return builder.ToString();
    }
}

/// <summary>Derlenemeyen bir kaynak ve nedeni.</summary>
public sealed record YaraCompileIssue(string Origin, string Message);

/// <summary>
/// Derlenmiş YARA kuralları (<c>YRX_RULES</c>). Birden çok iş parçacığındaki tarayıcılar tarafından paylaşılabilir.
/// </summary>
/// <remarks>
/// Her kaynak ayrı ayrı derleyiciye eklenir; sözdizimi hatalı bir dosya yalnızca kendisini düşürür,
/// diğer dosyalar yüklenmeye devam eder (YARA-X derleyicisi hatadan sonra kullanılabilir kalır).
/// Güvenlik için <c>include</c> yönergeleri kapalıdır: bir kural dosyası diskteki başka dosyaları okuyamaz.
/// </remarks>
public sealed unsafe class YaraRuleSet : IDisposable
{
    private nint _rules;

    private YaraRuleSet(nint rules, int ruleCount, IReadOnlyList<string> loaded, IReadOnlyList<YaraCompileIssue> issues)
    {
        _rules = rules;
        RuleCount = ruleCount;
        LoadedOrigins = loaded;
        Issues = issues;
    }

    /// <summary>Derlenen kural sayısı.</summary>
    public int RuleCount { get; }

    /// <summary>Başarıyla derlenen kaynakların kökenleri.</summary>
    public IReadOnlyList<string> LoadedOrigins { get; }

    /// <summary>Derlenemeyen kaynaklar.</summary>
    public IReadOnlyList<YaraCompileIssue> Issues { get; }

    /// <summary>Yerel <c>YRX_RULES</c> işaretçisi.</summary>
    internal nint Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_rules == 0, this);
            return _rules;
        }
    }

    /// <summary>Kaynakları derler.</summary>
    /// <exception cref="DllNotFoundException"><c>yara_x_capi.dll</c> bulunamazsa.</exception>
    /// <exception cref="InvalidOperationException">Derleyici oluşturulamaz veya derleme sonucu alınamazsa.</exception>
    public static YaraRuleSet Compile(IEnumerable<YaraRuleSource> sources)
    {
        ArgumentNullException.ThrowIfNull(sources);

        nint compiler;
        YrxResult created = YaraXNative.yrx_compiler_create(YaraXNative.DisableIncludes, &compiler);
        if (created != YrxResult.Success)
        {
            throw new InvalidOperationException($"YARA-X derleyicisi oluşturulamadı: {YaraXNative.LastError()}");
        }

        var loaded = new List<string>();
        var issues = new List<YaraCompileIssue>();
        try
        {
            foreach (YaraRuleSource source in sources)
            {
                YrxResult result = AddSource(compiler, source);
                if (result == YrxResult.Success)
                {
                    loaded.Add(source.Origin);
                }
                else
                {
                    issues.Add(new YaraCompileIssue(source.Origin, YaraXNative.LastError()));
                }
            }

            nint rules = YaraXNative.yrx_compiler_build(compiler);
            if (rules == 0)
            {
                throw new InvalidOperationException($"YARA kuralları derlenemedi: {YaraXNative.LastError()}");
            }

            int count = YaraXNative.yrx_rules_count(rules);
            return new YaraRuleSet(rules, Math.Max(count, 0), loaded, issues);
        }
        finally
        {
            YaraXNative.yrx_compiler_destroy(compiler);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        nint rules = Interlocked.Exchange(ref _rules, 0);
        if (rules != 0)
        {
            YaraXNative.yrx_rules_destroy(rules);
        }
    }

    private static YrxResult AddSource(nint compiler, YaraRuleSource source)
    {
        byte[] ns = ToNullTerminatedUtf8(source.Namespace);
        byte[] text = ToNullTerminatedUtf8(source.Text);
        byte[] origin = ToNullTerminatedUtf8(source.Origin);

        fixed (byte* nsPointer = ns)
        fixed (byte* textPointer = text)
        fixed (byte* originPointer = origin)
        {
            YrxResult result = YaraXNative.yrx_compiler_new_namespace(compiler, nsPointer);
            return result != YrxResult.Success
                ? result
                : YaraXNative.yrx_compiler_add_source_with_origin(compiler, textPointer, originPointer);
        }
    }

    internal static byte[] ToNullTerminatedUtf8(string value)
    {
        byte[] bytes = new byte[Encoding.UTF8.GetByteCount(value) + 1];
        Encoding.UTF8.GetBytes(value, bytes);
        return bytes;
    }
}
