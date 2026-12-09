using System.Globalization;

namespace Kalkan.Updater.Web;

/// <summary>Bir alan adının ait olduğu liste türü. Küçük sayı = yüksek öncelik.</summary>
public enum WebCategory
{
    /// <summary>Zararlı yazılım dağıtan alan adları.</summary>
    Malware = 0,

    /// <summary>Kimlik avı (phishing) alan adları.</summary>
    Phishing = 1,

    /// <summary>Reklam ve izleyici alan adları.</summary>
    Ads = 2,
}

/// <summary>Bir adres denetiminin sonucu.</summary>
/// <param name="Blocked">Engellenmeli mi.</param>
/// <param name="Category">Engellendiyse liste türü.</param>
/// <param name="Domain">Listede eşleşen alan adı (ana makinenin kendisi veya üst alanı).</param>
public sealed record WebVerdict(bool Blocked, WebCategory? Category, string? Domain)
{
    /// <summary>İzin verilen sonuç.</summary>
    public static WebVerdict Allowed { get; } = new(false, null, null);
}

/// <summary>
/// Alan adı tabanlı web filtresi. Eşleşme, alan adının kendisi ve tüm alt alanları içindir
/// (<c>evil.com</c> listedeyse <c>a.b.evil.com</c> da engellenir). Yalnızca ana makine adına bakar; sayfa içeriği,
/// çerezler veya tam adres hiçbir yere gönderilmez.
/// </summary>
public sealed class WebFilter
{
    /// <summary>Kalkan'ın zararsız test alan adı; <c>.invalid</c> ayrılmış olduğundan hiçbir zaman çözümlenmez.</summary>
    public const string TestDomain = "malware.kalkan-test.invalid";

    /// <summary>
    /// Listeler hatalı olsa bile asla engellenmeyen alan adları (Windows güncellemesi, Microsoft, Kalkan'ın kendi güncelleme kaynakları).
    /// Yanlış pozitifin sistemi bozmasını önler.
    /// </summary>
    public static IReadOnlyList<string> ProtectedDomains { get; } =
    [
        "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office365.com", "microsoftonline.com",
        "msftconnecttest.com", "azure.com", "github.com", "githubusercontent.com", "google.com", "gstatic.com", "mozilla.org",
    ];

    private readonly Dictionary<WebCategory, HashSet<string>> _lists = new()
    {
        [WebCategory.Malware] = new HashSet<string>(StringComparer.Ordinal) { TestDomain },
        [WebCategory.Phishing] = new HashSet<string>(StringComparer.Ordinal),
        [WebCategory.Ads] = new HashSet<string>(StringComparer.Ordinal),
    };

    private readonly HashSet<string> _allow = new(StringComparer.Ordinal);

    /// <summary>Bir listeye alan adları ekler. Geçersiz ve korumalı alan adları sessizce atlanır.</summary>
    public void AddDomains(WebCategory category, IEnumerable<string> domains)
    {
        ArgumentNullException.ThrowIfNull(domains);
        foreach (string domain in domains)
        {
            string? normalized = DomainParser.Normalize(domain);
            if (normalized is not null && !IsProtected(normalized))
            {
                _lists[category].Add(normalized);
            }
        }
    }

    /// <summary>Kullanıcının izin listesine alan adı ekler (alt alanları dahil).</summary>
    public void AddAllowed(IEnumerable<string> domains)
    {
        ArgumentNullException.ThrowIfNull(domains);
        foreach (string domain in domains)
        {
            if (DomainParser.Normalize(domain) is { } normalized)
            {
                _allow.Add(normalized);
            }
        }
    }

    /// <summary>Bir listedeki alan adları (sıralı).</summary>
    public IReadOnlyList<string> GetDomains(WebCategory category) => [.. _lists[category].Order(StringComparer.Ordinal)];

    /// <summary>Listedeki alan adı sayısı.</summary>
    public int Count(WebCategory category) => _lists[category].Count;

    /// <summary>Adresten (veya yalın alan adından) ana makine adını çıkarır; yoksa <c>null</c>.</summary>
    public static string? TryGetHost(string urlOrHost)
    {
        if (string.IsNullOrWhiteSpace(urlOrHost))
        {
            return null;
        }

        string text = urlOrHost.Trim();
        if (!text.Contains("://", StringComparison.Ordinal))
        {
            text = "http://" + text;
        }

        return Uri.TryCreate(text, UriKind.Absolute, out Uri? uri) ? DomainParser.Normalize(uri.IdnHost) : null;
    }

    /// <summary>Bir adresi denetler.</summary>
    public WebVerdict Check(string urlOrHost)
    {
        string? host = TryGetHost(urlOrHost);
        if (host is null)
        {
            return WebVerdict.Allowed;
        }

        // Soldan sağa: a.b.c.com, b.c.com, c.com (tek etiketli üst alan adı denenmez).
        foreach (string candidate in Suffixes(host))
        {
            if (_allow.Contains(candidate) || IsProtected(candidate))
            {
                return WebVerdict.Allowed;
            }
        }

        foreach (WebCategory category in new[] { WebCategory.Malware, WebCategory.Phishing, WebCategory.Ads })
        {
            foreach (string candidate in Suffixes(host))
            {
                if (_lists[category].Contains(candidate))
                {
                    return new WebVerdict(true, category, candidate);
                }
            }
        }

        return WebVerdict.Allowed;
    }

    private static bool IsProtected(string domain)
    {
        foreach (string candidate in Suffixes(domain))
        {
            if (ProtectedDomains.Contains(candidate, StringComparer.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static IEnumerable<string> Suffixes(string host)
    {
        string current = host;
        while (true)
        {
            yield return current;
            int dot = current.IndexOf('.', StringComparison.Ordinal);
            if (dot < 0 || current.IndexOf('.', dot + 1) < 0)
            {
                yield break;
            }

            current = current[(dot + 1)..];
        }
    }

    /// <summary>URL yapısındaki yüksek sinyalli kimlik avı/gizleme göstergelerini döndürür.</summary>
    public static IReadOnlyList<string> InspectUrlRisk(string urlOrHost)
    {
        if (string.IsNullOrWhiteSpace(urlOrHost))
        {
            return [];
        }

        string text = urlOrHost.Trim();
        if (!text.Contains("://", StringComparison.Ordinal))
        {
            text = "http://" + text;
        }

        if (!Uri.TryCreate(text, UriKind.Absolute, out Uri? uri))
        {
            return [];
        }

        var risks = new List<string>();
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            risks.Add("URL içinde '@' ile kimlik/alan adı gizleme örüntüsü");
        }

        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
        {
            risks.Add("Alan adı yerine doğrudan IP adresi kullanımı");
        }
        else
        {
            string idn = uri.IdnHost;
            if (idn.Contains("xn--", StringComparison.OrdinalIgnoreCase))
            {
                risks.Add("Punycode (xn--) uluslararası alan adı (homograf riski)");
            }

            if (idn.Split('.', StringSplitOptions.RemoveEmptyEntries).Length >= 5)
            {
                risks.Add("Aşırı derin alt alan adı zinciri (kimlik avı göstergesi)");
            }
        }

        return risks;
    }

    internal static string Describe(WebCategory category) => category switch
    {
        WebCategory.Malware => "zararlı yazılım",
        WebCategory.Phishing => "kimlik avı",
        WebCategory.Ads => "reklam/izleyici",
        _ => category.ToString().ToLower(CultureInfo.InvariantCulture),
    };
}

/// <summary>Alan adı listesi ayrıştırıcısı: hosts biçimi ve düz alan adı listesi.</summary>
public static class DomainParser
{
    private const int MaxDomainLength = 253;

    /// <summary>Metni satır satır ayrıştırır. Yorumlar, IP'ler, <c>localhost</c> ve geçersiz adlar atlanır.</summary>
    public static IReadOnlyList<string> Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var result = new List<string>();
        foreach (string rawLine in text.Split('\n'))
        {
            string line = rawLine;
            int comment = line.IndexOf('#', StringComparison.Ordinal);
            if (comment >= 0)
            {
                line = line[..comment];
            }

            string[] parts = line.Split([' ', '\t', '\r'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0)
            {
                continue;
            }

            // hosts biçimi: "0.0.0.0 alan.adi [alan2 ...]"; düz liste: "alan.adi".
            IEnumerable<string> candidates = System.Net.IPAddress.TryParse(parts[0], out _) ? parts.Skip(1) : parts.Take(1);
            foreach (string candidate in candidates)
            {
                if (Normalize(candidate) is { } domain)
                {
                    result.Add(domain);
                }
            }
        }

        return result;
    }

    /// <summary>Alan adını küçük harfe çevirip doğrular; geçersizse <c>null</c> (IP, joker karakter, tek etiket, Unicode dahil).</summary>
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string domain = value.Trim().TrimEnd('.').ToLowerInvariant();
        if (domain.Length is 0 or > MaxDomainLength || !domain.Contains('.', StringComparison.Ordinal) || System.Net.IPAddress.TryParse(domain, out _))
        {
            return null;
        }

        foreach (string label in domain.Split('.'))
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                return null;
            }

            foreach (char c in label)
            {
                if (!(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-'))
                {
                    return null;
                }
            }
        }

        return domain;
    }
}
