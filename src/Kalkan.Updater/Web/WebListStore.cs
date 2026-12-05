namespace Kalkan.Updater.Web;

/// <summary>Web filtre listelerinin diskteki deposu (<c>ads.txt</c>, <c>malware.txt</c>, <c>phishing.txt</c>, kullanıcının <c>allow.txt</c> dosyası).</summary>
public sealed class WebListStore
{
    /// <summary>Kullanıcının elle düzenlediği izin listesi dosya adı; güncelleyici buna dokunmaz.</summary>
    public const string AllowFileName = "allow.txt";

    /// <summary>Bir depo oluşturur.</summary>
    public WebListStore(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        Directory = Path.GetFullPath(directory);
    }

    /// <summary>Liste klasörü.</summary>
    public string Directory { get; }

    /// <summary>Bir liste dosyasının yolu.</summary>
    public string PathFor(WebCategory category) => Path.Combine(Directory, category.ToString().ToLowerInvariant() + ".txt");

    /// <summary>Bir listeyi atomik olarak yazar (önce geçici dosya, sonra taşıma); yarım dosya kalmaz.</summary>
    public void Save(WebCategory category, IEnumerable<string> domains)
    {
        ArgumentNullException.ThrowIfNull(domains);
        System.IO.Directory.CreateDirectory(Directory);
        string target = PathFor(category);
        string temp = target + ".tmp";
        File.WriteAllLines(temp, domains.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
        File.Move(temp, target, overwrite: true);
    }

    /// <summary>Diskteki listelerden bir filtre kurar. Dosya yoksa o liste boştur.</summary>
    public WebFilter Load()
    {
        var filter = new WebFilter();
        foreach (WebCategory category in Enum.GetValues<WebCategory>())
        {
            string path = PathFor(category);
            if (File.Exists(path))
            {
                filter.AddDomains(category, DomainParser.Parse(File.ReadAllText(path)));
            }
        }

        string allow = Path.Combine(Directory, AllowFileName);
        if (File.Exists(allow))
        {
            filter.AddAllowed(DomainParser.Parse(File.ReadAllText(allow)));
        }

        return filter;
    }
}
