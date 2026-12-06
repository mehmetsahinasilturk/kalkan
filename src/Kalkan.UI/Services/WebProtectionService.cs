using Kalkan.Runtime;
using Kalkan.Updater;
using Kalkan.Updater.SelfUpdate;
using Kalkan.Updater.Web;

namespace Kalkan.UI.Services;

/// <summary>Web Kalkanı listelerinin ve tarayıcı eklentisinin anlık özeti.</summary>
internal sealed record WebProtectionStats(
    int MalwareCount,
    int PhishingCount,
    int AdsCount,
    IReadOnlyList<string> AllowedDomains,
    DateTimeOffset? LastUpdated,
    string WebDirectory,
    string DefaultExtensionDirectory,
    bool ExtensionReady);

/// <summary>Web Kalkanı arayüzünün kullandığı soyutlama (testte sahte uygulanır).</summary>
internal interface IWebProtectionService
{
    WebProtectionStats GetStats(string? extensionDirectory);

    Task<IReadOnlyList<WebUpdateResult>> UpdateListsAsync(CancellationToken cancellationToken);

    WebVerdict CheckUrl(string urlOrHost);

    WebProtectionStats BuildExtension(string outputDirectory);

    IReadOnlyList<string> AddAllowedDomain(string urlOrDomain);

    IReadOnlyList<string> RemoveAllowedDomain(string domain);
}

/// <summary>Yerel <see cref="WebListStore"/>, <see cref="WebListUpdater"/> ve <see cref="BrowserExtensionBuilder"/> üzerinde çalışır.</summary>
internal sealed class LocalWebProtectionService(AppPaths paths) : IWebProtectionService
{
    private readonly WebListStore _store = new(paths.WebDirectory);

    public WebProtectionStats GetStats(string? extensionDirectory)
    {
        WebFilter filter = _store.Load();
        List<string> allowed = ReadAllowedDomains();
        string defaultExtDir = Path.Combine(paths.WebDirectory, "extension");
        string targetExtDir = string.IsNullOrWhiteSpace(extensionDirectory) ? defaultExtDir : extensionDirectory.Trim();
        bool ready = Directory.Exists(targetExtDir) && File.Exists(Path.Combine(targetExtDir, "manifest.json"));

        return new WebProtectionStats(
            filter.Count(WebCategory.Malware),
            filter.Count(WebCategory.Phishing),
            filter.Count(WebCategory.Ads),
            allowed,
            GetLastUpdated(),
            paths.WebDirectory,
            defaultExtDir,
            ready);
    }

    public Task<IReadOnlyList<WebUpdateResult>> UpdateListsAsync(CancellationToken cancellationToken)
        => Task.Run(async () =>
        {
            using var downloader = new SecureDownloader(Path.Combine(paths.UpdateStagingDirectory, "web"));
            var updater = new WebListUpdater(downloader, _store);
            return await updater.UpdateAsync(WebListSource.Defaults, cancellationToken);
        }, cancellationToken);

    public WebVerdict CheckUrl(string urlOrHost) => _store.Load().Check(urlOrHost);

    public WebProtectionStats BuildExtension(string outputDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);
        string target = Path.GetFullPath(outputDirectory.Trim());
        WebFilter filter = _store.Load();
        BrowserExtensionBuilder.Build(filter, target, SelfUpdater.CurrentVersion().ToString());
        return GetStats(target);
    }

    public IReadOnlyList<string> AddAllowedDomain(string urlOrDomain)
    {
        string? normalized = WebFilter.TryGetHost(urlOrDomain) ?? DomainParser.Normalize(urlOrDomain);
        if (normalized is null)
        {
            throw new ArgumentException("Geçerli bir alan adı veya web adresi girin (ör. ornek.com).", nameof(urlOrDomain));
        }

        List<string> current = ReadAllowedDomains();
        if (!current.Contains(normalized, StringComparer.Ordinal))
        {
            current.Add(normalized);
        }

        return WriteAllowedDomains(current);
    }

    public IReadOnlyList<string> RemoveAllowedDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return ReadAllowedDomains();
        }

        List<string> current = ReadAllowedDomains();
        current.RemoveAll(d => string.Equals(d, domain.Trim(), StringComparison.OrdinalIgnoreCase));
        return WriteAllowedDomains(current);
    }

    private List<string> ReadAllowedDomains()
    {
        string allowPath = Path.Combine(_store.Directory, WebListStore.AllowFileName);
        if (!File.Exists(allowPath))
        {
            return [];
        }

        return [.. DomainParser.Parse(File.ReadAllText(allowPath)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
    }

    private List<string> WriteAllowedDomains(List<string> domains)
    {
        Directory.CreateDirectory(_store.Directory);
        List<string> sorted = [.. domains.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
        string allowPath = Path.Combine(_store.Directory, WebListStore.AllowFileName);
        string tempPath = allowPath + ".tmp";
        File.WriteAllLines(tempPath, sorted);
        File.Move(tempPath, allowPath, overwrite: true);
        return sorted;
    }

    private DateTimeOffset? GetLastUpdated()
    {
        DateTime? latest = null;
        foreach (WebCategory category in Enum.GetValues<WebCategory>())
        {
            string file = _store.PathFor(category);
            if (File.Exists(file))
            {
                DateTime utc = File.GetLastWriteTimeUtc(file);
                if (latest is null || utc > latest.Value)
                {
                    latest = utc;
                }
            }
        }

        return latest is { } dt ? new DateTimeOffset(dt, TimeSpan.Zero) : null;
    }
}