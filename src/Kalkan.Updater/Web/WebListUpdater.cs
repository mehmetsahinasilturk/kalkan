namespace Kalkan.Updater.Web;

/// <summary>Bir alan adı listesi kaynağı.</summary>
/// <param name="Name">Mesajlarda görünen ad.</param>
/// <param name="Url">Yalnızca HTTPS.</param>
/// <param name="Category">Listenin türü.</param>
/// <param name="MinEntries">Bundan az geçerli kayıt çıkarsa liste bozuk sayılır ve mevcut liste korunur.</param>
public sealed record WebListSource(string Name, Uri Url, WebCategory Category, int MinEntries)
{
    /// <summary>Kaynak başına en büyük indirme boyutu.</summary>
    public const long MaxBytes = 64L * 1024 * 1024;

    /// <summary>En çok kabul edilen kayıt sayısı (bellek koruması).</summary>
    public const int MaxEntries = 2_000_000;

    /// <summary>
    /// Varsayılan kaynaklar. Hepsi anahtarsız ve herkese açık düz metin listelerdir; yalnızca liste indirilir,
    /// kullanıcıya ait hiçbir bilgi gönderilmez.
    /// </summary>
    public static IReadOnlyList<WebListSource> Defaults { get; } =
    [
        new("URLhaus (malware-filter)", new Uri("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt"), WebCategory.Malware, 10),
        new("Phishing Army", new Uri("https://phishing.army/download/phishing_army_blocklist.txt"), WebCategory.Phishing, 100),
        new("StevenBlack hosts", new Uri("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"), WebCategory.Ads, 1000),
    ];
}

/// <summary>Bir kaynağın güncelleme sonucu.</summary>
/// <param name="Source">Kaynak adı.</param>
/// <param name="Category">Liste türü.</param>
/// <param name="Updated">Liste yazıldı mı.</param>
/// <param name="Count">Yazılan kayıt sayısı.</param>
/// <param name="Error">Hata; yoksa <c>null</c>.</param>
public sealed record WebUpdateResult(string Source, WebCategory Category, bool Updated, int Count, string? Error);

/// <summary>
/// Listeleri indirip doğrulayarak depoya yazar. Her kaynak bağımsızdır: biri başarısız olursa diğerleri etkilenmez
/// ve başarısız kaynağın eski listesi yerinde kalır. Doğrulama: HTTPS (<see cref="SecureDownloader"/>), boyut sınırı,
/// geçerli alan adı sözdizimi, asgari kayıt sayısı. Listeler imzalı olmadığından özet sabitlenemez; bu nedenle
/// korumalı alan adları (<see cref="WebFilter.ProtectedDomains"/>) listeler bozulsa bile asla engellenmez.
/// </summary>
public sealed class WebListUpdater
{
    private readonly SecureDownloader _downloader;
    private readonly WebListStore _store;

    /// <summary>Bir güncelleyici oluşturur.</summary>
    public WebListUpdater(SecureDownloader downloader, WebListStore store)
    {
        _downloader = downloader ?? throw new ArgumentNullException(nameof(downloader));
        _store = store ?? throw new ArgumentNullException(nameof(store));
    }

    /// <summary>Verilen kaynakları günceller; sonuçları sırayla döndürür.</summary>
    public async Task<IReadOnlyList<WebUpdateResult>> UpdateAsync(IEnumerable<WebListSource> sources, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sources);
        var results = new List<WebUpdateResult>();
        foreach (WebListSource source in sources)
        {
            results.Add(await UpdateOneAsync(source, cancellationToken));
        }

        return results;
    }

    private async Task<WebUpdateResult> UpdateOneAsync(WebListSource source, CancellationToken cancellationToken)
    {
        try
        {
            string text = await _downloader.GetStringAsync(
                new DownloadRequest(source.Url, WebListSource.MaxBytes, DisplayName: source.Name), cancellationToken);
            var parsed = new WebFilter();
            parsed.AddDomains(source.Category, DomainParser.Parse(text));
            List<string> domains = [.. parsed.GetDomains(source.Category).Where(d => d != WebFilter.TestDomain)];
            if (domains.Count < source.MinEntries)
            {
                return new WebUpdateResult(source.Name, source.Category, false, 0,
                    $"liste beklenenden küçük ({domains.Count} < {source.MinEntries}); mevcut liste korundu.");
            }

            if (domains.Count > WebListSource.MaxEntries)
            {
                return new WebUpdateResult(source.Name, source.Category, false, 0, "liste çok büyük; reddedildi.");
            }

            _store.Save(source.Category, domains);
            return new WebUpdateResult(source.Name, source.Category, true, domains.Count, null);
        }
        catch (UpdateException ex)
        {
            return new WebUpdateResult(source.Name, source.Category, false, 0, ex.Message);
        }
    }
}
