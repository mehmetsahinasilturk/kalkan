using System.Text.Json;

namespace Kalkan.Updater.Web;

/// <summary>
/// Chrome ve Edge için (Manifest V3) "Kalkan Web Koruması" eklentisini üretir. Eklenti tamamen yereldir:
/// listeler eklentinin içindedir, hiçbir sunucuya istek atmaz ve ziyaret edilen adresleri kimseye göndermez.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Reklam ve izleyici alan adları: <c>declarativeNetRequest</c> kurallarıyla alt kaynak isteği olarak engellenir (sayfanın kendisi açılır).</item>
/// <item>Zararlı yazılım ve kimlik avı alan adları: hem alt kaynak olarak engellenir hem de sayfa gezintisi başlamadan önce
/// uyarı sayfasına yönlendirilir; kullanıcı bilinçli olarak "yine de devam et" diyebilir.</item>
/// <item>Sistem politikalarına (kayıt defteri) dokunulmaz; kurulum kullanıcının "Paketlenmemiş öğe yükle" adımıyla yapılır.</item>
/// </list>
/// </remarks>
public static class BrowserExtensionBuilder
{
    /// <summary>Kural başına alan adı sayısı (kural sayısı sınırını aşmamak için gruplanır).</summary>
    internal const int DomainsPerRule = 500;

    private static readonly string[] SubresourceTypes =
        ["sub_frame", "stylesheet", "script", "image", "font", "object", "xmlhttprequest", "ping", "media", "websocket", "other"];

    private static readonly string[] Permissions = ["declarativeNetRequest", "webNavigation", "tabs", "storage"];
    private static readonly string[] HttpMatches = ["http://*/*", "https://*/*"];
    private static readonly string[] CssFiles = ["cosmetic.css"];

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };

    /// <summary>Eklentiyi <paramref name="outputDirectory"/> klasörüne yazar (içindeki eski eklenti dosyalarının üzerine).</summary>
    /// <param name="filter">Listeleri taşıyan filtre.</param>
    /// <param name="outputDirectory">Hedef klasör.</param>
    /// <param name="version">Eklenti sürümü (noktalı sayılar, ör. <c>0.2.0</c>).</param>
    public static void Build(WebFilter filter, string outputDirectory, string version)
    {
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);
        string extensionVersion = Version.TryParse(version, out Version? parsed) ? $"{parsed.Major}.{parsed.Minor}.{Math.Max(parsed.Build, 0)}" : "0.0.0";
        Directory.CreateDirectory(outputDirectory);

        IReadOnlyList<string> ads = filter.GetDomains(WebCategory.Ads);
        IReadOnlyList<string> malware = filter.GetDomains(WebCategory.Malware);
        IReadOnlyList<string> phishing = filter.GetDomains(WebCategory.Phishing);
        string[] threats = [.. malware.Concat(phishing).Distinct(StringComparer.Ordinal)];

        WriteJson(Path.Combine(outputDirectory, "rules_ads.json"), BuildRules(ads, startId: 1));
        WriteJson(Path.Combine(outputDirectory, "rules_threats.json"), BuildRules(threats, startId: 1));

        var categories = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (string domain in phishing)
        {
            categories[domain] = "phishing";
        }

        foreach (string domain in malware)
        {
            categories[domain] = "malware";
        }

        WriteJson(Path.Combine(outputDirectory, "threats.json"), categories);

        WriteJson(Path.Combine(outputDirectory, "manifest.json"), new Dictionary<string, object>
        {
            ["manifest_version"] = 3,
            ["name"] = "Kalkan Web Koruması",
            ["version"] = extensionVersion,
            ["description"] = "Kalkan: zararlı ve kimlik avı sitelerini uyarır, reklamları engeller. Tüm denetim bu bilgisayarda yapılır; hiçbir veri gönderilmez.",
            ["permissions"] = Permissions,
            ["background"] = new Dictionary<string, string> { ["service_worker"] = "background.js" },
            ["declarative_net_request"] = new Dictionary<string, object>
            {
                ["rule_resources"] = new object[]
                {
                    new Dictionary<string, object> { ["id"] = "ads", ["enabled"] = true, ["path"] = "rules_ads.json" },
                    new Dictionary<string, object> { ["id"] = "threats", ["enabled"] = true, ["path"] = "rules_threats.json" },
                },
            },
            ["content_scripts"] = new object[]
            {
                new Dictionary<string, object>
                {
                    ["matches"] = HttpMatches,
                    ["css"] = CssFiles,
                    ["run_at"] = "document_start",
                    ["all_frames"] = true,
                },
            },
        });

        File.WriteAllText(Path.Combine(outputDirectory, "background.js"), BackgroundScript);
        File.WriteAllText(Path.Combine(outputDirectory, "blocked.html"), BlockedPage);
        File.WriteAllText(Path.Combine(outputDirectory, "blocked.js"), BlockedScript);
        File.WriteAllText(Path.Combine(outputDirectory, "cosmetic.css"), CosmeticCss);
        File.WriteAllText(Path.Combine(outputDirectory, "KURULUM.txt"), InstallNotes);
    }

    internal static IReadOnlyList<object> BuildRules(IReadOnlyList<string> domains, int startId)
    {
        var rules = new List<object>();
        int id = startId;
        for (int offset = 0; offset < domains.Count; offset += DomainsPerRule)
        {
            rules.Add(new Dictionary<string, object>
            {
                ["id"] = id++,
                ["priority"] = 1,
                ["action"] = new Dictionary<string, string> { ["type"] = "block" },
                ["condition"] = new Dictionary<string, object>
                {
                    ["requestDomains"] = domains.Skip(offset).Take(DomainsPerRule).ToArray(),
                    ["resourceTypes"] = SubresourceTypes,
                },
            });
        }

        return rules;
    }

    private static void WriteJson(string path, object value) => File.WriteAllText(path, JsonSerializer.Serialize(value, JsonOptions));

    private const string BackgroundScript = """
        // Kalkan Web Koruması: sayfa gezintisi başlamadan önce zararlı/kimlik avı alan adlarını uyarı sayfasına yönlendirir.
        // Hiçbir ağ isteği yapmaz; yalnızca eklentinin kendi threats.json dosyasını okur.
        let threats = null;
        async function loadThreats() {
          if (!threats) {
            threats = await (await fetch(chrome.runtime.getURL('threats.json'))).json();
          }
          return threats;
        }

        function lookup(map, host) {
          let candidate = host;
          while (true) {
            if (Object.prototype.hasOwnProperty.call(map, candidate)) return { domain: candidate, category: map[candidate] };
            const dot = candidate.indexOf('.');
            if (dot < 0 || candidate.indexOf('.', dot + 1) < 0) return null;
            candidate = candidate.slice(dot + 1);
          }
        }

        chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
          if (details.frameId !== 0) return;
          let url;
          try { url = new URL(details.url); } catch { return; }
          if (url.protocol !== 'http:' && url.protocol !== 'https:') return;
          const map = await loadThreats();
          const hit = lookup(map, url.hostname.toLowerCase());
          if (!hit) return;
          const allowed = (await chrome.storage.session.get('allowed')).allowed || {};
          if (allowed[hit.domain]) return;
          const page = chrome.runtime.getURL('blocked.html')
            + '?d=' + encodeURIComponent(hit.domain) + '&c=' + hit.category + '&u=' + encodeURIComponent(details.url);
          chrome.tabs.update(details.tabId, { url: page });
        });

        chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
          if (sender.id !== chrome.runtime.id || !message || typeof message.allow !== 'string') return;
          chrome.storage.session.get('allowed').then((value) => {
            const allowed = value.allowed || {};
            allowed[message.allow] = true; // Yalnızca tarayıcı oturumu boyunca geçerli.
            return chrome.storage.session.set({ allowed });
          }).then(() => sendResponse(true));
          return true;
        });
        """;

    private const string BlockedPage = """
        <!DOCTYPE html>
        <html lang="tr">
        <head>
          <meta charset="utf-8">
          <title>Kalkan: site engellendi</title>
          <style>
            body { font-family: Segoe UI, sans-serif; background: #7a1212; color: #fff; margin: 0; display: flex; min-height: 100vh; align-items: center; justify-content: center; }
            main { max-width: 38rem; padding: 2rem; }
            h1 { margin-top: 0; }
            code { background: rgba(0,0,0,.3); padding: .1rem .4rem; border-radius: 4px; word-break: break-all; }
            button { font-size: 1rem; padding: .6rem 1.2rem; margin-right: .6rem; border: 0; border-radius: 6px; cursor: pointer; }
            #back { background: #fff; color: #7a1212; font-weight: 600; }
            #go { background: transparent; color: #fff; border: 1px solid #fff; }
          </style>
        </head>
        <body>
          <main>
            <h1>&#128737; Kalkan bu siteyi engelledi</h1>
            <p id="why"></p>
            <p>Alan adı: <code id="domain"></code></p>
            <p>
              <button id="back">Güvenli sayfaya dön</button>
              <button id="go">Riski anlıyorum, yine de devam et</button>
            </p>
            <p><small>Bu denetim tamamen bu bilgisayarda yapılır; ziyaret ettiğiniz adresler hiçbir yere gönderilmez.</small></p>
          </main>
          <script src="blocked.js"></script>
        </body>
        </html>
        """;

    private const string BlockedScript = """
        const params = new URLSearchParams(location.search);
        const domain = params.get('d') || '';
        const category = params.get('c');
        const target = params.get('u') || '';
        document.getElementById('domain').textContent = domain;
        document.getElementById('why').textContent = category === 'phishing'
          ? 'Bu alan adı kimlik avı (parola/kart bilgisi çalma) listesinde. Hesap veya ödeme bilgisi girmeyin.'
          : 'Bu alan adı zararlı yazılım dağıtan siteler listesinde. Dosya indirmeyin veya çalıştırmayın.';
        document.getElementById('back').addEventListener('click', () => {
          if (history.length > 1) history.back(); else window.close();
        });
        document.getElementById('go').addEventListener('click', async () => {
          await chrome.runtime.sendMessage({ allow: domain });
          if (/^https?:\/\//i.test(target)) location.href = target;
        });
        """;

    private const string CosmeticCss = """
        /* Genel, düşük riskli reklam yer tutucuları. Kalkan'ın alan adı engeli asıl işi yapar; bu yalnızca boş kutuları gizler. */
        ins.adsbygoogle, .adsbygoogle, [id^="google_ads_iframe"], [id^="div-gpt-ad"], iframe[src*="doubleclick.net"],
        iframe[src*="googlesyndication.com"], .ad-banner, .ad-slot, .advert, .advertisement, a[href*="doubleclick.net"] { display: none !important; }
        """;

    private const string InstallNotes = """
        KALKAN WEB KORUMASI - KURULUM (Chrome ve Edge)

        1. Tarayıcıda şu adresi açın:  chrome://extensions   (Edge için: edge://extensions)
        2. "Geliştirici modu" anahtarını açın.
        3. "Paketlenmemiş öğe yükle" (Edge: "Paketlenmemiş yükle") düğmesine basın ve bu klasörü seçin.
        4. Eklenti listede "Kalkan Web Koruması" olarak görünür.

        Listeleri yenilemek için:  kalkan web update  ve  kalkan web extension   komutlarını çalıştırın, sonra
        eklentinin kartındaki "Yeniden yükle" düğmesine basın.

        Sistem ayarlarına veya tarayıcı politikalarına dokunulmaz. Kaldırmak için eklentiyi tarayıcıdan silin.
        """;
}
