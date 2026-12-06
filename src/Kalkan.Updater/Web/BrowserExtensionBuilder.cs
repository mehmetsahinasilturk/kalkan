using System.Globalization;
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

    private static readonly byte[] ShieldIconPng = Convert.FromBase64String(
        "iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAYAAADDPmHLAAAEP0lEQVR42u2dsW4UQRBEPacjIiKzSCG0ZCeETrk/sQQfQcBHgMSfHCmhEyyRkpMRERFAdHCcuLvd2e6e6q6qyJKdeOt1dc/szu7FhSRJkiRJkiRJEpUevXv1i/n/bzL9X/18/b4JAFU6DQxNxnOD0GQ6NwxNpnPD0GQ6NwxNxnOD0NhNv7692Tx8+rxlhaExmv742eWfn58/vdzs/44NhsZi+qHxxwDwBgENhsZo+hQAWGBorMbPAaAyCI3R9F4AKsLQGE23AKAKDC2j6RbGWwIQAYIXDI2p2r0ByJgKjdH0CACywNAQTY8wPhIA5BaxvgBSlOmjdH17s4mCIRUA1Y0/BcNoENYynTsVFg0Qc+cARNMjZwDPeaF3GFyr2rlbxFqmc7eIlS4xtwSAAJAEgIN+fP2mqztwVaAEkPwBYDtIiaolPigBlACSAJAEgCQAJAGgvQCmPQAlgLQcAO0F5N0DUAIY6v7qbkuZANJf8zNCIACMK//+6m6bCQQB4BT7WSAQAORzgTsAVfcCppq7tCV4PxSqBAiqbNQ0MAGAaS+g18gXXz6Ynz+wuO5KgKTmqwXIfAEg8wWAlnICAFMZqj8MgKx7AaOjP+K4uBKAsO+7AFBpLyCD+VbXWwlAWvllAPj+8o3MZwVgZ74FBIzmpwbg0PQlEFRf65cD4JjZlu2AofpDAbDaCzhn8lwIUKM/6pVxqwqV7/13FSvfBQDPvYC5ZlknBZL5ltd5VanyvWeFSpWfBoClg53VaqGi+eEA9AyCTz6+Hb5fEG1+5DuDU7QASwgkZwDODSi9y0ELCCpUv/WgnWoZGA1B1b7vDoBXCkRCMML86OpPlwBREDBUvjsAningCcEo80dU//AEQIMA1fy0y8CIx8SsIECOfc/rOHwGsLhLOGqJmL36QwCIelh0CQSs1Q+zCrB6VqAHgpHmI3w8coVCcSQEu78Z2TqmmB+RniUfCz9lMIL5SAo9zDHlQ5PRn5sb8eFIlOovmwASKACRs0DmZV/kMbvwBNC7hbGuD2QLqJoCCMs+CAAYWwFa9GsIlMYCwJQCqNWvBJDGAsCQAsjVrwSQxgNQOQXQqz9VAmSDAHHN/z/B7MpNuVG0k+UNI+ubQXOMR9gVTTkDoKZBlqqHBGBuNaBBMNd8lHsiqVcBKBBkrHy4GaBnFrCYC5bMAL3GI90RhUuA3osTnQYVzIdMgKVpMDcJehKgx3zU5yDgH87wbglzAKhS9akA8E6DqQBUqvqUq4Cei2k1F1Q1P1UCeLWEUwlQMfLTA2DdEo4BULnqU7aAyJbAYn7qBFiSBvtJcJgAWbd0qQFY0hJ2ADBVfYkWYNkSWM0vlQAWKwUm48slQIRJFY+1lT+nZ5EGlc8zln8qeKl51Q+zUjwW3msiw0lmuqPaU1oC0xF2uoMh58xle38B9csa9tNAL64QBJIkSZIkSZLEod9Y86jiHCw7zAAAAABJRU5ErkJggg==");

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
        Directory.CreateDirectory(Path.Combine(outputDirectory, "icons"));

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

        WriteJson(Path.Combine(outputDirectory, "stats.json"), new Dictionary<string, object>
        {
            ["version"] = extensionVersion,
            ["malwareCount"] = malware.Count,
            ["phishingCount"] = phishing.Count,
            ["adsCount"] = ads.Count,
            ["builtAt"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
        });

        WriteJson(Path.Combine(outputDirectory, "manifest.json"), new Dictionary<string, object>
        {
            ["manifest_version"] = 3,
            ["name"] = "Kalkan Web Koruması",
            ["version"] = extensionVersion,
            ["description"] = "Kalkan: zararlı ve kimlik avı sitelerini uyarır, reklamları engeller. Tüm denetim bu bilgisayarda yapılır; hiçbir veri gönderilmez.",
            ["permissions"] = Permissions,
            ["icons"] = new Dictionary<string, string>
            {
                ["16"] = "icons/icon128.png",
                ["48"] = "icons/icon128.png",
                ["128"] = "icons/icon128.png",
            },
            ["action"] = new Dictionary<string, object>
            {
                ["default_title"] = "Kalkan Web Koruması",
                ["default_popup"] = "popup.html",
                ["default_icon"] = new Dictionary<string, string>
                {
                    ["16"] = "icons/icon128.png",
                    ["48"] = "icons/icon128.png",
                    ["128"] = "icons/icon128.png",
                },
            },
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

        File.WriteAllBytes(Path.Combine(outputDirectory, "icons", "icon128.png"), ShieldIconPng);
        File.WriteAllText(Path.Combine(outputDirectory, "background.js"), BackgroundScript);
        File.WriteAllText(Path.Combine(outputDirectory, "popup.html"), PopupPage);
        File.WriteAllText(Path.Combine(outputDirectory, "popup.js"), PopupScript);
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

        function isSuspiciousPunycode(host) {
          return host.split('.').some((label) => label.startsWith('xn--'));
        }

        async function recordBlock(domain, category) {
          const data = await chrome.storage.local.get(['blockedCount', 'recentBlocks']);
          const blockedCount = (data.blockedCount || 0) + 1;
          const recentBlocks = Array.isArray(data.recentBlocks) ? data.recentBlocks : [];
          recentBlocks.unshift({ domain, category, time: new Date().toISOString() });
          await chrome.storage.local.set({ blockedCount, recentBlocks: recentBlocks.slice(0, 15) });
        }

        async function updateTabBadge(tabId, rawUrl) {
          try {
            const url = new URL(rawUrl);
            if (url.protocol !== 'http:' && url.protocol !== 'https:') {
              await chrome.action.setBadgeText({ tabId, text: '' });
              return;
            }
            const host = url.hostname.toLowerCase();
            if (isSuspiciousPunycode(host)) {
              await chrome.action.setBadgeBackgroundColor({ tabId, color: '#F59E0B' });
              await chrome.action.setBadgeText({ tabId, text: '!' });
            } else {
              await chrome.action.setBadgeText({ tabId, text: '' });
            }
          } catch {
            // Geçersiz veya dahili sekme adresi.
          }
        }

        chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
          if (details.frameId !== 0) return;
          let url;
          try { url = new URL(details.url); } catch { return; }
          if (url.protocol !== 'http:' && url.protocol !== 'https:') return;
          const host = url.hostname.toLowerCase();
          const map = await loadThreats();
          const hit = lookup(map, host);
          if (!hit) {
            await updateTabBadge(details.tabId, details.url);
            return;
          }
          const allowed = (await chrome.storage.session.get('allowed')).allowed || {};
          if (allowed[hit.domain]) {
            await chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: '#F59E0B' });
            await chrome.action.setBadgeText({ tabId: details.tabId, text: '!' });
            return;
          }
          await recordBlock(hit.domain, hit.category);
          const page = chrome.runtime.getURL('blocked.html')
            + '?d=' + encodeURIComponent(hit.domain) + '&c=' + hit.category + '&u=' + encodeURIComponent(details.url);
          chrome.tabs.update(details.tabId, { url: page });
        });

        chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
          if (changeInfo.url) updateTabBadge(tabId, changeInfo.url);
        });

        chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
          if (sender.id !== chrome.runtime.id || !message) return;
          if (typeof message.allow === 'string') {
            chrome.storage.session.get('allowed').then((value) => {
              const allowed = value.allowed || {};
              allowed[message.allow] = true; // Yalnızca tarayıcı oturumu boyunca geçerli.
              return chrome.storage.session.set({ allowed });
            }).then(() => sendResponse(true));
            return true;
          }
          if (typeof message.revoke === 'string') {
            chrome.storage.session.get('allowed').then((value) => {
              const allowed = value.allowed || {};
              delete allowed[message.revoke];
              return chrome.storage.session.set({ allowed });
            }).then(() => sendResponse(true));
            return true;
          }
          if (message.inspectHost && typeof message.inspectHost === 'string') {
            loadThreats().then(async (map) => {
              const host = message.inspectHost.toLowerCase();
              const hit = lookup(map, host);
              const allowed = (await chrome.storage.session.get('allowed')).allowed || {};
              const isAllowed = hit ? Boolean(allowed[hit.domain]) : Boolean(allowed[host]);
              sendResponse({
                host,
                hit,
                isAllowed,
                punycode: isSuspiciousPunycode(host),
              });
            });
            return true;
          }
        });
        """;

    private const string PopupPage = """
        <!DOCTYPE html>
        <html lang="tr">
        <head>
          <meta charset="utf-8">
          <title>Kalkan Web Koruması</title>
          <style>
            * { box-sizing: border-box; }
            body { width: 340px; margin: 0; font-family: 'Segoe UI Variable Text', 'Segoe UI', sans-serif; background: #0B0F19; color: #F1F5F9; }
            .header { display: flex; align-items: center; justify-content: space-between; padding: 14px 16px; background: #0F1624; border-bottom: 1px solid #24324D; }
            .brand { display: flex; align-items: center; gap: 10px; }
            .brand-icon { width: 30px; height: 30px; border-radius: 8px; background: rgba(16,185,129,.16); border: 1px solid #10B981; display: grid; place-items: center; }
            .brand-name { font-weight: 700; font-size: 14px; letter-spacing: .3px; }
            .brand-ver { font-size: 11px; color: #64748B; }
            .pill { font-size: 10.5px; font-weight: 700; padding: 3px 9px; border-radius: 999px; background: rgba(16,185,129,.16); color: #10B981; border: 1px solid rgba(16,185,129,.45); }
            .content { padding: 14px 16px 16px; }
            .status-card { background: #141D2E; border: 1px solid #24324D; border-radius: 12px; padding: 14px; margin-bottom: 12px; }
            .status-card.warn { border-color: #F59E0B; background: rgba(245,158,11,.10); }
            .status-card.danger { border-color: #EF4444; background: rgba(239,68,68,.12); }
            .status-title { font-size: 14.5px; font-weight: 700; margin: 0 0 4px; }
            .status-host { font-size: 12px; color: #94A3B8; word-break: break-all; margin: 0; }
            .status-note { font-size: 11.5px; color: #CBD5E1; margin: 8px 0 0; line-height: 1.4; }
            .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 12px; }
            .stat { background: #141D2E; border: 1px solid #24324D; border-radius: 10px; padding: 10px 8px; text-align: center; }
            .stat-num { font-size: 15px; font-weight: 700; color: #F1F5F9; }
            .stat-lbl { font-size: 10px; color: #94A3B8; margin-top: 2px; }
            .bar { display: flex; justify-content: space-between; align-items: center; background: #141D2E; border: 1px solid #24324D; border-radius: 10px; padding: 10px 12px; margin-bottom: 12px; font-size: 12px; }
            .bar strong { color: #10B981; font-size: 14px; }
            .actions { display: flex; gap: 8px; }
            button { flex: 1; padding: 8px 10px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer; border: 1px solid #24324D; background: #1A253A; color: #F1F5F9; }
            button:hover { border-color: #3B82F6; background: #1F2D47; }
            button.primary { background: #10B981; border-color: #10B981; color: #fff; }
            button.primary:hover { background: #059669; }
            .footer { margin-top: 12px; font-size: 10.5px; color: #64748B; text-align: center; }
          </style>
        </head>
        <body>
          <div class="header">
            <div class="brand">
              <div class="brand-icon">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="#10B981"><path d="M12 2L21 5.5L20 13.5C19.5 17.8 16.2 20.8 12 22C7.8 20.8 4.5 17.8 4 13.5L3 5.5Z"/></svg>
              </div>
              <div>
                <div class="brand-name">KALKAN WEB</div>
                <div class="brand-ver" id="ver">Yerel Koruma</div>
              </div>
            </div>
            <span class="pill">ETKİN</span>
          </div>
          <div class="content">
            <div class="status-card" id="statusCard">
              <p class="status-title" id="statusTitle">Sekme denetleniyor...</p>
              <p class="status-host" id="statusHost"></p>
              <p class="status-note" id="statusNote"></p>
            </div>
            <div class="bar">
              <span>Engellenen zararlı yönlendirme</span>
              <strong id="blockedCount">0</strong>
            </div>
            <div class="grid">
              <div class="stat"><div class="stat-num" id="malwareCnt">-</div><div class="stat-lbl">Zararlı</div></div>
              <div class="stat"><div class="stat-num" id="phishingCnt">-</div><div class="stat-lbl">Kimlik Avı</div></div>
              <div class="stat"><div class="stat-num" id="adsCnt">-</div><div class="stat-lbl">Reklam</div></div>
            </div>
            <div class="actions">
              <button id="toggleAllow" style="display:none;"></button>
              <button id="testBtn" class="primary">Test Sayfasını Dene</button>
            </div>
            <div class="footer">Tüm denetim cihazda yapılır · Hiçbir adres dışarı gönderilmez</div>
          </div>
          <script src="popup.js"></script>
        </body>
        </html>
        """;

    private const string PopupScript = """
        const fmt = (n) => Number(n || 0).toLocaleString('tr-TR');

        async function init() {
          try {
            const stats = await (await fetch(chrome.runtime.getURL('stats.json'))).json();
            document.getElementById('ver').textContent = 'v' + (stats.version || '0.0.0');
            document.getElementById('malwareCnt').textContent = fmt(stats.malwareCount);
            document.getElementById('phishingCnt').textContent = fmt(stats.phishingCount);
            document.getElementById('adsCnt').textContent = fmt(stats.adsCount);
          } catch { }

          const stored = await chrome.storage.local.get(['blockedCount']);
          document.getElementById('blockedCount').textContent = fmt(stored.blockedCount || 0);

          const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
          const card = document.getElementById('statusCard');
          const title = document.getElementById('statusTitle');
          const hostEl = document.getElementById('statusHost');
          const noteEl = document.getElementById('statusNote');
          const allowBtn = document.getElementById('toggleAllow');

          if (!tab || !tab.url || (!tab.url.startsWith('http://') && !tab.url.startsWith('https://'))) {
            title.textContent = 'Tarayıcı Sistem Sayfası';
            hostEl.textContent = 'Kalkan web filtrelemesi http/https sitelerinde etkindir.';
            noteEl.textContent = '';
          } else {
            const url = new URL(tab.url);
            const host = url.hostname.toLowerCase();
            hostEl.textContent = host;
            const info = await chrome.runtime.sendMessage({ inspectHost: host });
            if (info && info.hit && !info.isAllowed) {
              card.classList.add('danger');
              title.textContent = info.hit.category === 'phishing' ? 'Kimlik Avı Riski' : 'Zararlı Site';
              noteEl.textContent = 'Bu alan adı Kalkan yerel tehdit listesinde yer alıyor.';
            } else if (info && info.isAllowed) {
              card.classList.add('warn');
              title.textContent = 'Oturum Boyunca İzin Verildi';
              noteEl.textContent = 'Bu siteye bu tarayıcı oturumu için geçici izin verdiniz.';
              allowBtn.style.display = 'block';
              allowBtn.textContent = 'İzni Kaldır';
              allowBtn.onclick = async () => {
                await chrome.runtime.sendMessage({ revoke: (info.hit && info.hit.domain) || host });
                window.close();
              };
            } else if (info && info.punycode) {
              card.classList.add('warn');
              title.textContent = 'Dikkat: Uluslararası (Punycode) Alan Adı';
              noteEl.textContent = 'Adres xn-- kodlaması içeriyor. Benzer harfli taklit (homograph) sitelere karşı adresi dikkatle kontrol edin.';
            } else {
              title.textContent = 'Bu Site Güvende Görünüyor';
              noteEl.textContent = 'Zararlı veya kimlik avı listelerinde eşleşme yok; reklam/izleyici kalkanı arka planda etkin.';
            }
          }

          document.getElementById('testBtn').addEventListener('click', () => {
            chrome.tabs.create({ url: 'http://malware.kalkan-test.invalid/' });
          });
        }

        init();
        """;

    private const string BlockedPage = """
        <!DOCTYPE html>
        <html lang="tr">
        <head>
          <meta charset="utf-8">
          <title>Kalkan Web Koruması — Tehlikeli Site Engellendi</title>
          <style>
            * { box-sizing: border-box; }
            body {
              font-family: 'Segoe UI Variable Text', 'Segoe UI', sans-serif;
              background: radial-gradient(circle at top, #2A0D16 0%, #0B0F19 60%);
              color: #F1F5F9;
              margin: 0;
              min-height: 100vh;
              display: flex;
              align-items: center;
              justify-content: center;
              padding: 24px;
            }
            .card {
              max-width: 600px;
              width: 100%;
              background: #141D2E;
              border: 1px solid rgba(239, 68, 68, 0.55);
              border-radius: 16px;
              padding: 32px;
              box-shadow: 0 24px 64px rgba(0, 0, 0, 0.55);
            }
            .top { display: flex; align-items: center; gap: 16px; margin-bottom: 18px; }
            .shield {
              width: 56px; height: 56px; border-radius: 14px;
              background: rgba(239, 68, 68, 0.16); border: 1.5px solid #EF4444;
              display: grid; place-items: center; flex-shrink: 0;
            }
            .badge {
              display: inline-block; font-size: 11px; font-weight: 700; letter-spacing: .6px;
              padding: 4px 10px; border-radius: 999px;
              background: rgba(239, 68, 68, 0.2); color: #FCA5A5; border: 1px solid rgba(239, 68, 68, 0.45);
              margin-bottom: 6px;
            }
            h1 { margin: 0; font-size: 22px; font-weight: 700; color: #FFFFFF; }
            .desc { color: #CBD5E1; font-size: 14px; line-height: 1.6; margin: 14px 0 18px; }
            .meta {
              background: #0C1322; border: 1px solid #24324D; border-radius: 10px;
              padding: 12px 14px; margin-bottom: 22px; font-size: 13px;
            }
            .meta-label { color: #64748B; font-size: 11px; font-weight: 700; text-transform: uppercase; margin-bottom: 4px; }
            code { color: #FCA5A5; font-family: Consolas, monospace; word-break: break-all; font-size: 13.5px; }
            .actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
            button {
              font-size: 13.5px; font-weight: 600; padding: 11px 20px; border-radius: 9px; cursor: pointer; border: 0;
            }
            #back { background: #10B981; color: #FFFFFF; }
            #back:hover { background: #059669; }
            #advToggle { background: transparent; color: #94A3B8; border: 1px solid #24324D; }
            #advToggle:hover { color: #F1F5F9; border-color: #64748B; }
            #advanced {
              display: none; margin-top: 16px; padding-top: 16px; border-top: 1px solid #24324D;
              font-size: 12.5px; color: #94A3B8;
            }
            #go {
              margin-top: 10px; background: rgba(239, 68, 68, 0.14); color: #FCA5A5;
              border: 1px solid rgba(239, 68, 68, 0.55); padding: 9px 16px; font-size: 12.5px;
            }
            #go:hover { background: #EF4444; color: #FFFFFF; }
            .privacy { margin-top: 22px; font-size: 11.5px; color: #64748B; line-height: 1.5; }
          </style>
        </head>
        <body>
          <main class="card">
            <div class="top">
              <div class="shield">
                <svg width="28" height="28" viewBox="0 0 24 24" fill="#EF4444"><path d="M12 2L21 5.5L20 13.5C19.5 17.8 16.2 20.8 12 22C7.8 20.8 4.5 17.8 4 13.5L3 5.5Z"/></svg>
              </div>
              <div>
                <span class="badge" id="badge">TEHDİT ENGELLENDİ</span>
                <h1>Kalkan bu siteye erişimi engelledi</h1>
              </div>
            </div>
            <p class="desc" id="why"></p>
            <div class="meta">
              <div class="meta-label">Engellenen Alan Adı</div>
              <code id="domain"></code>
            </div>
            <div class="actions">
              <button id="back">Güvenli Sayfaya Dön</button>
              <button id="advToggle">Gelişmiş Seçenekler</button>
            </div>
            <div id="advanced">
              <div>Bu sitenin güvenli olduğundan eminseniz yalnızca mevcut tarayıcı oturumu için geçici olarak devam edebilirsiniz.</div>
              <button id="go">Riski anlıyorum, yine de devam et</button>
            </div>
            <p class="privacy">Bu denetim tamamen kendi bilgisayarınızdaki Kalkan yerel listeleriyle yapılır; ziyaret ettiğiniz adresler hiçbir sunucuya gönderilmez.</p>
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
        document.getElementById('badge').textContent = category === 'phishing'
          ? 'KİMLİK AVI (PHISHING) UYARISI'
          : 'ZARARLI YAZILIM UYARISI';
        document.getElementById('why').textContent = category === 'phishing'
          ? 'Bu alan adı kimlik avı (parola, banka veya kart bilgisi çalma) listesinde yer alıyor. Hesap veya ödeme bilgisi kesinlikle girmeyin.'
          : 'Bu alan adı zararlı yazılım dağıtan siteler listesinde yer alıyor. Dosya indirmeyin veya çalıştırmayın.';
        document.getElementById('back').addEventListener('click', () => {
          if (history.length > 1) history.back(); else window.close();
        });
        document.getElementById('advToggle').addEventListener('click', () => {
          const adv = document.getElementById('advanced');
          adv.style.display = adv.style.display === 'block' ? 'none' : 'block';
        });
        document.getElementById('go').addEventListener('click', async () => {
          await chrome.runtime.sendMessage({ allow: domain });
          if (/^https?:\/\//i.test(target)) location.href = target;
        });
        """;

    private const string CosmeticCss = """
        /* Genel, düşük riskli reklam yer tutucuları. Kalkan'ın alan adı engeli asıl işi yapar; bu yalnızca boş kutuları gizler. */
        ins.adsbygoogle, .adsbygoogle, [id^="google_ads_iframe"], [id^="div-gpt-ad"], iframe[src*="doubleclick.net"],
        iframe[src*="googlesyndication.com"], .ad-banner, .ad-slot, .advert, .advertisement, a[href*="doubleclick.net"],
        .sponsored-ad, [data-ad-slot], [data-google-query-id] { display: none !important; }
        """;

    private const string InstallNotes = """
        KALKAN WEB KORUMASI - KURULUM (Chrome ve Edge)

        1. Tarayıcıda şu adresi açın:  chrome://extensions   (Edge için: edge://extensions)
        2. "Geliştirici modu" anahtarını açın.
        3. "Paketlenmemiş öğe yükle" (Edge: "Paketlenmemiş yükle") düğmesine basın ve bu klasörü seçin.
        4. Eklenti listede ve araç çubuğunda "Kalkan Web Koruması" simgesiyle görünür.

        Listeleri yenilemek için Kalkan masaüstü uygulamasındaki "Web Kalkanı" sekmesini veya
        'kalkan web update' + 'kalkan web extension' komutlarını kullanın, ardından tarayıcıda
        eklenti kartındaki "Yeniden yükle" düğmesine basın.

        Sistem ayarlarına veya tarayıcı politikalarına dokunulmaz. Kaldırmak için eklentiyi tarayıcıdan silin.
        """;
}