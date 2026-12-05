# ADR 0014: Web koruması ve reklam engelleme (Chrome/Edge eklentisi)

**Durum:** Uygulandı (8. Aşama sonrası ek)

## Bağlam
Kullanıcı Edge ve Chrome için gerçek zamanlı internet koruması ve reklam engelleme istedi. Kalkan'ın temel kuralları: Defender ile çakışma yok, güvenlik/sistem ayarlarını değiştirme yok, kullanıcı verisi dışarı gitmez, yalnızca HTTPS ve doğrulamalı indirme.

## Seçenekler
| Seçenek | Karar |
|---|---|
| Sistem proxy'si / HTTPS ara (MITM) sertifikası | **Reddedildi.** Sistem ayarını ve güven deposunu değiştirir, şifreli trafiği çözer; saldırı yüzeyi ve gizlilik riski büyük. |
| `hosts` dosyasını değiştirmek | **Reddedildi.** Sistem dosyasıdır; Defender dahil güvenlik yazılımları değişikliği saldırı belirtisi sayar. |
| Sistem DNS'ini yerel bir sunucuya çevirmek | **Reddedildi.** Ağ ayarı değişikliğidir; bozulursa internet kesilir. |
| WFP/ETW ile yalnızca gözlem | Olaydan sonra uyarı verir, engelleyemez; bu aşamada yapılmadı. |
| **Tarayıcı eklentisi (Manifest V3)** | **Seçildi.** Engelleme gezinti başlamadan önce, tarayıcının kendi API'leriyle yapılır; sisteme dokunmaz. |

## Karar
- `Kalkan.Updater/Web`: `DomainParser` (hosts ve düz liste), `WebFilter` (alan adı + alt alan eşleşmesi; Malware > Phishing > Ads önceliği), `WebListStore` (`<veri>\web\*.txt`, atomik yazım, kullanıcının `allow.txt` izin listesi), `WebListUpdater` (kaynak başına bağımsız; `SecureDownloader` ile yalnızca HTTPS, boyut sınırı, asgari kayıt sayısı; bozuk liste eskisini ezmez), `BrowserExtensionBuilder`.
- Kaynaklar (anahtarsız, herkese açık): URLhaus (malware-filter aynası, hosts biçimi; abuse.ch hostfile adresi 410 verdiği için) → zararlı; Phishing Army → kimlik avı; StevenBlack hosts → reklam/izleyici. Yalnızca liste indirilir; kullanıcıya ait hiçbir şey gönderilmez.
- **Korumalı alan adları** (`microsoft.com`, `windowsupdate.com`, `github.com`, `google.com`, …) listelerde olsa bile asla engellenmez; listeler imzalı olmadığından yanlış pozitifin sistemi/güncellemeyi bozmasını önler.
- Eklenti: reklam ve zararlı/kimlik avı alan adları `declarativeNetRequest` ile alt kaynak olarak engellenir (500 alan adı/kural; ana sayfa açık kalır). Zararlı ve kimlik avı alan adları ayrıca `webNavigation.onBeforeNavigate` ile gezinti başlamadan uyarı sayfasına yönlendirilir; kullanıcı "yine de devam et" diyebilir (yalnızca tarayıcı oturumu boyunca, alan adı bazında). Genel bir kozmetik CSS boş reklam kutularını gizler. Eklenti hiçbir ağ isteği yapmaz; listeler eklentinin içindedir.
- Kurulum: kullanıcı `chrome://extensions` / `edge://extensions` → Geliştirici modu → Paketlenmemiş öğe yükle. Kayıt defteri politikası (zorunlu kurulum) **yazılmaz**: güvenlik/tarayıcı politikası değişikliği olur.
- CLI: `kalkan web update | check <url> | status | extension [--out]`. Test: `malware.kalkan-test.invalid` yerleşik zararsız test alan adıdır (`.invalid` hiçbir zaman çözümlenmez; gezinti öncesi engel sayfası yine de görünür).

## Doğrulama
`WebProtectionTests`: ayrıştırıcı, alt alan eşleşmesi, benzer ad (`notevil.test`) izni, öncelik, korumalı/izin listesi, depo, güncelleyici (başarı, küçük liste, 404, HTTP reddi), eklenti dosyaları ve kural parçalama, CLI uçtan uca.

## Sınırlar
- Yalnızca Chrome ve Edge (Chromium). Firefox, uygulama içi tarayıcılar ve tarayıcı dışı programların web trafiği korunmaz.
- Eklenti geliştirici modunda yüklü olduğundan tarayıcı açılışında "geliştirici modu uzantıları" uyarısı çıkabilir; mağaza imzası yoktur.
- Listeleri yenilemek için `kalkan web update`, `kalkan web extension` ve eklentiyi tarayıcıda yeniden yüklemek gerekir (henüz otomatik değil).
- Reklam engelleme alan adı tabanlıdır (EasyList türü ayrıntılı kozmetik/ağ filtreleri yok); aynı alan adından gelen reklamlar (ör. YouTube) engellenmez.
- Listeler imzalı değildir; bütünlük yalnızca HTTPS ve biçim doğrulamasına dayanır.
- İçerik taraması yoktur: yalnızca alan adı eşleşir. Listede olmayan yeni kimlik avı siteleri geçer.

## Ek: otomatik liste yenileme (0.2.2)

- Servisin zamanlanmış güncellemesi (`UpdateJob`) artık web listelerini de yeniler (`Updates.WebLists`, varsayılan açık). Yalnızca HTTPS ile liste indirilir; adres geçmişi hiçbir yere gönderilmez.
- `Updates.WebExtensionDirectory` doluysa liste güncellenince eklenti o klasöre yeniden yazılır. Ayar `kalkan service web-extension <klasör>` ile (yönetici) yapılır; boş bırakılırsa kapanır.
- Tarayıcıya eklentiyi yeniden yükletmek mümkün değil (politika değiştirmeyiz): Chrome/Edge değişen dosyaları bir sonraki başlatmada veya eklentide "yenile"ye basılınca alır.
- Bir web kaynağının hatası diğer güncellemeleri durdurmaz.
