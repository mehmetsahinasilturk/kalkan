# ADR 0008: İmza ve kural güncelleyicisi

**Durum:** Uygulandı (3. Aşama)

## Bağlam
Temel kural: güncellemeler yalnızca HTTPS ile indirilir ve bütünlükleri (hash/imza) doğrulanır. Ek olarak bozuk veya beklenmedik bir güncelleme taramayı bozmamalıdır.

## Ortak ilkeler
1. **Yalnızca HTTPS.** İstek adresi ve yönlendirme sonrası son adres HTTPS değilse indirme reddedilir. Sertifika doğrulaması kapatılmaz.
2. **İndir → doğrula → etkinleştir.** Yeni içerik önce geçici klasöre iner. Doğrulama geçmezse etkin içerik değişmez.
3. **Sınırlar.** Her indirme için boyut üst sınırı, zip açarken gerçek bayt sayımı (sıkıştırma bombası) ve dosya sayısı sınırı.
4. **Sağlayıcıya saygı.** Kaynak başına en kısa aralık. Sık isteği engelleyen sağlayıcılarda `--force` geçerli değildir.
5. **Gizlilik.** User-Agent yalnızca `Kalkan-Updater/<sürüm>`. Kullanıcı dosyası veya makine bilgisi gönderilmez. URL içinde anahtar olabileceği için URL günlüğe ve hata mesajına yazılmaz.
6. **Durum.** Her kaynağın sürümü, ETag'i, son deneme/başarı zamanı ve sonucu SQLite'ta (`update_state`) tutulur.

## Kaynaklar

| Kaynak | Ne getirir | Bütünlük | En kısa aralık | Geri alma |
|---|---|---|---|---|
| **YARA Forge** (`yara-forge`) | YARA kuralları (varsayılan: `core` paketi) | GitHub'ın sürüm dosyası için yayımladığı SHA-256 `digest`; yoksa reddedilir. Ardından YARA-X ile derleme; tek dosya derlenemezse veya < 100 kural varsa reddedilir. | 6 saat (`--force` ile atlanabilir) | `kalkan update rollback` (önceki sürüm `.previous` klasöründe) |
| **MalwareBazaar** (`malwarebazaar`) | Son 48 saatin zararlı SHA-256 listesi | abuse.ch imza/özet yayımlamaz. HTTPS + içerik doğrulaması: her satır geçerli SHA-256; geçerli satır yoksa veya geçersiz oranı > %5 ise hiçbir şey eklenmez. Tek işlemde eklenir. | 1 saat (`--force` geçersiz) | Kaynak bazlı silme: `kalkan db remove abusech:malwarebazaar` |
| **ClamAV** (`clamav`) | Resmi ClamAV imzaları | `freshclam` her CVD'nin RSA imzasını doğrular; doğrulanamayanı kurmaz. | 1 saat (`--force` geçersiz; Cisco CDN sık isteği engeller) | freshclam önceki veritabanını korur |

### Neden YARA Forge `core`?
YARA Forge kuralları test edip puanlar. `core` paketi yüksek doğruluk/düşük yanlış pozitif için seçilmiştir. 29.11.2026 sürümü 5.081 kural içerir ve YARA-X 1.25 ile hatasız derlenir (yalnızca stil uyarıları). Derleme yaklaşık 1 saniye sürer; derlenmiş kural önbelleği şimdilik gereksiz.

### MalwareBazaar ve Auth-Key
abuse.ch 2025'ten beri ücretsiz bir Auth-Key istiyor (https://auth.abuse.ch). Anahtar:
- `KALKAN_ABUSECH_AUTH_KEY` ortam değişkeninden veya
- `kalkan update set-key` ile standart girdiden okunup Windows DPAPI (CurrentUser) ile şifrelenmiş dosyadan alınır. Komut satırı argümanı olarak alınmaz (kabuk geçmişine düşmesin).

Anahtar biçimi (20-128 karakter, harf/rakam/`-`/`_`) URL yoluna girdiği için yol enjeksiyonunu da önler. abuse.ch verileri adil kullanım ilkeleriyle ücretsizdir; ticari kullanım ayrı abonelik gerektirebilir.

**Bilinmeyen:** CSV dışa aktarımının kesin sütun düzeni oturum açmadan görülemedi. Ayrıştırıcı sütunları açıklama satırındaki başlıktan (`sha256_hash`, `signature`) okur; başlık yoksa bilinen varsayılan sıraya düşer. Gerçek bir anahtarla doğrulanması gerekiyor.

### ClamAV veritabanı yeri
freshclam, Kalkan'ın kendi klasörüne (`%LOCALAPPDATA%\Kalkan\clamav\db`) indirir. clamd bu klasörle (`DatabaseDirectory`) başlatılmalıdır. Güncellemeden sonra çalışan clamd'ye `RELOAD` gönderilir. 5. Aşamada servis clamd'yi kendisi yönetecek.

## Yanlış pozitif korumaları
- Yerleşik imzalar her zaman önce sorgulanır; besleme onların adını veya seviyesini değiştiremez.
- YARA kurallarında `score` < 70 olanlar kesin tespit değil, şüphe puanıdır.
- CI'daki canlı güncelleme işi, gerçek YARA Forge kurallarıyla temiz bir dosyanın yanlış pozitif vermediğini ve zararsız test dosyasının yine yakalandığını sınar.
- Authenticode güven katmanı (Microsoft imzalı dosyalar) 4. Aşamada.

## Kapsam dışı (sonraki aşamalar)
- Zamanlanmış otomatik güncelleme: 5. Aşama (servis zamanlayıcısı).
- Uygulamanın kendi kendini güncellemesi: 8. Aşama.
- MalwareBazaar tam döküm (full dump) içe aktarımı: gerekirse sonra; şu an son 48 saat birikimli eklenir.
