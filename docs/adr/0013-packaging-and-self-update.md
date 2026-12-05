# ADR 0013: Kurulum paketi, kod imzalama ve doğrulamalı kendini güncelleme

**Durum:** Uygulandı (8. Aşama)

## Bağlam
Kalkan şimdiye kadar yalnızca kaynaktan derlenerek çalışıyordu. Son kullanıcı için tek bir paket, güvenli bir kurulum/kaldırma yolu ve yeni sürümleri bulup doğrulayan bir mekanizma gerekir. Proje kuralları: yalnızca HTTPS, bütünlük doğrulaması, kullanıcı onayı olmadan sistemde değişiklik yok.

## Karar 1: Paket biçimi
`build/New-Package.ps1`, CLI, servis ve arayüzü **self-contained win-x64** yayımlar (hedef makinede .NET gerekmez; ~78 MB). Paket; `Install-Kalkan.ps1`, `Uninstall-Kalkan.ps1`, belgeler ve varsa `yara_x_capi.dll` ile birlikte `dist\kalkan-<sürüm>-win-x64.zip` olarak üretilir. Her dosyanın SHA-256 özeti `SHA256SUMS.txt` içindedir. Ayrıca `kalkan-update.json` (`version`, `url`, `sha256`, `size`, `notes`) yazılır.

Kurucu bilerek **PowerShell betiğidir** (MSI/EXE değil): okunabilir, denetlenebilir, ek araç gerektirmez. `Install-Kalkan.ps1` (yönetici) önce özetleri doğrular, servis/arayüzü durdurur, `%ProgramFiles%\Kalkan` altına kopyalar, `Kalkan` servisini kurar veya günceller, kabuk menüsü ve otomatik başlatmayı kaydeder, Uninstall anahtarını yazar. `-InstallDir`, `-NoService`, `-NoShell` anahtarları vardır. `Uninstall-Kalkan.ps1` bunları geri alır; kullanıcı verisi yalnızca `-RemoveData` ile silinir (karantina dosyaları onaysız silinmez).

## Karar 2: Kendini güncelleme yalnızca indirir ve doğrular
`kalkan self-update [--download] [--manifest-url <https>]`:
1. Manifest HTTPS ile alınır (varsayılan GitHub releases `latest/download/kalkan-update.json`; `KALKAN_SELFUPDATE_URL` veya `--manifest-url` ile değiştirilir). `http://` reddedilir.
2. Yalnızca **kesinlikle daha yüksek** sürüm önerilir (geri alma saldırısı yok).
3. `--download` ile paket `SecureDownloader` üzerinden indirilir, manifestteki SHA-256 ile karşılaştırılır.
4. Zip güvenli açılır (zip-slip koruması, girdi sayısı/boyut sınırı), ardından `SHA256SUMS.txt` ile **her dosya** doğrulanır; listede olmayan dosya paketi reddettirir. `Install-Kalkan.ps1` ve `SHA256SUMS.txt` zorunludur.
5. **Otomatik kurulum yoktur.** CLI, hazırlanan klasörü ve yöneticiyle çalıştırılacak komutu yazar; `kalkan.exe` Authenticode durumunu raporlar.

Gerekçe: kendini değiştiren, yüksek yetkili bir güncelleyici saldırı yüzeyidir; kurulum adımı kullanıcıda kalır.

## Karar 3: Kod imzalama
Mevcut `KALKAN_SIGN_THUMBPRINT` düzeni (docs/signing.md) paketleme sırasında da çalışır; imzasız paket de üretilir ve çalışır. Sertifika CI'a taşınırsa yalnızca korumalı dalda/Environment secret ile kullanılmalıdır; pull request'ler gizli bilgiye erişemez. Bu aşamada CI'da imzalama yapılmaz.

## Doğrulama
- `SelfUpdateTests`: sürüm ayrıştırma, yalnızca yüksek sürüm, bozuk manifest, http reddi, başarılı hazırlama, manifest/özet uyuşmazlığı, fazladan dosya, zip-slip, CLI akışları.
- CI `package` işi: paketi üretir, manifesti denetler, paketi kurar, servisin çalıştığını ve `service status` çıktısını doğrular, aynı paketle yeniden kurar (güncelleme yolu), kaldırır ve servis ile klasörün gittiğini denetler.

## Sonuçlar ve sınırlar
- Varsayılan manifest adresi özel depoda 404 verir; sürümler herkese açılana ya da adres ayarlanana kadar `self-update` hata bildirir.
- Güncelleme elle uygulanır; kurucu MSI değildir; paket büyüktür.
- İmza, kullanıcının sertifikasına bağlıdır; imzasız paketlerde Smart App Control engelleyebilir.
