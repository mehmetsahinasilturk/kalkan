# ADR 0010: Windows servisi, gerçek zamanlı koruma ve IPC

**Durum:** Uygulandı (5. Aşama)

## Bağlam
CLI yalnızca elle çalıştırılır. Gerçek zamanlı koruma, zamanlanmış tarama ve otomatik güncelleme için kullanıcı oturumundan bağımsız çalışan bir arka plan sürecine ihtiyaç vardır. Servis yüksek yetkili çalıştığı için saldırı yüzeyi (veri klasörü, IPC) dikkatle sınırlanmalıdır.

## Karar 1: Ayrı `Kalkan.Runtime` ve `Kalkan.Service`
CLI ve servis aynı yol/motor kurulum kodunu kullanır (`AppPaths`, `EngineSetup`, `KalkanSettings`, `QuarantinePolicy`, IPC sözleşmesi); bunlar `Kalkan.Runtime` içinde toplandı. `Kalkan.Service` (`kalkan-service.exe`, `Microsoft.Extensions.Hosting.WindowsServices`) yalnızca servis mantığını içerir. Runtime tipleri `internal` kalır; yalnızca `kalkan`, `kalkan-service` ve testlere görünür.

## Karar 2: Veri klasörü ve yetki
Servis `LocalSystem` olarak çalışır; verisi `%ProgramData%\Kalkan` altındadır (`KALKAN_HOME` ile değiştirilebilir). Klasörün ACL'i miras kapatılarak yalnızca SYSTEM ve Yöneticilere tam denetim verir: standart kullanıcılar karantinayı, veritabanını veya ayarları değiştiremez. ACL yalnızca varsayılan `%ProgramData%\Kalkan` kökünde uygulanır; kullanıcının verdiği özel kök değiştirilmez.

## Karar 3: Gerçek zamanlı izleme (`RealtimeMonitor`)
`FileSystemWatcher` ile (varsayılan: her kullanıcının İndirilenler ve Masaüstü klasörleri) izlenir. Önlemler:
- **Debounce** (750 ms) ve yinelenen olay birleştirme: aynı dosya için tek tarama.
- **Dosya kilidi bekleme:** yazan süreç dosyayı bırakana kadar kısa süre denenir.
- **Sınırlı kuyruk (DropOldest)** ve atılan olay sayacı: taşma durumunda bellek büyümez; sayaç durumda görünür. Sistem tamponu taşması da sayılır; zamanlanmış tarama boşluğu kapatır.
- **Kendi veri klasörü hariç:** karantina/veritabanı yazımı döngüye yol açmaz. Kullanıcı istisnaları (yol, uzantı) ve boyut sınırı (100 MB) uygulanır.

Çekirdek sürücü yoktur: tepki olaydan sonradır, önceden engelleme yapılamaz (README, yapısal farklar).

## Karar 4: Eylem politikası
`AutoQuarantine` **varsayılan kapalıdır**; kullanıcı açıkça açmadıkça yalnızca raporlanır ve olay günlüğüne yazılır. Açık olsa bile CLI ile aynı kural geçerlidir (`QuarantinePolicy`): yalnızca `Malicious`, Microsoft imzalı olmayan dosyalar taşınır; `Suspicious` ve Microsoft imzalı dosyalar yalnızca raporlanır. Hiçbir şey kalıcı silinmez.

## Karar 5: Duraklatma
Koruma yalnızca **süreli** duraklatılır (varsayılan 15 dk, en çok 24 saat) ve süre dolunca kendiliğinden sürer; unutulan bir duraklatma korumayı sonsuza dek kapatmaz. Kalkan Windows Defender'a dokunmaz.

## Karar 6: IPC (adlandırılmış boru `kalkan-service`)
Satır tabanlı JSON, her bağlantı tek istek/yanıt, en çok 256 KB. Boru ACL'i: SYSTEM ve Yöneticiler tam denetim, kimliği doğrulanmış kullanıcılar okuma/yazma, **ağ (NETWORK) erişimi reddedilir**. Durum ve olay okuma herkese açık; **duraklat, sürdür, tara, güncelle ve ayar değiştir yalnızca yükseltilmiş yöneticiye** açıktır (istemci kimliğine bürünülerek `WindowsPrincipal` ile denetlenir). Böylece sıradan bir kullanıcı sürecinin korumayı kapatması engellenir. Tarama istekleri tam yol ister ve arka planda başlar.

## Karar 7: Zamanlayıcı ve güncelleme
Zamanlayıcı 30 sn'de bir `TimeProvider` ile denetler (testte sahte saat). Zamanlanmış tarama ayarlanan saatte (isteğe bağlı gün listesiyle); ayar değişince geçmişteki saat için hemen tarama başlamaz. Güncelleme ilk açılıştan 5 dk sonra, sonra ayarlanan aralıkla (varsayılan 24 saat) çalışır; mevcut `UpdateRunner` doğrulama ve geri alma kurallarını aynen kullanır. İçerik değişirse motorlar yeniden kurulur, eski paket 90 sn sonra atılır (süren taramalar bozulmasın). Aynı anda tek tarama ve tek güncelleme çalışır.

## Karar 8: Kurulum
`kalkan service install/uninstall/start/stop` `sc.exe` çağırır (kabuk yok; argümanlar ayrı). Kurulum otomatik başlatma ve çökmede yeniden başlatma ayarlar. Servis Windows Güvenlik Merkezi'ne kaydolmaz.

## Doğrulama
- Birim testleri: ayar doğrulama, zamanlama hesabı, karantina politikası, duraklatma süresi, izleyici (tek tarama, hariç tutma), boru sunucusu (yetki, geçersiz girdi), CLI komutları.
- CI duman testi: servis kurulur ve başlatılır, zararsız test dosyası İndirilenler'e bırakılır, tespit olaylarda görünmelidir; duraklat/sürdür sınanır; servis kaldırılır.

## Sınırlar
- Önceden engelleme yok; çok hızlı çalışan zararlı taramadan önce çalışabilir.
- Yönetici yetkili zararlı servisi durdurabilir (kendini koruma 7. Aşamada ele alınacak).
- ClamAV `clamd` hâlâ kullanıcı tarafından çalıştırılır; servis onu başlatmaz.
