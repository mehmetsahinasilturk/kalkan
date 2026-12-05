# ADR 0012: Fidye yazılımı davranış izleme, USB taraması ve tarama önbelleği

**Durum:** Uygulandı (7. Aşama)

## Bağlam
İmza ve sezgisel motorlar dosya içeriğine bakar. Fidye yazılımı ise çoğu zaman bilinmeyen bir dosyadır; ancak davranışı (çok sayıda belgeyi kısa sürede şifreleyip yeniden adlandırmak) belirgindir. Ayrıca çıkarılabilir sürücüler yaygın bir bulaşma yoludur ve tam taramalar aynı dosyaları tekrar tekrar okur.

## Karar 1: Fidye izleme yalnızca uyarır
Kullanıcı modunda bir dosya olayını hangi sürecin yaptığını bilmenin güvenilir yolu yoktur (bu, çekirdek sürücü veya ETW gerektirir). Bu yüzden `RansomwareDetector` **süreç sonlandırmaz, dosya silmez, taşımaz**; yalnızca `ransomware` türünde bir olay (`Kalkan.Behavior.RansomwareSuspect`, eylem `alert`) üretir ve arayüz bildirim gösterir. Bu, "kullanıcı onayı olmadan kalıcı silme yok" kuralıyla ve yanlış pozitif riskiyle uyumludur: yanlış alarm yalnızca bir bildirimdir.

Belge klasörleri (Belgeler, Resimler, Masaüstü, İndirilenler) `FileSystemWatcher` ile izlenir; olaylar sınırlı (20 000) ve en eskisini atan bir kuyruğa yazılır, tek tüketici entropi okumalarını sırayla yapar.

## Karar 2: Puanlama kayan pencerede, benzersiz dosya başına
Pencere 30 sn (ayarlanabilir). Her benzersiz dosya yolu en çok bir kez puan getirir:

| Kanıt | Puan |
|---|---|
| Fidye notu adı (`HOW_TO_DECRYPT.txt` gibi) | 5 |
| Belge uzantısının değişmesi/eklenmesi (`a.docx` → `a.docx.locked`) | 1 |
| İlk 16 KB'ı ≥ 7,5 bit/bayt entropili (≥ 1 KB dosya) | 1 |
| Belge dosyasının silinmesi | 1 (şüpheli sayılmaz) |

Uyarı için toplam ≥ eşik (25) **ve** en az `max(3, eşik/5)` "şüpheli" dosya gerekir; yalnızca toplu silme/kopyalama uyarı üretmez. Zaten sıkıştırılmış türler (zip, jpg, mp4, docx, pdf…) doğaları gereği yüksek entropili olduğundan entropi kanıtı sayılmaz; `.tmp`, `.part`, `.crdownload` yok sayılır. Bir uyarıdan sonra 10 dk soğuma süresi vardır. Entropi dosya başına pencerede bir kez örneklenir (yazma sırasında çok sayıda "Changed" olayı gelir).

## Karar 3: USB için yoklama
Servis penceresizdir; `WM_DEVICECHANGE` yerine 5 sn'de bir `DriveType.Removable` ve hazır sürücüler listelenir. Servis açılırken takılı sürücüler taranmaz (yalnızca "bilinen" işaretlenir); yeni sürücü `RunScanAsync(..., "usb")` ile taranır. Başka tarama sürüyorsa (kapı meşgul) ~1 dk boyunca yeniden denenir. Duraklatılmışken veya `Usb.ScanOnInsert=false` iken taranmaz. Kökte `autorun.inf` varsa `Kalkan.Usb.Autorun` adıyla yalnızca raporlanır. Sınır: harici USB diskler Windows'ta `Fixed` görünür ve algılanmaz.

## Karar 4: "Bilinen temiz" tarama önbelleği
Önbellek anahtarı yol + uzunluk + son yazma zamanı + bir **damga**dır. Damga şunların SHA-256'sıdır: Kalkan sürümü, etkin motorların açıklamaları, `UpdateState` satırları ve YARA/YARA Forge/ClamAV veritabanı klasör parmak izleri. İmza/kural güncellenince veya motor kümesi değişince damga değişir ve tüm kayıtlar geçersiz olur (eski damgalı kayıtlar açılışta temizlenir). Yalnızca **Temiz** ve hiçbir motoru `Failed` olmayan sonuçlar yazılır; 30 günden eski kayıtlar yok sayılır. Zaman damgası hash'lenmeden **önce** okunur; tarama sırasında dosya değişirse kayıt eşleşmez. Yazmalar 200'lük toplu işlemlerle yapılır. Önbellek `Performance.UseScanCache` ile kapatılabilir; `Performance.ScanThreads` (0 = otomatik) paralellik verir.

Bilinen risk: yazma zamanını ve boyutunu koruyarak içeriği değiştiren bir saldırgan önbelleği atlatabilir; bu, Defender'ın da yaptığı türden bir ödündür ve tam tarama için önbellek ayarla kapatılabilir.

## Sonuçlar
- Fidye izleme erken uyarıdır, engelleyici değildir; eşikler gerçek fidye örnekleriyle ayarlanmadı (gerçek zararlı kullanılmaz), testler sentetik olaylarla yapılır.
- Önbellek yalnızca dosya sistemi meta verisine güvenir.
- Şema sürümü 3: `scan_cache` tablosu.
