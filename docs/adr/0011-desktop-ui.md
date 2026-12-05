# ADR 0011: WPF masaüstü arayüzü, sistem tepsisi ve kabuk entegrasyonu

**Durum:** Uygulandı (6. Aşama)

## Bağlam
5. Aşamada koruma Windows servisine taşındı; kullanıcı ise yalnızca CLI ile etkileşebiliyordu. Arayüz; durumu göstermeli, taramayı ve karantinayı yönetmeli, tehditleri bildirmeli ve dosya/klasör sağ tık menüsünden taramayı sunmalı. Defender ile çakışmama ve "onaysız kalıcı silme yok" kuralları aynen geçerli.

## Karar 1: Tek proje, WPF + WinForms `NotifyIcon`
`Kalkan.UI` (`kalkan-ui.exe`, `net10.0-windows`) WPF kullanır; tepsi simgesi için `System.Windows.Forms.NotifyIcon` kullanılır (WPF'de yerleşik karşılığı yoktur). `App.xaml` yoktur: `Program.Main` ve `App : Application` kodla yazıldı, böylece başlangıç sırası (tek örnek denetimi, kabuk modları) açıkça görülür.

## Karar 2: Test edilebilir MVVM
Görünüm modelleri (`MainViewModel`, `ScanViewModel`, `QuarantineViewModel`, `SettingsViewModel`) `IServiceGateway`, `IScanRunner` ve `IQuarantineService` arayüzlerine bağlıdır; testlerde sahte uygulamalar kullanılır. XAML'de iş mantığı yoktur. XAML'in yüklenebildiği ayrı bir STA testiyle denetlenir.

## Karar 3: Taramalar süreç içinde, kullanıcı olarak çalışır
Arayüzden başlatılan taramalar CLI ile aynı motorları ve güven katmanını kullanır; yönetici yetkisi gerekmez. Servis boru hattı yalnızca duraklat/sürdür/güncelle/ayar için kullanılır ve bunlar yükseltilmiş yönetici ister (ADR 0010). Yönetici değilken arayüz "Yönetici olarak aç" düğmesi gösterir (`runas` ile yeniden başlatma).

Karantina kuralı değişmedi: yalnızca `Malicious`, Microsoft imzalı olmayan ve `C:\Windows` dışındaki dosyalar taşınır (`QuarantinePolicy`). Kalıcı silme onay penceresi ister (varsayılan "Hayır"). Karantina sekmesi yönetici olarak açıldıysa servis kasasını (`%ProgramData%\Kalkan`), değilse kullanıcı kasasını kullanır.

## Karar 4: Bildirimler
Servisin olay listesi 3 saniyede bir sorgulanır. İlk sorgu mevcut olayları "görüldü" işaretler; böylece açılışta bildirim yağmuru olmaz. Yeni `threat`/`suspicious` olayları anahtarla tekilleştirilip tepsi balonuyla bildirilir (Windows 11 bunları bildirim olarak gösterir). Servis yoksa arayüz "kullanılamıyor" durumunu gösterir ve çalışmaya devam eder.

## Karar 5: Kabuk entegrasyonu yalnızca HKCU
- Sağ tık menüsü: `HKCU\Software\Classes\*\shell\Kalkan` ve `Directory\shell\Kalkan`, komut `"kalkan-ui.exe" --scan "%1"`.
- Otomatik başlatma: `HKCU\...\Run`, `"kalkan-ui.exe" --tray`.
Yönetici yetkisi gerekmez; makine geneline dokunulmaz. Windows 11'de menü "Diğer seçenekleri göster" altında görünür. Güvenlik ayarlarına veya Güvenlik Merkezi'ne hiçbir kayıt yazılmaz.

## Karar 6: Tek örnek
`Local\Kalkan.UI.Instance` mutex'i ve `Local\Kalkan.UI.Show` olayı: ikinci başlatma mevcut pencereyi öne getirir. `--scan` çalıştırmaları ayrı, tepsisiz süreçlerdir. Pencere kapatılınca tepsiye gizlenir; çıkış yalnızca tepsi menüsünden.

## Komut satırı
`kalkan-ui [--tray] [--scan <yol…>] [--register-shell|--unregister-shell] [--enable-autostart|--disable-autostart]`

## Sınırlamalar
- Yönetici olmadan duraklatma yok (servis komutları yönetici ister).
- Sağ tık menüsü Windows 11'de ikinci düzeyde görünür.
- Arayüz taraması servisin karantinasını yalnızca yükseltilmişse kullanır.
- Görsel doğrulama otomatik değildir; testler XAML'in yüklendiğini ve görünüm modeli davranışını sınar.
