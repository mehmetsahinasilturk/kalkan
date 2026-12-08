# Kalkan Güvenlik Merkezi v0.5.0

## Yenilikler
* **Neon Kalkan Arayüzü ve 4 Tema:** Obsidyen Neon, Siber Safir, Gece Ametist ve yüksek kontrastlı Açık Tema desteği; 3D neon kalkanlı Hero kartı, sparkline'lı KPI kartları ve yenilenmiş olay günlüğü.
* **ClamAV Hot-Reconnect:** `clamd` bağlantısı koptuğunda `Kalkan` servisi kesintisiz çalışmaya devam eder ve bağlantı geri geldiğinde motoru otomatik devreye alır.
* **Önbellek Tutarlılığı:** Sağlık durumu `Degraded` olan bir motor varken taranan dosyalar `SqliteScanCache` içine "temiz" olarak kaydedilmez.
* **Kurulum ve Servis İyileştirmeleri:** `Kalkan` servisinden zorunlu `ClamD` bağımlılığı kaldırıldı; `C:\ProgramData\Kalkan\rules` için otomatik Windows Defender istisnası eklendi.

## Doğrulama (SHA-256)
| Dosya | SHA-256 |
| :--- | :--- |
| `Kalkan-v0.5.0-Setup-x64.exe` | `fd057f4d3ae974d2f9946dd301631c942842858a0cab36db5b9f6a0dd442d8b8` |
| `Kalkan-v0.5.0-win-x64.zip` | `9c3b0b43030a5ef1939a15d95e77ee4d6b81cad27a572c8eeaadc6c54e45f1f5` |