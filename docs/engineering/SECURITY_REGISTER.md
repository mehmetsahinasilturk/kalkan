# Kalkan Security — Güvenlik Risk Kaydı

| ID | Risk | Durum | Etkilenen Dosyalar | Düzeltme / Kalan Risk |
| :--- | :--- | :--- | :--- | :--- |
| P0-1 | Kurulumda otomatik Windows Defender istisnası (`Add-MpPreference`) | CLOSED (FAZ 1) | `Build-Setup.ps1`, `build\installer\KalkanSetup.iss`, `build\package\Install-Kalkan.ps1` | Satırlar kaldırılıyor + statik regresyon testi ekleniyor. Mevcut kullanıcı istisnalarına dokunulmaz. |
| P0-2 | UI taramalarının servisin güncel YARA/Hash DB'si yerine `%LOCALAPPDATA%` okuması + `EngineErrors` gizlenmesi | CLOSED (FAZ 4) | `src\Kalkan.UI\AppController.cs`, `ScanServices.cs`, `ScanViewModel.cs` | Servis Scan Job API üzerinden birleştirilecek. |
| P0-3 | Arka planda uygulanmayan Ebeveyn Denetimi, sahte `BAĞLI` gösteren WireGuard, zamanlayıcıya bağlanmamış Gizlilik uyarısı | CLOSED (FAZ 15) | `ParentalControlService.cs`, `VpnCenterService.cs`, `PrivacyShieldViewModel.cs`, `AppController.cs` | Gerçek işletim sistemi doğrulaması ve dürüst durum bildirimi eklenecek. |
| P0-4 | `VpnCenterUiTests` testinin canlı `wireguard.exe` servisi kurma/kaldırma yan etkisi | CLOSED (FAZ 15) | `tests\Kalkan.Tests\UI\VpnCenterUiTests.cs` | FAZ 0/1 allowlist dışında tutuldu; süreç çalıştırıcı soyutlanacak. |
| P1-1 | `VerdictAggregator` içerik motoru hatasında `Clean` dönmesi | CLOSED (FAZ 2) | `src\Kalkan.Core\Scanning\VerdictAggregator.cs` | Tarama kapsamı (`Complete`/`Partial`/`Failed`) ayrılacak. |
| P1-2 | `ScanOrchestrator` TOCTOU + `SqliteScanCache` timestomping / `BypassCache` eksikliği | CLOSED (FAZ 5) | `ScanOrchestrator.cs`, `SqliteScanCache.cs`, `ProtectionCore.cs` | Tam SHA-256 doğrulama, `BypassCache` ve damga yenileme eklenecek. |
| P1-3 | `RealtimeMonitor` `DropOldest` sessiz olay kaybı ve `_pending` sızıntısı | CLOSED (FAZ 6) | `src\Kalkan.Service\RealtimeMonitor.cs` | Kuyruk taşması sayaçları ve `_pending` temizliği düzeltilecek. |
| P1-4 | Named Pipe `FirstPipeInstance` eksikliği ve 2-worker DoS | CLOSED (FAZ 3) | `src\Kalkan.Service\PipeServer.cs`, `ServiceClient.cs` | İlk örnek koruması, sınırlı eşzamanlılık ve tamponlu okuma. |
| P1-5 | Karantina kimlik doğrulamasız AES-CTR ve SQLite düz metin anahtarları | CLOSED (FAZ 7) | `QuarantineVault.cs`, `AesCtrTransform.cs`, `QuarantineIndex.cs` | `KALKANQ2` chunked AES-256-GCM + DPAPI anahtar koruması (`KALKANQ1` okuma korunacak). |
| P1-6 | `SelfUpdater` imzasız manifest + `entry.Length` zip-bomb + MalwareBazaar sınırsız zip okuma | CLOSED (FAZ 8) | `SelfUpdater.cs`, `MalwareBazaarSource.cs` | Asimetrik imza + key pinning + gerçek bayt sayımı. |
| P1-7 | Trust Engine çevrimdışı iptal kapalı + geçerli imzanın sezgisel uyarıyı silmesi | CLOSED (FAZ 9) | `AuthenticodeTrustProvider.cs`, `VerdictAggregator.cs` | Önbellekli iptal kontrolü ve güven/karar ayrımı. |
| P1-8 | Bölünmüş Ransomware koruması + korumasız `%LOCALAPPDATA%\Kalkan\rollback` | CLOSED (FAZ 11) | `RansomwareDetector.cs`, `ActiveRansomwareService.cs` | Servis merkezli tek mimari + ACL korumalı rollback kasası. |
| P1-9 | WireGuard özel anahtarlarının düz metin JSON/conf saklanması | CLOSED (FAZ 15) | `VpnCenterService.cs` | DPAPI koruması ve kısıtlı ACL. |