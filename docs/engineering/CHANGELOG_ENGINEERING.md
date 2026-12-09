# Kalkan Security — Mühendislik Değişiklik Günlüğü

## FAZ 0 (2026-12-08) — COMPLETE
- 9 proje, eksik 9 dosya ve `Kalkan-P0-1-Defender-Exclusion.patch` yeniden denetlendi.
- Debug/Release build ve 332 testlik açık allowlist kanıtları (`phase0-20261208-233534`) alındı.
- Kaynak kodda değişiklik yapılmadı.

## FAZ 1 (2026-12-08) — COMPLETE
- `Build-Setup.ps1`, `build\installer\KalkanSetup.iss`, `build\package\Install-Kalkan.ps1` içinden `Add-MpPreference` kaldırıldı.
- `tests\Kalkan.Tests\Security\DefenderNonInterferenceTests.cs` eklendi.
- `docs\engineering\` yönetim klasörü oluşturuldu.
- `Kalkan-P0-1-Defender-Exclusion.patch` repo dışına (`Desktop\Kalkan_Audit`) taşındı.
## FAZ 2 (2026-12-08) — COMPLETE
- `ScanCoverage` (`Complete`, `Partial`, `Failed`) ve `VerdictAggregator.Evaluate` eklendi.
- `ScanOrchestrator` yalnızca tam ve sağlıklı taramaları önbelleğe alır; `ScanViewModel` eksik kapsam uyarılarını gösterir.
- `tests\Kalkan.Tests\Core\ScanVerdictCoverageTests.cs` (10 senaryo) eklendi.
## FAZ 3 (2026-12-08) — COMPLETE
- `PipeServer` ilk boru örneği `FirstPipeInstance`, `SemaphoreSlim(MaxInstances)` eşzamanlı bağlantı koruması ve 5 sn zaman aşımı ile sertleştirildi.
- `ServiceClient.ReadLineAsync` 4 KB `ArrayPool<byte>` tamponlu okumaya geçirildi.
- `tests\Kalkan.Tests\Service\IpcSecurityTests.cs` (9 test) eklendi.
## FAZ 4 (2026-12-08) — COMPLETE
- `ScanJobManager`, `ProtectionCore.RunOnDemandScanAsync` ve IPC `StartScanJob`/`GetScanJob`/`CancelScanJob` komutları eklendi.
- `ServiceScanRunner` ile UI taramaları servisin güncel motorlarına bağlandı (servis kapalıysa yerel yedek).
- `tests\Kalkan.Tests\Service\UnifiedScanJobTests.cs` (4 test) eklendi.
## FAZ 5 (2026-12-08) — COMPLETE
- `ScanOptions.BypassCache` eklendi; `ScanOrchestrator` önbellek eşleşmesinde tam SHA-256 doğrulaması ve tarama sonrası TOCTOU kontrolü yapar.
- `ProtectionCore.OnEngineHealthChanged` motor kurtarmasında `ScanCacheStamp` damgasını yeniler.
- `tests\Kalkan.Tests\Core\ScanCacheAndToctouTests.cs` (3 test) eklendi.
## FAZ 6 (2026-12-09) — COMPLETE
- `RealtimeMonitor` `DropOldest` taşmasında `OnItemDropped` ile `_pending` temizliği ve `DroppedEvents` sayacı düzeltildi; `Enqueue` atomik hale getirildi.
- `tests\Kalkan.Tests\Service\RealtimeReliabilityTests.cs` (3 test) eklendi.
## FAZ 7 (2026-12-09) — COMPLETE
- `QuarantineVault` 64 KB parçalı AES-256-GCM + AAD (`KALKANQ2`) biçimine yükseltildi; `KALKANQ1` geriye dönük okuma korundu.
- `QuarantineIndex` Windows üzerinde DPAPI (`DP01`) anahtar koruması eklendi; geri yükleme kasa içi doğrulama sonrası atomik taşınır.
- `tests\Kalkan.Tests\Storage\QuarantineV2Tests.cs` (4 test) eklendi.
## FAZ 8 (2026-12-09) — COMPLETE
- `SelfUpdater` ECDSA-P256 açık anahtar sabitlemeli manifest imza doğrulaması ve gerçek bayt sayımlı zip-bomb koruması eklendi.
- `MalwareBazaarSource` açılmış veri boyut (250 MB) ve satır (2.000.000) sınırıyla sertleştirildi.
- `tests\Kalkan.Tests\Updater\UpdaterSecurityTests.cs` (6 test) eklendi.
## FAZ 9 (2026-12-09) — COMPLETE
- `AuthenticodeTrustProvider` yerel önbellekli iptal denetimi (`WTD_REVOKE_WHOLECHAIN` + `WTD_REVOCATION_CHECK_CHAIN` + `WTD_CACHE_ONLY_URL_RETRIEVAL`) ve `MD2`/`MD4` reddi ile sertleştirildi.
- `tests\Kalkan.Tests\Engines\AuthenticodeTrustHardeningTests.cs` (6 test vakası) eklendi.
## FAZ 10 (2026-12-09) — COMPLETE
- `PeAnalyzer` içine `OverlayEntropy` (ilk 1 MB) ve `HasTlsDirectory` eklendi.
- `HeuristicEngine` imzasız yüksek entropili overlay, TLS+packer, anti-debug+packer ve `OpenProcess` + `MiniDumpWriteDump` kurallarıyla genişletildi.
- `tests\Kalkan.Tests\Engines\HeuristicPeAnalysisTests.cs` (6 test) eklendi; `SECURITY_REGISTER.md` `P1-7` kapatıldı.
## FAZ 11 (2026-12-09) — COMPLETE
- `AppPaths.RollbackVaultDirectory` ve `ProtectionCore.EnsureProtectedDirectory` ile Sürüm Kasası NTFS ACL korumasına alındı.
- `WindowsActiveRansomwareService` içine `NtQueryInformationProcess` ebeveyn süreç istihbaratı, `ReparsePoint` engeli ve atomik geri sarma eklendi.
- `tests\Kalkan.Tests\Service\RansomwareShieldHardeningTests.cs` (4 test) eklendi; `P1-8` kapatıldı.
## FAZ 12 (2026-12-09) — COMPLETE
- `ScriptAndDocumentAnalyzer` eklendi: PowerShell/VBS/BAT/HTA betik, Office OpenXML makro/harici şablon, PDF JS/OpenAction ve ZIP Zip-Slip/çift uzantı/zip-bomb analizi.
- `HeuristicEngine` PE olmayan dosyalar için `ScriptAndDocumentAnalyzer` ile genişletildi.
- `tests\Kalkan.Tests\Engines\ScriptDocumentArchiveTests.cs` (6 test) eklendi; `P1-8` kapatıldı.
## FAZ 13 (2026-12-09) — COMPLETE
- `UsbThreatInspector` eklendi: `autorun.inf`, zararlı `.lnk` (ASCII/UTF-16LE), gizli çalıştırılabilir ve gizli klasör taklidi (`FolderImpersonation`) denetimi.
- `UsbMonitor` yeni sürücü takıldığında `UsbThreatInspector.InspectDrive` çalıştıracak şekilde güncellendi.
- `tests\Kalkan.Tests\Service\UsbProtectionTests.cs` (6 test) eklendi.
## FAZ 14 (2026-12-09) — COMPLETE
- `WindowsFirewallService` içinde `nissrv.exe` / `securityhealthservice.exe` koruması, `.exe`/`ReparsePoint` kontrolü, hex `ruleId` doğrulaması ve CGNAT/multicast ayrımı eklendi.
- `WebFilter.InspectUrlRisk` ile URL kimlik avı/gizleme göstergeleri eklendi.
- `tests\Kalkan.Tests\UI\NetworkFirewallHardeningTests.cs` (6 test) eklendi.
## FAZ 15 (2026-12-09) — COMPLETE
- `LocalVpnCenterService` içinde dürüst WireGuard bağlantı durumu (`P0-3`), süreç çalıştırıcı soyutlaması (`P0-4`) ve DPAPI + kısıtlı ACL anahtar koruması (`P1-9`) uygulandı.
- `VpnCenterUiTests` canlı `wireguard.exe` yan etkisinden arındırıldı; `VpnPrivacyParentalHardeningTests` (4 test) eklendi.
## FAZ 16 (2026-12-09) — COMPLETE (v0.6.0)
- `Directory.Build.props` sürümü `0.6.0` olarak yükseltildi.
- `tests\Kalkan.Tests\Security\ProductizationTests.cs` (3 test) ile sürüm, `SECURITY_REGISTER.md` kapanışı ve paketleme betikleri doğrulandı.
- FAZ 0–16 tamamlandı; tüm P0/P1 güvenlik kayıtları `CLOSED` (Debug/Release `415/415`).