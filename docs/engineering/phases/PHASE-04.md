# FAZ 4 — UNIFIED SCANNING ARCHITECTURE

**Durum:** COMPLETE (3/3 PASS — Debug/Release 357/357, `phase4-20261208-235349`)
**Tarih:** 2026-12-08

## Kapsam
- `IpcCommands.StartScanJob` / `GetScanJob` / `CancelScanJob` ve `ScanJobSnapshot` / `ScanJobThreat` eklendi.
- `ScanJobManager` ve `ProtectionCore.RunOnDemandScanAsync` ile servisin güncel YARA Forge + MalwareBazaar + ClamAV motorları IPC üzerinden standart kullanıcılara kontrollü olarak açıldı.
- `PipeServer` her `StartScanJob` isteğinde `RunAsClient` ile çağıranın yol okuma yetkisini doğrular; iş sahipliği (`OwnerSid`) çapraz kullanıcı erişimini engeller.
- `ServiceScanRunner` ile UI taramaları birincil olarak servisi kullanır, servis kapalıysa `InProcessScanRunner(dataPaths)` yedeğine düşer.
- `tests\Kalkan.Tests\Service\UnifiedScanJobTests.cs` eklendi.