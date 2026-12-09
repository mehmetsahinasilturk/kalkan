# FAZ 13 — USB PROTECTION

**Durum:** COMPLETE (3/3 PASS — Debug/Release 401/401, `phase13-20261209-132859`)
**Tarih:** 2026-12-09

## Kapsam
- `UsbThreatInspector`: Çıkarılabilir sürücülerde `autorun.inf` (`open=`/`shellexecute=`/`shell\...\command=`), zararlı `.lnk` (ASCII/UTF-16LE kabuk/LOLBin çağrıları), gizli/sistem çalıştırılabilir dosyalar ve gizli klasör taklidi (`FolderImpersonation`) denetimi eklendi.
- `UsbMonitor`: Yeni sürücü takıldığında `UsbThreatInspector.InspectDrive` çalıştırılarak bulgular günlüklenir ve `onFindings` geri çağrısına iletilir.
- `tests\Kalkan.Tests\Service\UsbProtectionTests.cs` (6 test) eklendi.