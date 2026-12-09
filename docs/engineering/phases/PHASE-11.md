# FAZ 11 — PROCESS INTELLIGENCE & RANSOMWARE SHIELD

**Durum:** COMPLETE (3/3 PASS — Debug/Release 389/389, `phase11-20261209-112902`)
**Tarih:** 2026-12-09

## Kapsam
- `AppPaths.RollbackVaultDirectory` ve `ProtectionCore.EnsureProtectedDirectory` ile Sürüm Kasası dizini miras almayı kapatan (`SetAccessRuleProtection(true, false)`) ve erişimi yalnızca `SYSTEM`, `Administrators` ve mevcut kullanıcıya kısıtlayan NTFS ACL korumasıyla sertleştirildi.
- `WindowsActiveRansomwareService` içinde `NtQueryInformationProcess` ile ebeveyn süreç (Parent PID + Parent Name) istihbaratı eklendi.
- Sürüm Kasası tarama ve geri sarma akışlarına `FileAttributes.ReparsePoint` engeli ve atomik `File.Move` geçişi eklendi.
- `tests\Kalkan.Tests\Service\RansomwareShieldHardeningTests.cs` (4 test) eklendi.