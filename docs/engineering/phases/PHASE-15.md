# FAZ 15 — VPN, PRIVACY & PARENTAL CONTROL HONESTY & HARDENING

**Durum:** COMPLETE (3/3 PASS — Debug/Release 412/412, `phase15-20261209-134112`)
**Tarih:** 2026-12-09

## Kapsam
- **P0-3:** `LocalVpnCenterService.ConnectWireGuardAsync` içinde `wireguard.exe` yoksa veya tünel komutu başarısız olursa sahte `BAĞLI` durumu kaldırıldı; dürüst hata bildirimi ve `IsConnected = false` korundu.
- **P0-4:** `LocalVpnCenterService` için süreç çalıştırıcı ve ikili bulucu soyutlaması eklendi; `VpnCenterUiTests.Local_vpn_service_persists_profiles_and_imports_conf_files` canlı `wireguard.exe` yan etkisinden arındırılıp allowlist'e eklendi.
- **P1-9:** `wireguard-profiles.json` Windows DPAPI (`KALKANWG1:`) ile şifrelendi, `VpnRoot` kısıtlı NTFS ACL ile korundu ve bağlantı kesildiğinde geçici `.conf` dosyası silindi.
- `tests\Kalkan.Tests\UI\VpnPrivacyParentalHardeningTests.cs` (4 test) eklendi.