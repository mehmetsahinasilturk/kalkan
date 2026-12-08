# FAZ 1 — WINDOWS DEFENDER NON-INTERFERENCE

**Durum:** COMPLETE (3/3 PASS — Debug/Release 334/334, `phase1-20261208-233921`)
**Tarih:** 2026-12-08

## Çift Kurulum ve Kaldırma Hattı Karşılaştırması
| Özellik | `Build-Setup.ps1` (Aktif Inno Setup) | `build\installer\KalkanSetup.iss` + `New-Package.ps1` | `build\package\Install-Kalkan.ps1` / `Uninstall-Kalkan.ps1` |
| :--- | :--- | :--- | :--- |
| AppId | `8D6B4F3A-4C92-4F55-9A1D-040000000001` | `9B4E7F2A-81C4-4D63-A5F1-7C3E2A9B1D04` | HKLM Uninstall `Kalkan` |
| Yayın Kipi | `--self-contained false` | `--self-contained true` | `--self-contained true` (zip) |
| Klasör Düzeni | `{app}\ui\` ve `{app}\service\` | `{app}\` (düz) | `%ProgramFiles%\Kalkan\` (düz) |
| Kaldırma Veri Koruması | `%ProgramData%\Kalkan` silinmez | `%ProgramData%\Kalkan` silinmez | Yalnızca `-RemoveData` ile silinir |
| Defender Müdahalesi | Kaldırıldı (FAZ 1) | Kaldırıldı (FAZ 1) | Kaldırıldı (FAZ 1) |