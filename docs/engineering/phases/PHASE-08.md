# FAZ 8 — SECURE UPDATER & THREAT INTELLIGENCE

**Durum:** COMPLETE (3/3 PASS — Debug/Release 373/373, `phase8-20261209-110736`)
**Tarih:** 2026-12-09

## Kapsam
- `SelfUpdater`: ECDSA-P256 açık anahtar sabitleme (`pinnedPublicKeyPem`) ile manifest imza doğrulaması eklendi.
- `SelfUpdater.Extract`: `entry.Length` başlığı yerine akış okuma sırasında gerçek açılan bayt sayımı ile zip-bomb koruması eklendi.
- `MalwareBazaarSource.ReadLinesAsync`: `BoundedReadStream` ile açılmış veri boyut sınırı (250 MB) ve satır üst sınırı (2.000.000) eklendi.
- `tests\Kalkan.Tests\Updater\UpdaterSecurityTests.cs` (6 test) eklendi.