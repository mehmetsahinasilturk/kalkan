# FAZ 5 — SCAN CACHE, TOCTOU & FILE INTEGRITY

**Durum:** COMPLETE (3/3 PASS — Debug/Release 360/360, `phase5-20261208-235808`)
**Tarih:** 2026-12-08

## Kapsam
- `ScanOptions.BypassCache` eklendi.
- `ScanOrchestrator.ScanFileCoreAsync` önbellek eşleşmesinde gerçek SHA-256 karşılaştırması yapar (timestomping koruması).
- Motor taraması sonrası `HasFileChangedAsync` ile TOCTOU kontrolü yapılır; tarama ortasında değişen dosya `Verdict.Error` + `ScanCoverage.Failed` döner ve önbelleğe yazılmaz.
- `ProtectionCore.OnEngineHealthChanged` motor `Healthy` olduğunda `ScanCacheStamp` damgasını yeniler.
- `tests\Kalkan.Tests\Core\ScanCacheAndToctouTests.cs` eklendi.