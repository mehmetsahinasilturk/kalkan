# FAZ 2 — SCAN VERDICT & COVERAGE INTEGRITY

**Durum:** COMPLETE (3/3 PASS — Debug/Release 344/344, `phase2-20261208-234329`)
**Tarih:** 2026-12-08

## Kapsam
- `ScanCoverage` (`Complete`, `Partial`, `Failed`) eklendi; `Verdict` ile tarama kapsamı ayrıldı.
- `VerdictAggregator.Evaluate` yalnızca `Cheap` (Hash) motorun `Clean` dönmesini tüm içerik motorları hata verdiğinde yeterli saymaz (`Verdict.Error`, `ScanCoverage.Failed`).
- `ScanOrchestrator` yalnızca `Coverage == Complete` ve tüm motorlar sağlıklı/tamamlandıysa önbelleğe yazar.
- `ScanSummary` ve `ScanViewModel` eksik kapsam / motor hatası uyarılarını görünür kılar.
- `ScanVerdictCoverageTests` ile 10 senaryo eklendi.