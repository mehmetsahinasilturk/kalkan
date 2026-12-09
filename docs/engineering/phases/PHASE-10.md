# FAZ 10 — HEURISTIC PE ANALYSIS

**Durum:** COMPLETE (3/3 PASS — Debug/Release 385/385, `phase10-20261209-112050`)
**Tarih:** 2026-12-09

## Kapsam
- `PeAnalyzer` / `PeAnalysis`: `OverlayEntropy` (ilk 1 MB örneklem) ve `HasTlsDirectory` alanları eklendi.
- `HeuristicEngine`: İmzasız yüksek entropili büyük overlay (+15), paketlenmiş/yüksek entropili ikilide TLS dizini (+15), paketlenmiş/yüksek entropili ikilide anti-debug API (+15) ve süreç bellek dökümü API dizisi (`OpenProcess` + `MiniDumpWriteDump`, +25) kuralları eklendi.
- `tests\Kalkan.Tests\Engines\HeuristicPeAnalysisTests.cs` (6 test) eklendi.
- `SECURITY_REGISTER.md` içindeki `P1-7` (FAZ 9) satırı `CLOSED (FAZ 9)` olarak güncellendi.