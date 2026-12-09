# FAZ 12 — SCRIPT, DOCUMENT & ARCHIVE ANALYSIS

**Durum:** COMPLETE (3/3 PASS — Debug/Release 395/395, `phase12-20261209-132307`)
**Tarih:** 2026-12-09

## Kapsam
- `ScriptAndDocumentAnalyzer`: Betik (PowerShell/VBS/JS/BAT/HTA), Office OpenXML (`vbaProject.bin`, harici şablon), PDF (`/OpenAction` + `/JavaScript`) ve ZIP (Zip-Slip, çift uzantılı çalıştırılabilir, zip-bomb oranı) analiz kuralları eklendi.
- `HeuristicEngine`: PE olmayan dosyalarda `ScriptAndDocumentAnalyzer.AnalyzeAsync` entegre edildi.
- `tests\Kalkan.Tests\Engines\ScriptDocumentArchiveTests.cs` (6 test) eklendi.
- `SECURITY_REGISTER.md` içindeki `P1-8` (FAZ 11) kaydı `CLOSED (FAZ 11)` olarak güncellendi.