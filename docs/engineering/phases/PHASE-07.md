# FAZ 7 — QUARANTINE V2 & DATA RECOVERY

**Durum:** COMPLETE (3/3 PASS — Debug/Release 367/367, `phase7-20261209-110222`)
**Tarih:** 2026-12-09

## Kapsam
- `KALKANQ2` biçimi: 64 KB parçalı AES-256-GCM, parça başına benzersiz 12 bayt nonce, 16 bayt tag ve `itemId + chunkIndex + isFinal + plainLength` AAD.
- `QuarantineIndex`: Windows üzerinde DPAPI (`DP01` öneki) ile anahtar koruması; eski 32 baytlık anahtarlar ve `KALKANQ1` dosyaları için geriye dönük okuma korundu.
- Geri yükleme: doğrulanmamış veri hedef dizine yazılmaz; önce kasa içinde çözülüp AES-GCM + SHA-256 doğrulanır, ardından hedefe taşınır.
- `tests\Kalkan.Tests\Storage\QuarantineV2Tests.cs` (4 test) eklendi.