# FAZ 9 — AUTHENTICODE & TRUST ENGINE

**Durum:** COMPLETE (3/3 PASS — Debug/Release 379/379, `phase9-20261209-111434`)
**Tarih:** 2026-12-09

## Kapsam
- `AuthenticodeTrustProvider.Verify`: `WTD_REVOKE_WHOLECHAIN` + `WTD_REVOCATION_CHECK_CHAIN | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_and_MD4` bayraklarıyla ağ isteği olmadan yerel önbellekli iptal denetimi ve zayıf algoritma reddi etkinleştirildi.
- `VerdictAggregator.ApplyTrust`: `InvalidSignature` durumunda karar korunarak açık uyarı notu eklenir; Microsoft dışı yayıncılar için `Malicious` kararı asla düşürülmez.
- `tests\Kalkan.Tests\Engines\AuthenticodeTrustHardeningTests.cs` (6 test vakası) eklendi.