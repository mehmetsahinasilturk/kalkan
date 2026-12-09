# FAZ 14 — NETWORK, WEB & FIREWALL PROTECTION

**Durum:** COMPLETE (3/3 PASS — Debug/Release 407/407, `phase14-20261209-133417`)
**Tarih:** 2026-12-09

## Kapsam
- `WindowsFirewallService`: `nissrv.exe` / `securityhealthservice.exe` koruması, `.exe` ve `ReparsePoint` kontrolü, 12 karakterli hex `ruleId` doğrulaması (`netsh` enjeksiyon koruması) ve CGNAT/multicast IP sınıflandırması eklendi.
- `WebFilter.InspectUrlRisk`: `@` gizlemesi, doğrudan IP bağlantısı, punycode (`xn--`) homograf ve aşırı alt alan adı zinciri denetimi eklendi.
- `tests\Kalkan.Tests\UI\NetworkFirewallHardeningTests.cs` (6 test) eklendi.