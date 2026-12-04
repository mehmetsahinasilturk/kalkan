# Üçüncü taraf bileşenler

| Bileşen | Sürüm | Lisans | Nasıl kullanılır |
|---|---|---|---|
| [YARA-X](https://github.com/VirusTotal/yara-x) (`yara_x_capi.dll`) | 1.25.0 | BSD-3-Clause | Kalkan sürecine yüklenen yerel kitaplık (P/Invoke). Depoda tutulmaz; `build/Get-NativeDeps.ps1` resmi sürümü indirip SHA-256 doğrular. |
| [ClamAV](https://github.com/Cisco-Talos/clamav) (`clamd.exe`) | 1.5.5 | GPL-2.0 | **Ayrı süreç.** Kalkan ona yalnızca 127.0.0.1 üzerinden TCP ile bağlanır; ClamAV kodu Kalkan'a bağlanmaz (ADR 0003). |
| [Microsoft.Data.Sqlite](https://github.com/dotnet/efcore) + SQLitePCLRaw / SQLite | 10.0.15 | MIT / Apache-2.0 / Public Domain | NuGet paketi. |
| [System.CommandLine](https://github.com/dotnet/command-line-api) | 2.0.15 | MIT | NuGet paketi. |
| [Serilog](https://github.com/serilog/serilog) (Extensions.Logging, Sinks.File) | 10.0.0 / 7.0.0 | Apache-2.0 | NuGet paketi. |
| Microsoft.Extensions.Logging | 10.0.15 | MIT | NuGet paketi. |

## Güncelleyicinin indirdiği veriler (depoda yer almaz, kullanıcının makinesine indirilir)

| Veri | Kaynak | Koşullar |
|---|---|---|
| YARA Forge kural paketleri | github.com/YARAHQ/yara-forge | Kurallar farklı lisanslardan derlenir (ör. DRL 1.1, MIT, ELv2); her kuralın lisansı meta verisindedir. Kişisel kullanım uygundur; yeniden dağıtımda kural lisansları dikkate alınmalıdır. |
| MalwareBazaar SHA-256 listesi | abuse.ch | Adil kullanım ilkeleriyle ücretsiz; Auth-Key gerekir. Ticari kullanım ayrı abonelik gerektirebilir. |
| ClamAV imza veritabanı | database.clamav.net (Cisco Talos) | ClamAV imza lisansı; freshclam ile indirilir, Kalkan tarafından yeniden dağıtılmaz. |

Yalnızca testlerde: xUnit v3 (Apache-2.0), Shouldly (BSD-3-Clause), Microsoft.NET.Test.Sdk (MIT).

Dağıtım paketi (8. Aşama) bu bileşenlerin lisans metinlerini de içerecek.
