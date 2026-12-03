# ADR 0006: Akıllı Uygulama Denetimi (Smart App Control) ve kod imzalama

**Durum:** Kabul edildi: A + C (1 Aralık 2026). B (SAC'yi kapatmak) reddedildi.

## Bulgu (1 Aralık 2026)
Geliştirme bilgisayarında Smart App Control **Açık** (`SmartAppControlState: On`). Yerel derlenen imzasız `Kalkan.Core.dll` ve `Kalkan.Engines.dll` çekirdek Code Integrity tarafından engelleniyor:

```
CodeIntegrity 3033/3077: ... attempted to load ...\Kalkan.Core.dll that did not meet the
Enterprise signing level requirements or violated code integrity policy
(Policy ID:{0283ac0f-fff1-49ae-ada1-8a933130cad6})
```

`kalkan.dll` ve `Kalkan.Tests.dll` ise yüklenebiliyor. Smart App Control imzasız dosyalara bulut tabanlı itibar tahmini uygular. Tüm klasörleri gezip her dosyayı okuyan imzasız bir kütüphane, fidye yazılımı davranışına benzediği için büyük olasılıkla "güvenilmez" sınıflandırılıyor.

Sonuç: Kod derleniyor, ancak bu makinede **çalıştırılamıyor ve test edilemiyor**. Aynı engel ileride Windows Service ve arayüz için de geçerli olacak.

## Seçenekler

| Seçenek | Artı | Eksi |
|---|---|---|
| **A. Kod imzalama sertifikası** (8. Aşamadan öne çekilir) | SAC güvenilir CA ile imzalanmış dosyaları çalıştırır. Dağıtım için zaten gerekli. Defender/SmartScreen itibarına da yardım eder. | Ücretli. Kimlik doğrulama birkaç gün sürer. Anahtar donanımda/bulutta tutulmalı (2023'ten beri zorunlu). |
| **B. Smart App Control'ü kapatmak** | Anında çözüm. | Sistemin önemli bir koruma katmanı gider. Birçok Windows sürümünde Windows sıfırlanmadan yeniden açılamaz. Güvenlik ürünü geliştirirken önerilmez. |
| **C. Ayrı geliştirme/test ortamı** (SAC'siz başka PC/VM veya GitHub Actions `windows-latest`) | Bu makineye dokunulmaz. CI zaten faydalı. | Kalkan bu makinede yine çalışmaz. Kod GitHub'a gider (özel depo olabilir). |

Kendinden imzalı sertifika **işe yaramaz**: çekirdek Code Integrity yerel sertifika deposundaki kökleri dikkate almaz.

## Sertifika seçenekleri (A için, Aralık 2026'da kontrol edildi)
- **Azure Artifact Signing** (eski adı Trusted Signing): bireysel geliştiriciler yalnızca ABD ve Kanada'dan kabul ediliyor. **Türkiye'den birey için uygun değil.**
- **Certum** (Polonya): bireysel ve açık kaynak code signing sertifikaları, SimplySign bulut anahtarıyla. Açık kaynak sertifikası en ucuzu, ancak kodun herkese açık olmasını şart koşuyor.
- **SSL.com IV code signing** + eSigner bulut imzalama.

Ayrıntılar ve kurulum: [docs/signing.md](../signing.md).

## Karar
**A + C birlikte.**
- **C (hemen):** `.github/workflows/ci.yml`. Her push'ta `windows-latest` üzerinde derleme, testler ve CLI duman testi çalışır. Ayrı bir iş, imzalama tesisatını geçici bir test sertifikasıyla sınar.
- **A (sertifika gelince):** `Directory.Build.targets`. `KALKAN_SIGN_THUMBPRINT` tanımlıysa Kalkan'ın kendi DLL ve EXE dosyaları, `bin\` klasörüne kopyalanmadan önce `signtool` ile imzalanır ve RFC 3161 zaman damgası alır. Tanımlı değilse hiçbir şey değişmez.
