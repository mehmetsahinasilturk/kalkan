# Kod imzalama rehberi

Bu rehber, Smart App Control açık bir makinede Kalkan'ı yerelde çalıştırabilmek ve ileride dağıtabilmek için gereken sertifika ve imzalama adımlarını anlatır. Gerekçe için bkz. [ADR 0006](adr/0006-smart-app-control.md).

## 1. Sertifika seçimi (Aralık 2026 itibarıyla)

| Seçenek | Türkiye'den birey için | Not |
|---|---|---|
| **Azure Artifact Signing** | **Uygun değil** | Bireysel geliştirici kabulü yalnızca ABD ve Kanada ile sınırlı. Kuruluşlar için ABD, Kanada, AB ve Birleşik Krallık geçerli. |
| **Certum Open Source Code Signing** (SimplySign bulut) | Uygun | En ucuz seçenek (yaklaşık 69 € ve üzeri). **Şart:** proje açık kaynak lisanslı ve kodu herkese açık olmalı. |
| **Certum Standard Code Signing** (SimplySign bulut) | Uygun | Bireysel doğrulama yapılır. Fiyatı daha yüksektir. Kod gizli kalabilir. |
| **SSL.com IV Code Signing** + eSigner | Uygun | Bulut imzalama sunar, CI ile entegrasyonu kolaydır. Pahalıdır. |

Notlar:
- Şubat 2026'dan beri tek bir code signing sertifikası en fazla **459 gün** geçerli olabiliyor. Bu yüzden yıllık yenileme planlanmalı.
- 2023'ten beri özel anahtar donanımda (token veya HSM) ya da bulut HSM'de tutulmak zorunda. `.pfx` dosyası verilmez.
- Kendinden imzalı sertifika Smart App Control'ü **geçmez**.
- Fiyat ve şartlar değişebilir. Satın almadan önce satıcının sayfasından doğrulayın.

## 2. Bir kerelik kurulum (sertifika geldikten sonra)

1. **Windows SDK imzalama araçlarını kurun.** Yalnızca "Signing Tools for Desktop Apps" bileşeni yeterlidir.
   ```powershell
   winget install --id Microsoft.WindowsSDK.10.0.26100 -e
   ```
2. **Certum SimplySign Desktop'ı kurun ve oturum açın.** Oturum mobil uygulamadan gelen tek kullanımlık kodla açılır ve sertifikayı sanal kart olarak Windows sertifika deposuna bağlar.
3. **Sertifikanın parmak izini bulun:**
   ```powershell
   Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Format-List Subject, Thumbprint, NotAfter
   ```
4. **Parmak izini kalıcı ortam değişkeni yapın.** Parmak izi gizli bilgi değildir; özel anahtar sertifika sağlayıcısında kalır.
   ```powershell
   [Environment]::SetEnvironmentVariable('KALKAN_SIGN_THUMBPRINT', '<parmak izi>', 'User')
   ```

## 3. Günlük kullanım

`KALKAN_SIGN_THUMBPRINT` tanımlıysa her `dotnet build` ve `dotnet test`, Kalkan'ın kendi DLL ve EXE dosyalarını otomatik imzalar (`Directory.Build.targets`):

- İmzalama, dosyalar `obj\` klasöründeyken, `bin\` klasörüne kopyalanmadan önce yapılır. Böylece testler ve CLI hep imzalı kopyayı kullanır.
- Değişmeyen dosya yeniden imzalanmaz.
- Zaman damgası varsayılan olarak `http://time.certum.pl` adresinden alınır (`KALKAN_TIMESTAMP_URL` ile değiştirilebilir). Damgalı imza, sertifikanın süresi dolsa da geçerli kalır.
- SimplySign oturumu kapalıysa signtool hata verir. Bu durumda oturumu açıp derlemeyi tekrarlayın.

| Ortam değişkeni | Anlamı |
|---|---|
| `KALKAN_SIGN_THUMBPRINT` | İmza sertifikasının SHA-1 parmak izi. Boşsa imzalama hiç çalışmaz. |
| `KALKAN_TIMESTAMP_URL` | RFC 3161 zaman damgası sunucusu. |
| `KALKAN_SIGNTOOL` | signtool.exe yolu. Boşsa Windows SDK klasöründe aranır. |

Doğrulama:
```powershell
Get-AuthenticodeSignature .\src\Kalkan.Cli\bin\Debug\net10.0\Kalkan.Core.dll | Format-List Status, SignerCertificate
```
`Status` değeri `Valid` olmalıdır.

## 4. Güvenlik notları

- Kalkan'ın imzası yalnızca **Kalkan'ın kendi derlediği** dosyalara atılır. NuGet paketleri yayıncılarının imzasıyla gelir; yeniden imzalanmaz.
- Sertifika ileride CI'a taşınırsa (sürüm imzalama; paketleme 8. Aşamada hazır, ADR 0013 — CI'da imzalama henüz yapılmaz) kimlik bilgileri yalnızca GitHub **Environment secret** olarak, korumalı dalda ve onaylı iş akışında kullanılır. Pull request'ler gizli bilgilere erişemez.
- CI'daki "İmzalama tesisatı testi" işi, geçici ve kendinden imzalı bir sertifikayla yalnızca hangi dosyaların imzalandığını sınar. O imza Smart App Control için geçerli değildir.
