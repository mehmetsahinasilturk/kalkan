# ADR 0007: Karantina kasası

**Durum:** Uygulandı (2. Aşama)

## Bağlam
Temel kural: hiçbir dosya kullanıcı onayı olmadan kalıcı olarak silinmez; tespit edilen dosyalar önce karantinaya alınır. Karantinanın kendisi de veri kaybına yol açmamalıdır.

## Kararlar

### İşlem sırası (veri kaybı olmaması için)
1. Özgün dosya yazmaya kapalı açılır (`FileShare.Read`), şifrelenerek geçici kasa dosyasına yazılır ve diske zorlanır (`Flush(true)`).
2. Okunan içeriğin SHA-256'sı tarama anındakiyle karşılaştırılır; farklıysa işlem iptal edilir (taranmamış içerik "zararlı" diye taşınmaz).
3. Kasa dosyası kalıcı adına taşınır ve SQLite dizinine yazılır.
4. Ancak sonra özgün dosya silinir. Silinemezse kasa kopyası ve kayıt geri alınır.

Herhangi bir adımda çökme olursa en kötü durumda dosya iki yerde bulunur; hiçbir durumda kaybolmaz.

### Şifreleme: AES-256-CTR, öğe başına rastgele anahtar
- Amaç gizlilik değil **etkisizleştirme**: dosya çalıştırılamaz, açılamaz, Defender tarafından tekrar tekrar tespit edilmez.
- CTR seçildi: sabit bellekle akış halinde çalışır. AES-GCM .NET'te tüm içeriği bellekte ister (512 MB'lık dosya için uygun değil).
- Bütünlük, geri yüklemede özgün SHA-256 ile doğrulanır; bozuk kasa dosyası kullanıcının konumuna yazılmaz.
- **Plandan sapma:** 2. Aşama planında "AES-256-GCM + DPAPI" yazıyordu. DPAPI (CurrentUser) anahtarı kullanıcıya bağlar; 5. Aşamada kasa SYSTEM hesabıyla çalışan servise taşınınca çözülemez hale gelirdi. Koruma bunun yerine 5. Aşamada `%ProgramData%\Kalkan` üzerindeki ACL ile sağlanacak.

### Korumalı yollar
- `%WINDIR%` altı otomatik karantinaya alınmaz (yalnızca açık `--force` isteğiyle; CLI'da tarama sırasında hiç alınmaz).
- Kalkan'ın kendi veri klasörü (veritabanı, kasa) hiçbir koşulda karantinaya alınmaz.
- Sembolik bağlantılar karantinaya alınmaz.
- Microsoft imzalı dosyaların korunması 4. Aşamadaki Authenticode güven katmanıyla eklenecek.

### Neler karantinaya alınır
Yalnızca `Zararlı` (kesin tespit). `Şüpheli` (puanlı sezgi) yalnızca raporlanır; yanlış pozitif riskini kullanıcının kararına bırakmak için.

### Geri yükleme ve kalıcı silme
- Her ikisi de açık onay ister: etkileşimli konsolda "evet", betiklerde `--yes`. Onay yoksa işlem yapılmaz.
- Geri yükleme hedefte dosya varsa üzerine yazmaz (`--overwrite` veya `--to` gerekir); zaman damgaları ve öznitelikler geri yüklenir.
- Silinen öğenin anahtarı veritabanında sıfırlanır; kasa dosyası bir şekilde kalsa bile çözülemez.
