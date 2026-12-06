# Kalkan Güvenlik Merkezi v0.4.0

**Tarih:** 6 Aralık 2026  
**Platform:** Windows 10/11 (x64) — .NET 10 Runtime

## Öne Çıkan Yenilikler

* **Yeni Güvenlik Modülleri (UI):** Güvenlik Duvarı (Firewall), Etkin Fidye Yazılımı Koruması (Ransomware), Ebeveyn Denetimi (ParentalControl), Parola Kasası (PasswordVault), Gizlilik Kalkanı (PrivacyShield) ve VPN Merkezi (VpnCenter) ekranları, servis katmanları ve birim testleri eklendi.
* **Sistem Düzeyinde Standart Kurulum:** Kurulum yolu kurcalama koruması ve arka plan servisi güvenliği için C:\Program Files\Kalkan olarak standartlaştırıldı.
* **Tam Otomatik Inno Setup Kurulum Paketi (Build-Setup.ps1):** Tek tıkla çalışan Kalkan-v0.4.0-Setup-x64.exe kurulum sihirbazı eklendi:
  * Güncelleme sırasında çalışan mevcut Kalkan servisini ve süreçlerini güvenli biçimde durdurur.
  * kalkan-ui.exe, kalkan-service.exe ve kalkan.exe (CLI) bileşenlerini tek pakette kurar.
  * Başlat Menüsü ve Masaüstü kısayollarını kalkan simgesiyle oluşturur.
  * İsteğe bağlı olarak Windows açılışında sistem tepsisinde başlatmayı (--enable-autostart) ve Dosya Gezgini sağ tık menüsüne **"Kalkan ile tara"** (--register-shell) seçeneğini ekler.

## Servis ve Gerçek Zamanlı Koruma

* **Otomatik Windows Servisi:** Kalkan servisi kurulum sırasında Automatic başlangıç türüyle kaydedilir ve doğrudan başlatılır.
* **Otomatik Çökme Kurtarma:** Servis beklenmedik şekilde sonlanırsa Windows tarafından sırasıyla **5 sn**, **15 sn** ve **60 sn** gecikmeyle otomatik yeniden başlatılacak şekilde yapılandırıldı (sc failure / ailureflag 1).
* **Gerçek Zamanlı Koruma Doğrulaması:** Arka plan dosya izleme ve tehdit algılama akışı standart EICAR test dosyasıyla doğrulandı.

## Arayüz ve Kaldırma Düzeltmeleri

* MainWindow.xaml içindeki DynamicResource ve sol navigasyon menüsü stil sorunları giderildi.
* Denetim Masası (**Programlar ve Özellikler**) üzerinden kaldırma akışı yenilendi; kaldırma sırasında otomatik başlangıç, sağ tık menüsü, çalışan süreçler ve Kalkan servisi eksiksiz temizlenir.

## Test ve Kalite

* **Birim Testleri:** 335/335 test başarılı (3 isteğe bağlı entegrasyon testi ortam değişkeni tanımlı olmadığı için atlandı).

## Kurulum Dosyaları ve Doğrulama (SHA-256)

| Dosya | SHA-256 |
| :--- | :--- |
| Kalkan-v0.4.0-Setup-x64.exe | $setupHash |
| Kalkan-v0.4.0-win-x64.zip | $zipHash |