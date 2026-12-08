# Kalkan Security — Tehdit Modeli (Temel)

## Korunan Varlıklar
1. Kullanıcı belgeleri ve sistem dosyaları (veri kaybı / yanlış pozitif karantina riski).
2. Karantina kasası (`%ProgramData%\Kalkan\quarantine`) ve anahtarları.
3. Kalkan servisi (`LocalSystem`), `settings.json` ve Named Pipe (`kalkan-service`).
4. İmza/kural ve yazılım güncelleme zinciri (YARA Forge, MalwareBazaar, ClamAV, SelfUpdater).
5. Windows Defender ve işletim sistemi güvenlik politikalarının bütünlüğü.

## Güven Sınırları
- **Standart Kullanıcı ↔ Kalkan.Service (LocalSystem):** Named Pipe ACL + istemci kimliğine bürünme.
- **Kalkan.UI ↔ Disk/Ağ:** Kullanıcı oturumu yetkisi; yönetici işleri ayrıcalık sınırını aşmamalı.
- **Dış Ağ ↔ Kalkan.Updater:** Yalnızca HTTPS + kriptografik doğrulama (FAZ 8'de asimetrik imza eklenecek).

## FAZ 1 Tehdit Değerlendirmesi (Defender Non-Interference)
- **Tehdit:** Kurulum sırasında `C:\ProgramData\Kalkan\rules` için otomatik Defender istisnası eklenmesi hem Güvenlik Anayasası 3.1'i ihlal eder hem de istisna altındaki yola yazabilen ayrıcalıklı bir saldırgan için Defender kör noktası oluşturur.
- **Önlem:** Tüm kurulum betiklerinden `Add-MpPreference` kaldırıldı; `DefenderNonInterferenceTests` ile regresyon engellendi; kullanıcının mevcut istisnalarına dokunulmadı (`Remove-MpPreference` eklenmedi).