# Kalkan Security — Mimari Karar Kayıtları

## DEC-001: Ham `.patch` Yerine Temiz Düzenleme + Statik Regresyon Testi (FAZ 1)
- **Karar:** `Kalkan-P0-1-Defender-Exclusion.patch` dosyası `git apply --check` hatası (`ExitCode: 1`, karışık LF/CRLF satır sonları) verdiği için zorlanmadı; masaüstündeki `Kalkan_Audit` klasörüne arşivlendi ve 3 kurulum dosyası satır sonları korunarak temizlendi.
- **Alternatif (Reddedildi):** `git apply --ignore-whitespace` ile zorlamak; regresyon testi ve satır sonu bütünlüğü sağlamadığı için reddedildi.
- **Geri Dönüş Etkisi:** Yok; yalnızca yasaklı `Add-MpPreference` satırı kaldırıldı.

## DEC-002: Çift Kurulum Hattı Birleştirmesinin Ayrı İş Paketi Olarak Tutulması (FAZ 1)
- **Karar:** `Build-Setup.ps1` (`AppId 8D6B4F3A-...`, `\ui`+`\service`, `--self-contained false`) ile `build\installer\KalkanSetup.iss` (`AppId 9B4E7F2A-...`, düz klasör, `--self-contained true`) arasındaki farklar FAZ 1'de belgelendi; mevcut kurulu makinelerde yükseltme yolunu kırmamak için birleştirme işlemi FAZ 16'ya ayrıldı.