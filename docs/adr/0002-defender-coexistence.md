# ADR 0002: Defender ile birlikte yaşama

**Durum:** Kabul edildi

## Karar
1. Kalkan kendini **Windows Güvenlik Merkezi'ne (WSC) antivirüs olarak kaydetmez**. Kayıt olsaydı Defender pasif moda geçerdi. Üstelik WSC kaydı Microsoft MVI üyeliği gerektirir.
2. Kalkan Defender'ın ayarlarına, istisnalarına veya servislerine **hiçbir koşulda dokunmaz**.
3. **EICAR test stratejisi:**
   - Ürün kodunda EICAR metni yer almaz, yalnızca SHA-256 özeti bulunur.
   - Testlerde EICAR parçalardan çalışma anında birleştirilir ve bellekte taranır.
   - Disk üzerindeki EICAR testi isteğe bağlıdır (`KALKAN_EICAR_DIR`). Defender istisnasını kullanıcı kendisi ekler.
   - Defender'dan bağımsız uçtan uca test için Kalkan'a özgü **zararsız test imzası** kullanılır (`kalkan testfile`).

## Sonuçlar
- Kalkan her zaman "ikinci görüş" katmanıdır. Asıl gerçek zamanlı engelleme Defender'da kalır.
- 7. Aşamada fidye yazılımına karşı Defender'ın "Denetimli Klasör Erişimi" özelliği önerilecek.
