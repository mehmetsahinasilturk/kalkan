# ADR 0004: YARA motoru olarak YARA-X

**Durum:** Önerildi (uygulama: 2. Aşama)

## Bağlam
Klasik `libyara` için bakımı süren bir .NET sarmalayıcısı neredeyse yok. VirusTotal'ın Rust ile yeniden yazdığı **YARA-X** 1.x sürümleri kararlı bir C API sunuyor.

## Karar
YARA-X'in C API'si (`yara_x_capi`) üzerine kendi ince P/Invoke sarmalayıcımız yazılacak (`Kalkan.Engines.Yara`).

## Gerekçe
- Bellek güvenli (Rust), klasik YARA'dan daha hızlı ve aktif olarak geliştiriliyor.
- Kendi sarmalayıcımız küçük kalır ve dış bağımlılık riski taşımaz.

## Kural setleri (3. Aşama)
- Kural setlerinin lisansları farklı. Örneğin signature-base DRL lisanslı, Elastic kuralları ELv2 ile geliyor. Kişisel kullanımda sorun yok.
- Önerilen kaynak **YARA Forge** paketleri: derlenmiş ve test edilmiş kural setleri.
- YARA-X ile uyumsuz kurallar derleme aşamasında elenip raporlanacak.
