# ADR 0004: YARA motoru olarak YARA-X

**Durum:** Uygulandı (2. Aşama, YARA-X 1.25.0)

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

## Uygulama notları (2. Aşama)
- **Kitaplık:** Resmi `yara-x-capi-v1.25.0-x86_64-pc-windows-msvc.zip`; `build/Get-NativeDeps.ps1` HTTPS ile indirir ve SHA-256 özetini doğrular. Depoda ikili dosya tutulmaz.
- **Sarmalayıcı:** `LibraryImport` + işlev işaretçisi geri çağrıları (`UnmanagedCallersOnly`). Geri çağrılarda istisna yerel koda sızmaz.
- **İş parçacıkları:** Derlenmiş kurallar paylaşılır; her tarama havuzdan kendi `YRX_SCANNER`'ını alır. Tarayıcılar kurallardan önce yok edilir.
- **Dayanıklılık:** Her kural dosyası ayrı ad alanında derlenir; hatalı dosya yalnızca kendisini düşürür ve raporlanır.
- **Güvenlik:** `include` yönergeleri kapalıdır (`YRX_DISABLE_INCLUDES`): kural dosyası diskteki başka dosyaları okuyamaz.
- **Zaman aşımı:** YARA-X içinde 30 sn; yerel çağrı iptal edilemediği için orkestratörün 60 sn sınırından kısadır.
- **Sonuç politikası:** `score` meta verisi < 70 olan kurallar puanlı şüphedir; diğerleri kesin tespittir. `severity` ve `threat_name` meta verileri desteklenir.
- **Yerleşik kural:** Yalnızca zararsız test kuralı (`$header at 0`). EICAR kuralı bilerek yerleşik değildir; testlerde çalışma anında onaltılık dizgeden üretilir.
