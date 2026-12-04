# ADR 0003: ClamAV ayrı süreç olarak (clamd + TCP)

**Durum:** Uygulandı (2. Aşama)

## Bağlam
ClamAV GPLv2 lisanslıdır. `libclamav` Kalkan'ın sürecine bağlanırsa (P/Invoke/link) Kalkan GPL türevi sayılır. Bu durumda dağıtım halinde kaynak kodun GPL ile açılması gerekir.

## Karar
`clamd.exe` ayrı bir süreç olarak çalışır. Kalkan onunla `127.0.0.1:3310` üzerinden ClamAV protokolüyle konuşur (`INSTREAM` / `SCAN`).

## Gerekçe
- **Lisans:** İki bağımsız program, ağ protokolüyle haberleşir. Kalkan'ın lisansı serbest kalır.
- **Kararlılık:** clamd çökse bile Kalkan çökmez. Orkestratör ClamAV motorunu devre dışı bırakır, diğer motorlar çalışmaya devam eder (`ScanOrchestrator.InitializeAsync`).
- **Bellek:** clamd imzaları tek seferde yükler (yaklaşık 1–1,5 GB). Bu bellek Kalkan'ın kendi sürecine eklenmez.

## Dikkat edilecekler
- freshclam saatte en fazla 1 kez çalışmalı; Cisco CDN sık sorguyu engeller.
- clamd yalnızca loopback'i dinlemeli (`TCPAddr 127.0.0.1`).
- ClamAV'ın yeni Windows zararlılarını yakalama oranı ticari ürünlerin altında. Tamamlayıcı katman olarak görülmeli.

## Uygulama notları (2. Aşama)
- **Gizlilik:** `ClamdOptions` yalnızca loopback adreslerini kabul eder (`127.0.0.1`, `::1`, `localhost`). INSTREAM dosya içeriğini sokete gönderdiği için uzak bir clamd adresi kodda ve CLI'da reddedilir.
- **INSTREAM, SCAN değil:** İçerik gönderilir, yol gönderilmez. Böylece clamd'nin hangi kullanıcıyla çalıştığı ve kullanıcının dosyasına erişim izni önemsizleşir.
- **Yanlış pozitif politikası:** `Heuristics.*` sonuçları kesin tespit değil, 40 puanlık şüphedir; tek başına eşiği (60) geçmez.
- **Boyut sınırı:** `StreamMaxLength` (100 MB) üstündeki dosyalar ClamAV ile taranmaz; sonuç "kapsam dışı" (`NotScanned`) olarak ayrı tutulur.
- **Arşivler:** clamd ZIP/RAR/7z vb. içini kendisi açar; Kalkan'da şu an arşiv içi taramanın tek yolu budur.
- **Test:** CI, resmi Windows paketini (SHA-256 sabitlenmiş) indirir ve clamd'yi yalnızca iki satırlık bir `.hdb` ile (EICAR + zararsız test dosyası) başlatır. Gerçek imza veritabanı ve gerçek zararlı yazılım kullanılmaz.
