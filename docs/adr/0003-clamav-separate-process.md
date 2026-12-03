# ADR 0003: ClamAV ayrı süreç olarak (clamd + TCP)

**Durum:** Kabul edildi (uygulama: 2. Aşama)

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
