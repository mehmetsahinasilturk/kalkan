# ADR 0001: Platform olarak .NET 10 LTS, arayüz için WPF

**Durum:** Kabul edildi (1. Aşama)

## Bağlam
Başlangıçta önerilen .NET 8'in desteği 10 Kasım 2026'da bitti. Bir güvenlik ürünü, güvenlik yaması almayan bir çalışma zamanında çalışamaz.

## Karar
- **.NET 10 LTS** (desteği Kasım 2028'e kadar). `global.json` 10.0.100'ü sabitler ve `latestFeature` ile ileri sürümlere izin verir.
- Microsoft.Extensions paketleri **10.0.x**, System.CommandLine **2.0.x** sürümünde tutulur. 11.x/3.x sürümleri .NET 11'e (STS) yöneliktir.
- Arayüz (6. Aşama): **WPF + WPF-UI** (Fluent görünüm). WinUI 3'ün paketleme, tepsi ikonu ve tasarımcı desteğindeki zahmeti tek kişilik proje için fazla.

## Sonuçlar
- .NET 12 LTS (Kasım 2027) çıktığında bir yıllık geçiş penceresi olacak.
- Derleme kuralları sıkı: uyarılar hata sayılır ve `latest-recommended` analizör seti açık.
