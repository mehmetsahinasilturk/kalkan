# ADR 0009: Sezgisel PE analizi ve Authenticode güven katmanı

**Durum:** Uygulandı (4. Aşama)

## Bağlam
İmza tabanlı motorlar (hash, ClamAV, YARA) yalnızca bilinen zararlıyı yakalar. Yeni veya paketlenmiş örnekler için yapısal ipuçlarına bakan bir sezgisel motor gerekir. Sezgisel yöntemler yanlış pozitif üretmeye yatkındır; temel kural "imzalı Microsoft dosyalarına karşı yanlış pozitif riskini en aza indir" olduğundan, sezgisel motorun yanına bir güven katmanı konur.

## Karar 1: Sezgisel motor yalnızca puan üretir
`HeuristicEngine` (maliyet: Medium) PE dosyalarını `System.Reflection.PortableExecutable` ile ayrıştırır (kodsuz, bellek güvenli, sınır denetimli). Hiçbir kural tek başına "zararlı" kararı vermez; her kural `Suspicious` puanı ekler ve `VerdictAggregator` toplamı 60 eşiğiyle karşılaştırır.

| Kural | Puan |
|---|---|
| Hem yazılabilir hem çalıştırılabilir bölüm | 25 |
| Yüksek entropili (≥ 7,2) kod bölümü (≥ 4 KB) | 20 |
| Bilinen paketleyici bölüm adı (UPX vb.) | 15 |
| Diskte boş, bellekte ≥ 64 KB çalıştırılabilir bölüm | 10 |
| Giriş noktası bölüm dışında / çalıştırılamaz bölümde | 25 / 20 |
| EXE'de içe aktarma tablosu yok / yalnızca LoadLibrary+GetProcAddress | 15 |
| Süreç boşaltma (hollowing) API dizisi | 35 |
| Süreç enjeksiyonu API dizisi | 30 |
| Klavye kancası + tuş durumu API'leri | 15 |
| Dosya adında U+202E | 35 |
| Çift uzantı (`fatura.pdf.exe`) | 30 |

Puanlar, meşru yazılımda sık görülen tekil işaretlerin (yalnızca UPX, yalnızca yüksek entropi, yalnızca hook API'leri) eşiği aşmayacağı şekilde seçildi. Birleşimler (paketlenmiş + W+X) eşiği aşar.

Bilerek **yapılmayanlar:** derleme zaman damgası kuralı (belirleyici derlemeler damgaya hash yazar); .NET derlemelerinde içe aktarma kuralları (yalnızca `mscoree.dll` içe aktarırlar). 32 MB üstü PE dosyaları belleğe alınmaz (`NotScanned`). PE olmayan dosyalar yalnızca 2 baytlık başlık için okunur.

## Karar 2: Güven katmanı yalnızca aday dosyalarda çalışır
`IFileTrustProvider` (Core) ve `AuthenticodeTrustProvider` (Engines, Windows) imza doğrulamasını yapar. Doğrulama pahalı olduğundan yalnızca motorların `Malicious` veya `Suspicious` dediği dosyalar için çağrılır; temiz dosyalar bu bedeli ödemez.

Doğrulama sırası: önce gömülü imza (`WinVerifyTrust`), yoksa katalog (SHA-256, sonra SHA-1; Windows sistem dosyalarının çoğu katalog imzalıdır). Ağdan iptal (revocation) denetimi **yapılmaz**: tarama çevrimdışı çalışmalı, dosya yolu veya hash'i üçüncü kişilere gitmemeli (gizlilik kuralı). Sonuç `TrustLevel`:

`Unknown` (dosya okunamadı) · `NotSigned` · `InvalidSignature` (bozulmuş/geçersiz) · `TrustedPublisher` (geçerli imza) · `MicrosoftSigned`.

Microsoft yayıncısı: imzalayan `O=Microsoft Corporation` **ve** zincir kökü adı "Microsoft Root" içeriyorsa. Yalnızca ad eşleşmesi yetmez; kendinden imzalı sahte "Microsoft Corporation" sertifikası bu sınıfa girmez.

## Karar 3: Karar düzeltme kuralları (`VerdictAggregator.ApplyTrust`)
| Motor kararı | Güven | Sonuç |
|---|---|---|
| Şüpheli | geçerli imza (herhangi bir yayıncı) | Temiz (gerekçe `Note` alanında) |
| Zararlı | Microsoft imzalı | Şüpheli (tespit adı korunur; otomatik işlem yapılmaz) |
| diğer tüm durumlar | | değişmez |

Gerekçe: imzalı yazılımda sezgisel işaretler (paketleyici, API'ler) olağandır. Ancak imza, bilinen-zararlı tespitini (hash/ClamAV/YARA) yalnızca Microsoft için düşürür; çünkü çalınmış sertifikayla imzalı zararlı yazılım gerçektir. Microsoft imzalı bir dosyada kesin tespit gelirse büyük olasılıkla yanlış pozitiftir, ama yine de kullanıcıya gösterilir.

CLI, Microsoft imzalı dosyaları `--quarantine` ile bile taşımaz; yalnızca raporlar.

## Doğrulama
- Sentetik PE'lerle (`TestPeBuilder`) her kural ayrı sınanır; gerçek zararlı yazılım yoktur.
- Gerçek `notepad`, `kernel32`, `ntdll`, `cmd` ve Kalkan'ın kendi derlemeleri eşiğin altında kalmalı.
- `TrustTests`: .NET çalışma zamanı ve `kernel32.dll` Microsoft imzalı; bayt değiştirilmiş kopya `InvalidSignature`; imzasız PE `NotSigned`.
- CI: `C:\Windows\System32` taranır (ClamAV hariç); sezgisel + güven katmanı sonrası sıfır tehdit beklenir.

## Sonuçlar ve sınırlar
- Sezgisel motor gerçek bir zararlı sınıflandırıcısı değildir; yalnızca "dikkat" işaretidir. Kötü niyetli ama imzalı yazılım (çalıntı sertifika) sezgisel alarmı bastırabilir.
- Katalog doğrulaması Windows'a özgüdür; başka platformda motor yüklenmez.
- Skor eşikleri gerçek dünya verisiyle ayarlanmadı; System32 testi tek yanlış pozitif ölçümüzdür.
