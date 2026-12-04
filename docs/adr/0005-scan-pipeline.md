# ADR 0005: Tarama hattı ve hash motoru tasarımı

**Durum:** Kabul edildi (1. Aşama)

## Kararlar

### Dosya yalnızca bir kez hash'lenir
Orkestratör SHA-256'yı hesaplar ve `ScanTarget.Sha256` ile tüm motorlara verir. Motorlar içeriğe ihtiyaç duyarsa `OpenRead()` ile yeniden açar. Hash motoru dosyayı hiç okumaz.

### Motorlar ucuzdan pahalıya çalışır, kesin tespitte zincir durur
`EngineCost` sıralaması: Hash → (Sezgisel) → YARA/ClamAV. Kesin tespitten sonra pahalı motorlar atlanır (`StopOnFirstDetection`).

### Üretici/tüketici modeli, sınırlı kanal
Tek üretici (dosya gezgini) ve N tüketici kullanılır. Kanal kapasitesi `N × 16` ile sınırlı. Böylece 1 milyon dosyalık taramada yol listesi belleği doldurmaz. Temiz sonuçlar saklanmaz, yalnızca sayılır.

### Hata yalıtımı
- Motor istisnası yalnızca o motorun o dosyadaki sonucunu `Failed` yapar.
- Motor başına zaman aşımı uygulanır (varsayılan 60 sn).
- Başlatılamayan motor devre dışı kalır, diğerleri çalışır.
- Kilitli veya erişilemeyen dosyalar "Atlandı" olarak raporlanır, hata sayılmaz.

### Dosya gezinme
- Junction/sembolik bağlantı klasörleri varsayılan olarak izlenmez. Windows'taki uyumluluk junction'ları döngü yaratır.
- OneDrive "yalnızca çevrimiçi" dosyaları atlanır, çünkü okumak indirmeyi tetikler. Yerelde mevcut OneDrive dosyaları taranır.
- Dosyalar `FileShare.ReadWrite | Delete` ile açılır; tarayıcı kullanıcının çalışmasını kilitlemez.

### Hash veritabanı
- `Sha256Hash` 4×ulong'dan oluşan bir değer tipidir. Kayıt başına 32 bayt tutar (hex string ~150 bayt tutardı).
- 1. Aşamada `FrozenDictionary` kullanılıyor: kilitsiz paralel okuma, güncellemede atomik değiştirme.
- 2. Aşamada SQLite (`WITHOUT ROWID`) + bellekte Bloom filtresine geçilecek. `IHashDatabase` arayüzü sayesinde motor değişmeyecek.
- Yerleşik imzalar kullanıcı listeleriyle ezilemez (ilk eklenen kazanır).

## Sınırlamalar
- TOCTOU: hash ile motorun içeriği yeniden okuması arasında dosya değişebilir. Gerçek zamanlı korumada değişiklik olayı yeniden tarama tetikleyecek.

## 2. Aşama güncellemesi
- **Hash veritabanı:** Kalıcı imzalar SQLite'a taşındı (`hash_signatures`, 32 baytlık BLOB birincil anahtar, `WITHOUT ROWID`). Sorgu sırası: yerleşik (bellek) → SQLite → yalnızca o taramaya özel listeler (`CompositeHashDatabase`). Her iş parçacığı kendi bağlantısını ve hazırlanmış sorgusunu kullanır. Bloom filtresi henüz eklenmedi; 7. Aşamadaki performans ölçümünde yeniden değerlendirilecek.
- **Yeni sonuç türü `NotScanned`:** Motorun kapsamı dışındaki hedefler (boyut sınırı) "temiz" sayılmaz, hata da sayılmaz. Böylece rapor "bu dosya ClamAV ile tarandı" diye yanlış bilgi vermez.
- **Sıra:** Hash → (ClamAV, YARA). İkisi de "pahalı" sınıfındadır; kesin tespitten sonra kalanlar atlanır.
