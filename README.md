# Kalkan

Windows 11 için, **Windows Defender'ın yanında** ek bir katman olarak çalışan virüs tarayıcısı.
Kalkan, Defender'ı devre dışı bırakmaz ve onunla çakışmaz. Kendini Windows Güvenlik Merkezi'ne antivirüs olarak kaydetmez; böylece Defender her zaman etkin kalır.

> **Durum: 1. Aşama.** Proje iskeleti, tarama hattı, SHA-256 hash motoru, komut satırı tarayıcısı ve EICAR tespiti hazır.
> Bu sürüm dosyaları **taşımaz ve silmez, yalnızca raporlar**. Karantina 2. Aşamada gelecek.

---

## Gereksinimler

| | |
|---|---|
| İşletim sistemi | Windows 10/11 x64 |
| SDK | .NET 10 SDK (10.0.100 veya üstü; `global.json` sabitler) |
| İsteğe bağlı | Git |

```powershell
winget install Microsoft.DotNet.SDK.10
```

### ⚠️ Akıllı Uygulama Denetimi (Smart App Control)

Smart App Control açık bir bilgisayarda, yerel olarak derlenen **imzasız** `Kalkan.Core.dll` ve `Kalkan.Engines.dll` dosyaları çekirdek tarafından engellenir.
Hata şöyle görünür: `0x800711C7 – Uygulama Denetimi ilkesi bu dosyayı engelledi`.
Bu bir kod hatası değildir. Ayrıntılar için: [docs/adr/0006-smart-app-control.md](docs/adr/0006-smart-app-control.md).

Çözüm:
- **Sertifika varsa:** `KALKAN_SIGN_THUMBPRINT` tanımlanınca derleme Kalkan dosyalarını otomatik imzalar ([docs/signing.md](docs/signing.md)).
- **Sertifika yoksa:** derleme ve testler GitHub Actions'ta (`.github/workflows/ci.yml`) doğrulanır.

Durumu kontrol etmek için:

```powershell
(Get-MpComputerStatus).SmartAppControlState
```

## Derleme ve test

```powershell
dotnet build Kalkan.slnx
dotnet test Kalkan.slnx
```

Derleme kuralları sıkıdır: `TreatWarningsAsErrors` ve `AnalysisLevel=latest-recommended` açık. Uyarı veren kod derlenmez.

## Kullanım

```powershell
# Bir klasörü tara
dotnet run --project src/Kalkan.Cli -- scan "$env:USERPROFILE\Downloads"

# Tespit hattını Defender'a takılmadan dene: zararsız test dosyası üret, sonra tara
dotnet run --project src/Kalkan.Cli -- testfile $env:TEMP
dotnet run --project src/Kalkan.Cli -- scan "$env:TEMP\kalkan-test-signature.txt"

# Betikler için JSON çıktı
dotnet run --project src/Kalkan.Cli -- scan C:\Projeler --json > rapor.json

# Kendi hash listeni ekle
dotnet run --project src/Kalkan.Cli -- db import .\listem.txt
dotnet run --project src/Kalkan.Cli -- db info

# Bir dosyanın SHA-256'sı
dotnet run --project src/Kalkan.Cli -- hash .\supheli.exe
```

### `scan` seçenekleri

| Seçenek | Açıklama | Varsayılan |
|---|---|---|
| `--json` | Makine tarafından okunabilir çıktı | kapalı |
| `-t, --threads N` | Paralel taranan dosya sayısı (1-64) | çekirdek/2, 2 ile 8 arası |
| `--max-size MB` | Daha büyük dosyaları atla (0 = sınırsız) | 512 |
| `--hashdb DOSYA` | Ek hash listesi (tekrarlanabilir) | |
| `-x, --exclude YOL` | Klasör/dosya istisnası (tekrarlanabilir) | |
| `--exclude-ext UZANTI` | Uzantı istisnası, ör. `.iso` (tekrarlanabilir) | |
| `--follow-links` | Junction/sembolik bağlantılara gir (döngü korumalı) | kapalı |
| `-v, --verbose` | Tüm uyarıları göster, ayrıntılı günlük | kapalı |

### Çıkış kodları

| Kod | Anlamı |
|---|---|
| 0 | Temiz |
| 1 | Tehdit bulundu |
| 2 | Hata (geçersiz argüman, yol yok...) |
| 3 | Kullanıcı iptal etti (Ctrl+C), tehdit bulunmadı |

### Hash listesi biçimi

UTF-8 metin, satır başına bir kayıt. `#` ile başlayan satırlar yorumdur.

```text
# sha256[;TehditAdı[;Low|Medium|High|Critical]]
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855;Win.Trojan.Ornek
```

- Ad verilmezse `Kalkan.Hash.KnownMalware`, seviye verilmezse `High` kullanılır.
- Yerleşik imzalar (EICAR ve test imzası) kullanıcı listeleriyle ezilemez.

### Veri klasörleri

`%LOCALAPPDATA%\Kalkan` (`KALKAN_HOME` ortam değişkeniyle değiştirilebilir):

- `signatures\*.txt`: içe aktarılan hash listeleri
- `logs\kalkan-cli-YYYYMMDD.log`: günlükler. Günlük döner, 10 MB'ta bölünür, 14 dosya saklanır.

5. Aşamada (Windows Service) bu veriler ACL ile korunan `%ProgramData%\Kalkan` altına taşınacak.

---

## Mimari

```mermaid
flowchart TB
    subgraph User["Kullanıcı oturumu"]
        UI["Kalkan.UI (6. Aşama)"]
        CLI["Kalkan.Cli ✅"]
    end

    subgraph Svc["Kalkan.Service (5. Aşama, LocalSystem)"]
        RT["Gerçek zamanlı izleme"]
        SCH["Zamanlayıcı"]
        UPD["Kalkan.Updater (3. Aşama)"]
    end

    ORCH["ScanOrchestrator ✅"]

    subgraph Eng["Kalkan.Engines (IScanEngine)"]
        H["HashEngine ✅"]
        Y["YaraEngine (2. Aşama)"]
        C["ClamAvEngine (2. Aşama)"]
        HE["HeuristicEngine (4. Aşama)"]
    end

    UI <-->|"Named Pipe + ACL"| Svc
    CLI --> ORCH
    RT --> ORCH
    SCH --> ORCH
    ORCH --> H & Y & C & HE
    C <-->|"TCP 127.0.0.1"| CLAMD["clamd.exe (ayrı süreç, GPL)"]
```

### Projeler

| Proje | Sorumluluk | Durum |
|---|---|---|
| `Kalkan.Core` | Modeller, `IScanEngine`, dosya gezgini, hash, orkestratör | ✅ |
| `Kalkan.Engines` | Tarama motorları | ✅ Hash |
| `Kalkan.Cli` | Komut satırı (`kalkan.exe`) | ✅ |
| `Kalkan.Tests` | Birim ve entegrasyon testleri (xUnit v3 + Shouldly) | ✅ |
| `Kalkan.Storage` | SQLite: hash DB, karantina, geçmiş | 2. Aşama |
| `Kalkan.Updater` | İmza ve uygulama güncellemeleri | 3. Aşama |
| `Kalkan.Service` | Windows Service | 5. Aşama |
| `Kalkan.UI` | WPF arayüz | 6. Aşama |

Boş "yer tutucu" projeler bilerek oluşturulmadı. Her proje, kodu yazıldığı aşamada eklenecek.

### Tarama hattı

```
kök yollar
  └─ FileEnumerator            (istisnalar, junction koruması, OneDrive yer tutucularını atlama)
       └─ Channel<string>      (sınırlı kapasite = geri basınç)
            └─ N tüketici
                 ├─ dosyayı paylaşımlı aç (kullanıcıyı kilitleme)
                 ├─ boyut sınırı
                 ├─ SHA-256: bir kez hesaplanır, tüm motorlarla paylaşılır
                 ├─ motorlar: ucuzdan pahalıya (Hash → YARA → ClamAV → Sezgisel)
                 │    • kesin tespitte kalan motorlar atlanır
                 │    • motor başına zaman aşımı, istisna yalıtımı
                 └─ VerdictAggregator → Temiz / Şüpheli / Zararlı / Atlandı / Hata
```

Tasarım kararlarının gerekçeleri [docs/adr](docs/adr) klasöründe.

---

## Testler

- **Toplam 76 test**: birim testleri, orkestratör için sahte motorlu davranış testleri, gerçek dosyalarla entegrasyon testleri ve süreç içi CLI uçtan uca testleri.
- **Gerçek zararlı yazılım kullanılmaz.**
- **EICAR yalnızca bellekte:** EICAR dizgesi test kaynağında parçalı durur, çalışma anında birleştirilir ve diske yazılmadan taranır. Bu yüzden Defender test DLL'ini işaretlemez.
- **Disk üzerinde EICAR (isteğe bağlı):** Defender'da yalnızca bir klasöre istisna tanımlayıp ortam değişkenini ayarlarsan bu test de çalışır:

  ```powershell
  $env:KALKAN_EICAR_DIR = "C:\KalkanEicarTest"
  dotnet test Kalkan.slnx
  ```

  Değişken tanımlı değilse test "atlandı" olarak raporlanır. Defender istisnasını kullanıcı kendisi ekler; Kalkan güvenlik ayarlarına dokunmaz.
- **Zararsız test imzası:** `kalkan testfile` komutunun ürettiği dosyayı hiçbir antivirüs tanımaz, yalnızca Kalkan tanır. Disk üzerindeki tespit yolunu Defender'a takılmadan sınar.

---

## Bilinen sınırlamalar (1. Aşama)

**Yalnızca hash motoru var.** Tek bir bayt değişikliği eşleşmeyi bozar:
- Yeniden paketlenmiş zararlıları yakalayamaz.
- Sonunda boşluk olan EICAR varyantını yakalayamaz (bu durum bir testle belgelendi).
- ClamAV ve YARA 2. Aşamada gelecek.

**İşlem yapmaz.** Tespit edilen dosyalar taşınmaz veya silinmez; karantina 2. Aşamada.

**Hazır imza beslemesi yok.** İmza veritabanında yalnızca yerleşik test imzaları ve kullanıcının içe aktardığı listeler var. abuse.ch beslemeleri 3. Aşamada.

**Diğer eksikler:**
- Arşiv taraması yok (ZIP/RAR/7z içi). 2. Aşamada SharpCompress ile gelecek.
- Hash önbelleği yok: her tarama tüm dosyaları yeniden okur. SQLite önbelleği 2. Aşamada.
- Gerçek zamanlı koruma, arayüz ve zamanlayıcı yok (5. ve 6. Aşamalar).
- TOCTOU: dosya hash'lendikten sonra ve motorlar yeniden okumadan önce değişebilir. Gerçek zamanlı korumada değişiklik olayı dosyayı yeniden kuyruğa alacak.
- Veri klasörü kullanıcıya özel ve ACL korumasız (`%LOCALAPPDATA%`). 5. Aşamada `%ProgramData%` + ACL.

### Ticari ürünlere göre yapısal farklar (tüm aşamalar için)

- **Çekirdek sürücü yok.** Kullanıcı modunda dosya ve süreç olaylarına ancak olaydan sonra tepki verilebilir; minifilter sürücüsü gibi önceden engelleme yapılamaz. Minifilter için EV sertifikası, Microsoft attestation imzası ve altitude tahsisi gerekir.
- **Bulut telemetrisi, makine öğrenmesi modelleri ve analist ekibi yok.**
- **Kendini koruma sınırlı.** Yönetici yetkisine sahip bir zararlı Kalkan'ı durdurabilir.

---

## Yol haritası

1. ✅ İskelet, hash motoru, CLI, EICAR
2. ClamAV + YARA-X, karantina (AES-256-GCM + DPAPI), SQLite, arşiv taraması
3. Güncelleme sistemi (freshclam, YARA Forge, abuse.ch; doğrulama + rollback)
4. Sezgisel analiz ve Authenticode/katalog güven katmanı
5. Windows Service, gerçek zamanlı koruma, zamanlayıcı
6. WPF arayüz, tepsi, bildirimler, sağ tık menüsü
7. Fidye yazılımı davranış koruması, USB taraması, performans
8. Kurulum paketi, kod imzalama, kendi kendini güncelleme

## Lisans notu

Kalkan'ın kendi kodu için lisans henüz seçilmedi. ClamAV (GPLv2) 2. Aşamada **ayrı bir süreç** (`clamd`) olarak kullanılacak ve Kalkan ile yalnızca TCP üzerinden konuşacak. Bu sayede GPL'in Kalkan'ın lisansını belirlemesi engellenmiş olur (bkz. [ADR 0003](docs/adr/0003-clamav-separate-process.md)).
