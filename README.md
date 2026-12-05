# Kalkan

Windows 11 için, **Windows Defender'ın yanında** ek bir katman olarak çalışan virüs tarayıcısı.
Kalkan, Defender'ı devre dışı bırakmaz ve onunla çakışmaz. Kendini Windows Güvenlik Merkezi'ne antivirüs olarak kaydetmez; böylece Defender her zaman etkin kalır.

> **Durum: 8. Aşama (tamamlandı) + web koruması.** Chrome/Edge için web koruması ve reklam engelleme eklentisi (`kalkan web`) eklendi. Kurulum paketi, kurulum/kaldırma betikleri ve doğrulamalı kendini güncelleme (`self-update`) eklendi. Fidye yazılımı davranış uyarısı, USB taraması ve tarama önbelleği eklendi. WPF arayüz (`kalkan-ui`), sistem tepsisi, bildirimler ve sağ tık menüsü eklendi. Windows servisi (`kalkan-service`), gerçek zamanlı koruma, zamanlayıcı ve otomatik güncelleme hazır. Dört motor (SHA-256 hash, ClamAV, YARA-X, sezgisel PE analizi), Authenticode/katalog güven katmanı, şifreli karantina, SQLite veritabanı, tarama geçmişi ve imza/kural güncelleyicisi (YARA Forge, MalwareBazaar, ClamAV freshclam) hazır.
> Dosyalar yalnızca `--quarantine` istendiğinde taşınır; hiçbir dosya kullanıcı onayı olmadan kalıcı olarak silinmez.

---

## Gereksinimler

| | |
|---|---|
| İşletim sistemi | Windows 10/11 x64 |
| SDK | .NET 10 SDK (10.0.100 veya üstü; `global.json` sabitler) |
| YARA motoru | `yara_x_capi.dll` (YARA-X 1.25.0, aşağıdaki betikle indirilir) |
| ClamAV motoru (isteğe bağlı) | Çalışan bir `clamd` (127.0.0.1:3310) |
| İsteğe bağlı | Git |

```powershell
winget install Microsoft.DotNet.SDK.10
# YARA-X kitaplığını resmi sürümden indir (HTTPS + sabitlenmiş SHA-256 doğrulaması):
./build/Get-NativeDeps.ps1
# ClamAV'ı da indirmek için (yaklaşık 225 MB):
./build/Get-NativeDeps.ps1 -IncludeClamAV
```

`yara_x_capi.dll` yoksa veya `clamd` çalışmıyorsa ilgili motor devre dışı kalır, tarama diğer motorlarla sürer ve durum raporda belirtilir.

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

# İmza ve kuralları güncelle (yalnızca HTTPS, bütünlük doğrulamalı) ve durumu gör
dotnet run --project src/Kalkan.Cli -- update
dotnet run --project src/Kalkan.Cli -- update status
dotnet run --project src/Kalkan.Cli -- update rollback          # YARA Forge'u önceki sürüme döndür
dotnet run --project src/Kalkan.Cli -- update set-key           # abuse.ch Auth-Key (girdiden okunur, DPAPI ile saklanır)

# Zararlıları şifreli karantinaya taşı (şüpheliler yalnızca raporlanır)
dotnet run --project src/Kalkan.Cli -- scan "$env:USERPROFILE\Downloads" --quarantine

# Karantina: listele, geri yükle, kalıcı sil (son ikisi açık onay ister)
dotnet run --project src/Kalkan.Cli -- quarantine list
dotnet run --project src/Kalkan.Cli -- quarantine restore 1a2b3c4d
dotnet run --project src/Kalkan.Cli -- quarantine delete 1a2b3c4d

# Tarama geçmişi ve motor durumu
dotnet run --project src/Kalkan.Cli -- history
dotnet run --project src/Kalkan.Cli -- engines

# Betikler için JSON çıktı
dotnet run --project src/Kalkan.Cli -- scan C:\Projeler --json > rapor.json

# Kendi hash listeni kalıcı veritabanına ekle / çıkar
dotnet run --project src/Kalkan.Cli -- db import .\listem.txt
dotnet run --project src/Kalkan.Cli -- db info
dotnet run --project src/Kalkan.Cli -- db remove user:listem.txt

# Bir dosyanın SHA-256'sı
dotnet run --project src/Kalkan.Cli -- hash .\supheli.exe
```

Kendi YARA kurallarını `%LOCALAPPDATA%\Kalkan\rules\yara\*.yar` altına koyabilirsin. Her dosya ayrı ad alanında derlenir; hatalı bir dosya yalnızca kendisini düşürür. Kural meta verileri: `score` (0-100; 70 altı yalnızca şüphe puanı ekler), `severity` (low/medium/high/critical) ve `threat_name`.

### `scan` seçenekleri

| Seçenek | Açıklama | Varsayılan |
|---|---|---|
| `--json` | Makine tarafından okunabilir çıktı | kapalı |
| `-q, --quarantine` | Zararlıları karantinaya taşı. Şüpheliler, Microsoft imzalı dosyalar ve `C:\Windows` altı taşınmaz | kapalı |
| `--no-clamav`, `--no-yara`, `--no-heuristic` | İlgili motoru kullanma | |
| `--clamd ADRES` | clamd adresi; **yalnızca bu bilgisayar** (127.0.0.1, ::1, localhost) kabul edilir | `127.0.0.1:3310` veya `KALKAN_CLAMD` |
| `--rules DOSYA` | Yalnızca bu tarama için ek YARA kural dosyası (tekrarlanabilir) | |
| `-t, --threads N` | Paralel taranan dosya sayısı (1-64) | çekirdek/2, 2 ile 8 arası |
| `--max-size MB` | Daha büyük dosyaları atla (0 = sınırsız) | 512 |
| `--hashdb DOSYA` | Yalnızca bu tarama için ek hash listesi (tekrarlanabilir) | |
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

### Servis (gerçek zamanlı koruma)

```powershell
# Yönetici PowerShell ile:
kalkan service install      # kalkan-service.exe'yi (kalkan.exe'nin yanında) otomatik başlayan servis olarak kurar
kalkan service start
kalkan service status       # durum, izlenen klasörler, sayaçlar, sonraki tarama/güncelleme
kalkan service events -n 50 # son tehdit/tarama/güncelleme olayları
kalkan service pause --minutes 30   # süreli duraklat (en çok 1440); süre dolunca kendiliğinden sürer
kalkan service resume
kalkan service scan C:\Users\ben\Downloads
kalkan service update
kalkan service settings     # geçerli ayarlar (JSON)
kalkan service stop
kalkan service uninstall    # veri klasörü silinmez
```

Servis varsayılan olarak her kullanıcının İndirilenler ve Masaüstü klasörlerini izler. Ayarlar `%ProgramData%\Kalkan\settings.json` dosyasındadır (izlenen yollar, istisnalar, zamanlanmış tarama saati ve günleri, güncelleme aralığı). Otomatik karantina **varsayılan kapalıdır**: açılmadıkça tehditler yalnızca raporlanır. Durum ve olayları herkes okuyabilir; duraklatma, tarama, güncelleme ve ayar değişikliği yükseltilmiş yönetici ister.

Faz 7 ayarları (`settings.json`): `Ransomware` (`Enabled`, `WatchPaths`, `Threshold`=25, `WindowSeconds`=30, `CooldownMinutes`=10), `Usb` (`ScanOnInsert`), `Performance` (`UseScanCache`, `ScanThreads`). Fidye izleme varsayılan olarak her kullanıcının Belgeler, Resimler, Masaüstü ve İndirilenler klasörlerini izler. Detay: [ADR 0012](docs/adr/0012-behavior-usb-performance.md).

### Arayüz

```powershell
kalkan-ui                       # pencereyi açar (tepsi simgesiyle)
kalkan-ui --tray                # yalnızca tepsiye başlar
kalkan-ui --scan C:\yol\dosya   # tek seferlik tarama penceresi
kalkan-ui --register-shell      # Dosya/klasör sağ tık menüsü "Kalkan ile tara" (HKCU)
kalkan-ui --enable-autostart    # oturum açılışında tepside başlat (HKCU)
```

Sekmeler: Durum, Tara, Karantina, Ayarlar. Tarama yönetici gerektirmez; duraklatma, güncelleme ve ayar değişikliği servis üzerinden gider ve yönetici ister ("Yönetici olarak aç" düğmesi). Detay: [ADR 0011](docs/adr/0011-desktop-ui.md).

### Veri klasörleri

`%LOCALAPPDATA%\Kalkan` (`KALKAN_HOME` ortam değişkeniyle değiştirilebilir):

- `kalkan.db`: SQLite veritabanı (kalıcı hash imzaları, tarama geçmişi, karantina dizini)
- `quarantine\*.kq`: şifreli karantina dosyaları (AES-256-CTR; çalıştırılamaz, açılamaz)
- `rules\yara\*.yar`: kullanıcının kendi YARA kuralları (güncelleyici dokunmaz)
- `rules\yara-forge\`: güncelleyicinin yönettiği YARA Forge kuralları (önceki sürüm `yara-forge.previous`)
- `clamav\db\`: freshclam'in indirdiği ClamAV imzaları (clamd bu klasörle başlatılmalı)
- `secretsbusech.key`: DPAPI ile şifrelenmiş abuse.ch Auth-Key
- `logs\kalkan-cli-YYYYMMDD.log`: günlükler. Günlük döner, 10 MB'ta bölünür, 14 dosya saklanır.

CLI verisi kullanıcıya özeldir. Windows servisi verisini ACL ile korunan `%ProgramData%\Kalkan` altında tutar (yalnızca SYSTEM ve Yöneticiler; [ADR 0010](docs/adr/0010-windows-service.md)).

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
        UPD["Kalkan.Updater ✅ (3. Aşama)"]
    end

    ORCH["ScanOrchestrator ✅"]

    subgraph Eng["Kalkan.Engines (IScanEngine)"]
        H["HashEngine ✅"]
        Y["YaraEngine ✅ (YARA-X P/Invoke)"]
        C["ClamAvEngine ✅"]
        HE["HeuristicEngine ✅"]
    end

    subgraph Sto["Kalkan.Storage ✅"]
        DB[("kalkan.db (SQLite)")]
        Q["QuarantineVault (AES-256-CTR)"]
    end

    UI <-->|"Named Pipe + ACL"| Svc
    CLI --> ORCH
    CLI --> Q
    RT --> ORCH
    SCH --> ORCH
    ORCH --> H & Y & C & HE
    H --> DB
    Q --> DB
    C <-->|"TCP yalnızca 127.0.0.1"| CLAMD["clamd.exe (ayrı süreç, GPL)"]
```

### Projeler

| Proje | Sorumluluk | Durum |
|---|---|---|
| `Kalkan.Core` | Modeller, `IScanEngine`, dosya gezgini, hash, orkestratör | ✅ |
| `Kalkan.Engines` | Tarama motorları ve Authenticode güven sağlayıcısı | ✅ Hash, ClamAV, YARA, Sezgisel ([ADR 0009](docs/adr/0009-heuristics-and-trust.md)) |
| `Kalkan.Storage` | SQLite (hash imzaları, geçmiş, karantina dizini), şifreli karantina kasası | ✅ |
| `Kalkan.Cli` | Komut satırı (`kalkan.exe`) | ✅ |
| `Kalkan.Tests` | Birim ve entegrasyon testleri (xUnit v3 + Shouldly) | ✅ |
| `Kalkan.Updater` | İmza/kural güncellemeleri: YARA Forge, MalwareBazaar, freshclam ([ADR 0008](docs/adr/0008-updater.md)) | ✅ |
| `Kalkan.Runtime` | CLI ve servisin ortak kodu: yollar, motor kurulumu, ayarlar, IPC sözleşmesi | ✅ |
| `Kalkan.Service` | Windows servisi: gerçek zamanlı izleme, zamanlayıcı, otomatik güncelleme, boru sunucusu ([ADR 0010](docs/adr/0010-windows-service.md)) | ✅ |
| `Kalkan.UI` | WPF arayüz (`kalkan-ui.exe`): durum, tarama, karantina, ayarlar, tepsi, bildirim, sağ tık menüsü ([ADR 0011](docs/adr/0011-desktop-ui.md)) | ✅ |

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
                 ├─ motorlar: ucuzdan pahalıya (Hash → Sezgisel → ClamAV / YARA)
                 │    • kesin tespitte kalan motorlar atlanır
                 │    • motor başına zaman aşımı, istisna yalıtımı
                 │    • kapsam dışı (ör. sınırı aşan boyut) "taranmadı" olarak ayrı tutulur
                 └─ VerdictAggregator → Temiz / Şüpheli / Zararlı / Atlandı / Hata
            └─ güven katmanı (yalnızca aday dosyalar): geçerli imzalı şüpheli → Temiz; Microsoft imzalı zararlı → Şüpheli
       └─ (--quarantine) yalnızca Zararlı → QuarantineVault → tarama geçmişi (SQLite)
```

Tasarım kararlarının gerekçeleri [docs/adr](docs/adr) klasöründe.

---

## Testler

- **Birim testleri, sahte motorlu orkestratör testleri, gerçek dosyalarla entegrasyon testleri ve süreç içi CLI uçtan uca testleri.**
- **Gerçek zararlı yazılım kullanılmaz.**
- **ClamAV:** protokol, parçalama, zaman aşımı ve hata yolları sahte bir clamd sunucusuyla sınanır. Gerçek clamd testleri `KALKAN_CLAMD` tanımlıysa çalışır. CI, resmi ClamAV paketini yalnızca iki test imzası (EICAR ve zararsız test dosyası) içeren bir veritabanıyla başlatır; gerçek imza veritabanı indirilmez.
- **YARA:** `yara_x_capi.dll` yoksa yerelde atlanır; CI'da `KALKAN_REQUIRE_NATIVE=1` ile zorunludur. EICAR kuralı çalışma anında onaltılık dizge olarak üretilir.
- **Karantina:** NIST AES-CTR test vektörü; kilitli, silinemeyen, taramadan sonra değişmiş ve bozulmuş kasa dosyası gibi hata yollarında dosyanın kaybolmadığı ayrı ayrı sınanır.
- **EICAR yalnızca bellekte:** EICAR dizgesi test kaynağında parçalı durur, çalışma anında birleştirilir ve diske yazılmadan taranır. Bu yüzden Defender test DLL'ini işaretlemez.
- **Disk üzerinde EICAR (isteğe bağlı):** Defender'da yalnızca bir klasöre istisna tanımlayıp ortam değişkenini ayarlarsan bu test de çalışır:

  ```powershell
  $env:KALKAN_EICAR_DIR = "C:\KalkanEicarTest"
  dotnet test Kalkan.slnx
  ```

  Değişken tanımlı değilse test "atlandı" olarak raporlanır. Defender istisnasını kullanıcı kendisi ekler; Kalkan güvenlik ayarlarına dokunmaz.
- **Zararsız test imzası:** `kalkan testfile` komutunun ürettiği dosyayı hiçbir antivirüs tanımaz, yalnızca Kalkan tanır. Disk üzerindeki tespit yolunu Defender'a takılmadan sınar.

---

## Bilinen sınırlamalar (8. Aşama)

**Güncellemeler.** Servis kuruluysa otomatik güncellenir (varsayılan 24 saat); servis yoksa `kalkan update` elle çalıştırılır.

**MalwareBazaar için Auth-Key gerekir.** abuse.ch'nin ücretsiz anahtarı (https://auth.abuse.ch) olmadan bu kaynak atlanır. CSV biçimi gerçek bir anahtarla henüz doğrulanmadı (ayrıştırıcı başlıktan sütun bulur; bkz. ADR 0008).

**ClamAV ayrıca kurulmalı.** Kalkan `clamd`'yi kendisi başlatmaz; freshclam'in indirdiği veritabanıyla (`clamav\db`) clamd'yi kullanıcı başlatır. Servis de başlatmaz.

**Karantina şifrelemesi gizlilik için değil.** AES anahtarı veritabanında durur; amaç dosyayı çalıştırılamaz ve tanınamaz hale getirmek. Servis kasası ACL korumalı `%ProgramData%\Kalkan` altındadır; CLI kasası kullanıcı klasöründedir.

**Paket ve kendini güncelleme (ADR 0013).** Paket: `./build/New-Package.ps1` (`dist\` altına zip, `SHA256SUMS.txt` ve `kalkan-update.json`). Kurulum: zip'i açıp yönetici PowerShell'de `./Install-Kalkan.ps1`; kaldırma: `Uninstall-Kalkan.ps1` (veriyi silmek için `-RemoveData`). `kalkan self-update [--download] [--manifest-url <https>]` yeni sürümü bulur, indirir ve doğrular ama **kurmaz**; kurulum komutunu size verir. Varsayılan manifest adresi özel depoda 404 döner; adresi `KALKAN_SELFUPDATE_URL` ile verin. Kurucu MSI değil PowerShell betiğidir, paket ~78 MB'tır, imza kendi sertifikanızı gerektirir.

**Web koruması ve reklam engelleme (ADR 0014).** `kalkan web update` zararlı/kimlik avı/reklam listelerini indirir (HTTPS), `kalkan web extension` Chrome/Edge eklentisini üretir (`%LOCALAPPDATA%\Kalkan\web\extension`). Eklentiyi `chrome://extensions` (Edge: `edge://extensions`) → Geliştirici modu → Paketlenmemiş öğe yükle ile bir kez yükleyin. Sistem proxy'si, DNS, hosts dosyası veya tarayıcı politikası değiştirilmez. `kalkan web check <url>` bir adresi denetler. Sınırlar: yalnızca Chrome/Edge, alan adı tabanlı (içerik taraması yok), liste yenileme elle (güncelle → eklentiyi yeniden üret → tarayıcıda yeniden yükle), aynı alan adından gelen reklamlar (ör. YouTube) engellenmez.

**Diğer eksikler:**
- Arşiv taraması yalnızca ClamAV'da var: clamd ZIP/RAR/7z içini kendisi açar. Hash ve YARA arşiv içini görmez.
- Tarama önbelleği yalnızca yol + boyut + son yazma zamanına güvenir (ADR 0012); `Performance.UseScanCache=false` ile kapatılır.
- Fidye izleme yalnızca **uyarır**: hangi sürecin yazdığını bilmez, süreç sonlandırmaz, dosyaya dokunmaz. Gerçek fidye örnekleriyle ayarlanmadı.
- USB taraması yoklamayla yapılır (5 sn) ve yalnızca `Removable` sürücüleri kapsar; harici USB diskler Windows'ta `Fixed` görünür.
- Sezgisel motor yalnızca PE dosyalarına bakar ve puanları gerçek dünya verisiyle ayarlanmadı; yanlış pozitif ölçümü şimdilik `C:\Windows\System32` taramasıdır. Çalıntı sertifikayla imzalı zararlı, sezgisel alarmı bastırabilir.
- İmza doğrulaması çevrimdışıdır (iptal denetimi yok); bu bilinçli bir gizlilik tercihidir.
- `yara_x_capi.dll` üçüncü taraf ve imzasız; Smart App Control açık makinede engellenebilir.
- Arayüzde yönetici olmadan duraklatma/güncelleme yok; sağ tık menüsü Windows 11'de "Diğer seçenekleri göster" altındadır. Gerçek zamanlı koruma olaydan sonra tepki verir; önceden engelleme yapılamaz.
- Otomatik karantina varsayılan kapalıdır (`AutoQuarantine`); kapalıyken servis yalnızca raporlar.
- TOCTOU: dosya hash'lendikten sonra ve motorlar yeniden okumadan önce değişebilir. Gerçek zamanlı korumada değişiklik olayı dosyayı yeniden kuyruğa alır.

### Ticari ürünlere göre yapısal farklar (tüm aşamalar için)

- **Çekirdek sürücü yok.** Kullanıcı modunda dosya ve süreç olaylarına ancak olaydan sonra tepki verilebilir; minifilter sürücüsü gibi önceden engelleme yapılamaz. Minifilter için EV sertifikası, Microsoft attestation imzası ve altitude tahsisi gerekir.
- **Bulut telemetrisi, makine öğrenmesi modelleri ve analist ekibi yok.**
- **Kendini koruma sınırlı.** Yönetici yetkisine sahip bir zararlı Kalkan'ı durdurabilir.

---

## Yol haritası

1. ✅ İskelet, hash motoru, CLI, EICAR
2. ✅ ClamAV + YARA-X, şifreli karantina, SQLite, tarama geçmişi
3. ✅ Güncelleme sistemi (freshclam, YARA Forge, abuse.ch; doğrulama + rollback)
4. ✅ Sezgisel analiz ve Authenticode/katalog güven katmanı
5. ✅ Windows Service, gerçek zamanlı koruma, zamanlayıcı
6. ✅ WPF arayüz, tepsi, bildirimler, sağ tık menüsü
7. ✅ Fidye yazılımı davranış uyarısı, USB taraması, performans (tarama önbelleği)
8. ✅ Kurulum paketi, kod imzalama düzeni, doğrulamalı kendini güncelleme

## Lisans notu

Kalkan'ın kendi kodu için lisans henüz seçilmedi. ClamAV (GPLv2) **ayrı bir süreç** (`clamd`) olarak kullanılır ve Kalkan ile yalnızca TCP üzerinden konuşur; bu sayede GPL Kalkan'ın lisansını belirlemez (bkz. [ADR 0003](docs/adr/0003-clamav-separate-process.md)). Üçüncü taraf bileşenler: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
