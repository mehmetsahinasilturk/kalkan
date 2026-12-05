using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kalkan.Runtime;

/// <summary>Gerçek zamanlı koruma ayarları.</summary>
internal sealed record RealtimeSettings
{
    /// <summary>Gerçek zamanlı izleme açık mı.</summary>
    public bool Enabled { get; init; } = true;

    /// <summary>İzlenecek klasörler. Boşsa her kullanıcının İndirilenler ve Masaüstü klasörleri izlenir.</summary>
    public IReadOnlyList<string> WatchPaths { get; init; } = [];

    /// <summary>
    /// Kesin zararlı bulunan dosyalar otomatik karantinaya alınsın mı. Varsayılan kapalıdır:
    /// kullanıcı açıkça açmadıkça dosyalara dokunulmaz, yalnızca raporlanır.
    /// </summary>
    public bool AutoQuarantine { get; init; }

    /// <summary>Bu boyuttan büyük dosyalar gerçek zamanlı taranmaz (MB).</summary>
    public int MaxFileSizeMegabytes { get; init; } = 100;
}

/// <summary>Zamanlanmış tarama ayarları.</summary>
internal sealed record ScheduleSettings
{
    /// <summary>Zamanlanmış tarama açık mı.</summary>
    public bool Enabled { get; init; }

    /// <summary>Yerel saatle başlangıç saati (<c>SS:dd</c>).</summary>
    public string Time { get; init; } = "03:00";

    /// <summary>Çalışacağı günler; boşsa her gün.</summary>
    public IReadOnlyList<DayOfWeek> Days { get; init; } = [];

    /// <summary>Taranacak yollar; boşsa kullanıcı profilleri (<c>C:\Users</c>).</summary>
    public IReadOnlyList<string> Paths { get; init; } = [];
}

/// <summary>Otomatik güncelleme ayarları.</summary>
internal sealed record UpdateSettings
{
    /// <summary>Servis imza ve kuralları kendiliğinden güncellesin mi.</summary>
    public bool Enabled { get; init; } = true;

    /// <summary>Güncellemeler arası saat (1-168).</summary>
    public int IntervalHours { get; init; } = 24;

    /// <summary>Güncelleme sırasında web koruması listeleri de (HTTPS, yalnızca indirme) yenilensin mi.</summary>
    public bool WebLists { get; init; } = true;

    /// <summary>
    /// Doluysa liste güncellenince Chrome/Edge eklentisi bu klasöre yeniden yazılır (tam yol).
    /// Tarayıcı eklentiyi bir sonraki başlatmada veya "yenile" düğmesiyle yükler.
    /// </summary>
    public string? WebExtensionDirectory { get; init; }
}

/// <summary>Fidye yazılımı davranış izleme ayarları (yalnızca uyarır; süreç sonlandırmaz, dosya silmez).</summary>
internal sealed record RansomwareSettings
{
    /// <summary>Davranış izleme açık mı.</summary>
    public bool Enabled { get; init; } = true;

    /// <summary>İzlenecek klasörler. Boşsa her kullanıcının Belgeler, Resimler, Masaüstü ve İndirilenler klasörleri.</summary>
    public IReadOnlyList<string> WatchPaths { get; init; } = [];

    /// <summary>Pencere içinde bu puana ulaşılırsa uyarı verilir (şifrelenmiş sayılan her dosya 1 puan).</summary>
    public int Threshold { get; init; } = 25;

    /// <summary>Kayan pencerenin uzunluğu (saniye).</summary>
    public int WindowSeconds { get; init; } = 30;

    /// <summary>Aynı klasör için iki uyarı arasındaki en kısa süre (dakika).</summary>
    public int CooldownMinutes { get; init; } = 10;
}

/// <summary>Çıkarılabilir sürücü (USB) ayarları.</summary>
internal sealed record UsbSettings
{
    /// <summary>Takılan çıkarılabilir sürücü otomatik taransın mı.</summary>
    public bool ScanOnInsert { get; init; } = true;
}

/// <summary>Performans ayarları.</summary>
internal sealed record PerformanceSettings
{
    /// <summary>Değişmemiş ve önceden temiz bulunmuş dosyalar (aynı imza/kural sürümüyle) yeniden taranmasın.</summary>
    public bool UseScanCache { get; init; } = true;

    /// <summary>Zamanlanmış ve elle başlatılan taramalarda paralel işçi sayısı; 0 = otomatik.</summary>
    public int ScanThreads { get; init; }
}

/// <summary>Servisin kalıcı ayarları (<c>settings.json</c>).</summary>
internal sealed record KalkanSettings
{
    /// <summary>Ayar dosyasının şema sürümü.</summary>
    public int Version { get; init; } = 1;

    /// <summary>Gerçek zamanlı koruma.</summary>
    public RealtimeSettings Realtime { get; init; } = new();

    /// <summary>Zamanlanmış tarama.</summary>
    public ScheduleSettings Schedule { get; init; } = new();

    /// <summary>Güncellemeler.</summary>
    public UpdateSettings Updates { get; init; } = new();

    /// <summary>Fidye yazılımı davranış izleme.</summary>
    public RansomwareSettings Ransomware { get; init; } = new();

    /// <summary>Çıkarılabilir sürücüler.</summary>
    public UsbSettings Usb { get; init; } = new();

    /// <summary>Performans.</summary>
    public PerformanceSettings Performance { get; init; } = new();

    /// <summary>Hiç taranmayacak klasörler.</summary>
    public IReadOnlyList<string> ExcludePaths { get; init; } = [];

    /// <summary>Hiç taranmayacak uzantılar (<c>.iso</c> gibi).</summary>
    public IReadOnlyList<string> ExcludeExtensions { get; init; } = [];

    /// <summary>Zamanlanmış saati ayrıştırır.</summary>
    [JsonIgnore]
    public TimeOnly ScheduleTime => TimeOnly.ParseExact(Schedule.Time, "HH:mm", CultureInfo.InvariantCulture);

    /// <summary>Geçersiz alanların açıklamalarını döndürür; boşsa ayarlar geçerlidir.</summary>
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (!TimeOnly.TryParseExact(Schedule.Time, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
        {
            errors.Add($"Zamanlanmış tarama saati 'SS:dd' biçiminde olmalı: '{Schedule.Time}'.");
        }

        if (Updates.IntervalHours is < 1 or > 168)
        {
            errors.Add("Güncelleme aralığı 1 ile 168 saat arasında olmalı.");
        }

        if (!string.IsNullOrWhiteSpace(Updates.WebExtensionDirectory) && !Path.IsPathFullyQualified(Updates.WebExtensionDirectory))
        {
            errors.Add($"Eklenti klasörü tam (mutlak) yol olmalı: '{Updates.WebExtensionDirectory}'.");
        }

        if (Realtime.MaxFileSizeMegabytes is < 1 or > 4096)
        {
            errors.Add("Gerçek zamanlı en büyük dosya boyutu 1 ile 4096 MB arasında olmalı.");
        }

        if (Ransomware.Threshold is < 5 or > 1000)
        {
            errors.Add("Fidye yazılımı eşiği 5 ile 1000 arasında olmalı.");
        }

        if (Ransomware.WindowSeconds is < 5 or > 600)
        {
            errors.Add("Fidye yazılımı pencere süresi 5 ile 600 saniye arasında olmalı.");
        }

        if (Ransomware.CooldownMinutes is < 1 or > 1440)
        {
            errors.Add("Fidye yazılımı uyarı aralığı 1 ile 1440 dakika arasında olmalı.");
        }

        if (Performance.ScanThreads is < 0 or > 64)
        {
            errors.Add("Tarama iş parçacığı sayısı 0 (otomatik) ile 64 arasında olmalı.");
        }

        foreach (string path in Realtime.WatchPaths.Concat(Schedule.Paths).Concat(ExcludePaths).Concat(Ransomware.WatchPaths))
        {
            if (!Path.IsPathFullyQualified(path))
            {
                errors.Add($"Yol tam (mutlak) olmalı: '{path}'.");
            }
        }

        foreach (string extension in ExcludeExtensions)
        {
            if (!extension.StartsWith('.') || extension.Length < 2)
            {
                errors.Add($"Uzantı '.' ile başlamalı: '{extension}'.");
            }
        }

        return errors;
    }
}

/// <summary>Ayar dosyasını okur ve yazar.</summary>
internal static class SettingsStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>JSON metnini ayarlara çevirir.</summary>
    /// <exception cref="InvalidDataException">Metin ayrıştırılamıyor veya ayarlar geçersizse.</exception>
    public static KalkanSettings Parse(string json)
    {
        KalkanSettings? settings;
        try
        {
            settings = JsonSerializer.Deserialize<KalkanSettings>(json, Options);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Ayar dosyası okunamadı: " + ex.Message, ex);
        }

        if (settings is null)
        {
            throw new InvalidDataException("Ayar dosyası boş.");
        }

        IReadOnlyList<string> errors = settings.Validate();
        if (errors.Count > 0)
        {
            throw new InvalidDataException(string.Join(" ", errors));
        }

        return settings;
    }

    /// <summary>Ayarları JSON metnine çevirir.</summary>
    public static string Serialize(KalkanSettings settings) => JsonSerializer.Serialize(settings, Options);

    /// <summary>Dosyadan okur; dosya yoksa varsayılanları döndürür.</summary>
    /// <exception cref="InvalidDataException">Dosya bozuk veya geçersizse (sessizce varsayılana dönülmez).</exception>
    public static KalkanSettings Load(string path)
        => File.Exists(path) ? Parse(File.ReadAllText(path)) : new KalkanSettings();

    /// <summary>Ayarları atomik olarak (geçici dosya + taşıma) yazar.</summary>
    public static void Save(string path, KalkanSettings settings)
    {
        IReadOnlyList<string> errors = settings.Validate();
        if (errors.Count > 0)
        {
            throw new InvalidDataException(string.Join(" ", errors));
        }

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        string temp = path + ".tmp";
        File.WriteAllText(temp, Serialize(settings));
        File.Move(temp, path, overwrite: true);
    }
}
