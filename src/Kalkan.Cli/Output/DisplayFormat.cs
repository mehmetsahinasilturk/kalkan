using System.Globalization;
using Kalkan.Core.Detection;
using Kalkan.Storage.History;
using Kalkan.Storage.Quarantine;

namespace Kalkan.Cli.Output;

/// <summary>Kullanıcıya gösterilen değerlerin Türkçe biçimlendirmesi.</summary>
internal static class DisplayFormat
{
    /// <summary>Arayüz kültürü. Çoklu dil desteğinde (6. Aşama) ayarlardan gelecek.</summary>
    public static CultureInfo Culture { get; } = CultureInfo.GetCultureInfo("tr-TR");

    public static string Number(long value) => value.ToString("N0", Culture);

    public static string Bytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double size = bytes;
        int unit = 0;
        while (size >= 1024 && unit < units.Length - 1)
        {
            size /= 1024;
            unit++;
        }

        return unit == 0
            ? string.Create(Culture, $"{bytes} B")
            : string.Create(Culture, $"{size:0.0} {units[unit]}");
    }

    public static string Duration(TimeSpan duration)
        => duration.TotalHours >= 1
            ? duration.ToString(@"h\:mm\:ss", Culture)
            : duration.ToString(@"mm\:ss\.f", Culture);

    public static string Severity(Severity severity) => severity switch
    {
        Core.Detection.Severity.Low => "Düşük",
        Core.Detection.Severity.Medium => "Orta",
        Core.Detection.Severity.High => "Yüksek",
        Core.Detection.Severity.Critical => "Kritik",
        _ => "-",
    };

    public static string Verdict(Verdict verdict) => verdict switch
    {
        Core.Detection.Verdict.Clean => "Temiz",
        Core.Detection.Verdict.Suspicious => "Şüpheli",
        Core.Detection.Verdict.Malicious => "Zararlı",
        Core.Detection.Verdict.Skipped => "Atlandı",
        Core.Detection.Verdict.Error => "Hata",
        _ => verdict.ToString(),
    };

    public static string Action(ThreatOutcome outcome) => outcome.Action switch
    {
        ThreatAction.Quarantined => $"Karantinaya alındı (kimlik {outcome.Detail})",
        ThreatAction.QuarantineFailed => $"Karantinaya ALINAMADI: {outcome.Detail}",
        _ => outcome.Detail is null ? "Yalnızca raporlandı" : $"Yalnızca raporlandı ({outcome.Detail})",
    };

    public static string QuarantineStatus(QuarantineStatus status) => status switch
    {
        Storage.Quarantine.QuarantineStatus.Active => "Karantinada",
        Storage.Quarantine.QuarantineStatus.Restored => "Geri yüklendi",
        Storage.Quarantine.QuarantineStatus.Deleted => "Silindi",
        _ => status.ToString(),
    };

    public static string Trust(Core.Trust.FileTrust trust) => trust.Level switch
    {
        Core.Trust.TrustLevel.MicrosoftSigned => $"Microsoft imzalı ({trust.Publisher}{(trust.ViaCatalog ? ", katalog" : string.Empty)})",
        Core.Trust.TrustLevel.TrustedPublisher => $"Geçerli imza: {trust.Publisher ?? "bilinmeyen yayıncı"}{(trust.ViaCatalog ? " (katalog)" : string.Empty)}",
        Core.Trust.TrustLevel.InvalidSignature => $"GEÇERSİZ imza (dosya imzadan sonra değişmiş olabilir; {trust.Publisher})",
        Core.Trust.TrustLevel.NotSigned => "İmzasız",
        _ => "Değerlendirilmedi",
    };

    public static string Timestamp(DateTimeOffset value)
        => value.ToLocalTime().ToString("yyyy-MM-dd HH:mm", Culture);

    /// <summary>Uzun bir yolu ortasından kısaltır: "C:\Users\...\dosya.exe".</summary>
    public static string ShortenPath(string path, int maxLength)
    {
        if (path.Length <= maxLength || maxLength < 10)
        {
            return path.Length <= maxLength ? path : path[..Math.Max(0, maxLength)];
        }

        int keepEnd = (maxLength - 3) * 2 / 3;
        int keepStart = maxLength - 3 - keepEnd;
        return string.Concat(path.AsSpan(0, keepStart), "...", path.AsSpan(path.Length - keepEnd));
    }
}
