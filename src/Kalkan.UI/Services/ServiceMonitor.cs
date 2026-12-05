using Kalkan.Runtime.Ipc;

namespace Kalkan.UI.Services;

/// <summary>Servisin tek bir yoklamadaki görünümü.</summary>
/// <param name="Available">Servise ulaşıldı mı.</param>
/// <param name="Status">Servis durumu (ulaşılamadıysa <c>null</c>).</param>
/// <param name="Events">Son olaylar (en yeni sonda).</param>
/// <param name="NewThreats">Bu yoklamada ilk kez görülen tehdit/şüpheli olayları (bildirim için).</param>
/// <param name="Error">Servise ulaşılamadıysa nedeni.</param>
internal sealed record ServiceSnapshot(
    bool Available,
    ServiceStatus? Status,
    IReadOnlyList<ProtectionEvent> Events,
    IReadOnlyList<ProtectionEvent> NewThreats,
    string? Error);

/// <summary>
/// Servisi düzenli aralıkla yoklar ve yeni tehdit olaylarını ayıklar.
/// İlk yoklamada mevcut olaylar "görülmüş" sayılır; uygulama açılınca eski olaylar için bildirim yağmaz.
/// </summary>
internal sealed class ServiceMonitor(IServiceGateway gateway)
{
    private const int EventCount = 50;
    private readonly HashSet<string> _seen = [];
    private bool _first = true;

    /// <summary>Durum ve olayları bir kez okur.</summary>
    public async Task<ServiceSnapshot> PollAsync(CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse status = await gateway.SendAsync(new IpcRequest { Command = IpcCommands.Status }, cancellationToken);
            IpcResponse events = await gateway.SendAsync(new IpcRequest { Command = IpcCommands.Events, Count = EventCount }, cancellationToken);
            if (!status.Ok || status.Status is null)
            {
                return Unavailable(status.Error ?? "Servis durumu okunamadı.");
            }

            IReadOnlyList<ProtectionEvent> list = events.Ok ? events.Events ?? [] : [];
            return new ServiceSnapshot(true, status.Status, list, TakeNewThreats(list), null);
        }
        catch (ServiceUnavailableException ex)
        {
            return Unavailable(ex.Message);
        }
    }

    private static ServiceSnapshot Unavailable(string error) => new(false, null, [], [], error);

    private List<ProtectionEvent> TakeNewThreats(IReadOnlyList<ProtectionEvent> events)
    {
        var fresh = new List<ProtectionEvent>();
        var current = new HashSet<string>();
        foreach (ProtectionEvent e in events)
        {
            string key = $"{e.Time.UtcTicks}|{e.Kind}|{e.Path}|{e.Threat}";
            current.Add(key);
            if (e.Kind is "threat" or "suspicious" or "ransomware" && !_first && _seen.Add(key))
            {
                fresh.Add(e);
            }
        }

        // Yalnızca hâlâ listede olan anahtarlar tutulur; küme sınırsız büyümez.
        _seen.IntersectWith(current);
        _seen.UnionWith(current);
        _first = false;
        return fresh;
    }
}

/// <summary>Bir olayı kullanıcıya gösterilecek metne çevirir.</summary>
internal static class EventText
{
    /// <summary>Bildirim başlığı ve gövdesi.</summary>
    public static (string Title, string Message) ForNotification(ProtectionEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        string file = string.IsNullOrEmpty(e.Path) ? "(bilinmeyen dosya)" : Path.GetFileName(e.Path);
        string threat = e.Threat ?? "bilinmeyen tehdit";
        return (e.Kind, e.Action) switch
        {
            ("threat", "quarantined") => ("Tehdit karantinaya alındı", $"{file}: {threat}"),
            ("threat", "quarantine-failed") => ("Tehdit bulundu, karantinaya alınamadı", $"{file}: {threat}"),
            ("threat", _) => ("Tehdit bulundu", $"{file}: {threat}. Dosyaya dokunulmadı; Kalkan'dan inceleyin."),
            ("ransomware", _) => ("Fidye yazılımı davranışı şüphesi", $"{e.Detail} Hiçbir dosyaya dokunulmadı; son değişen dosyaları ve çalışan programları kontrol edin."),
            ("suspicious", _) => ("Şüpheli dosya", $"{file}: {threat}. Yalnızca raporlandı."),
            _ => ("Kalkan", e.Detail ?? file),
        };
    }

    /// <summary>Olay türünün Türkçe etiketi.</summary>
    public static string KindLabel(string kind) => kind switch
    {
        "threat" => "Tehdit",
        "suspicious" => "Şüpheli",
        "ransomware" => "Fidye şüphesi",
        "usb" => "USB",
        "scan" => "Tarama",
        "update" => "Güncelleme",
        "pause" => "Duraklatma",
        "error" => "Hata",
        _ => kind,
    };

    /// <summary>Eylemin Türkçe etiketi.</summary>
    public static string ActionLabel(string? action) => action switch
    {
        "quarantined" => "karantinaya alındı",
        "quarantine-failed" => "karantina başarısız",
        "reported" => "raporlandı",
        "alert" => "uyarı",
        "inserted" => "takıldı",
        _ => string.Empty,
    };
}
