using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kalkan.Runtime.Ipc;

/// <summary>Servisin kabul ettiği komutlar.</summary>
internal static class IpcCommands
{
    public const string Status = "status";
    public const string Events = "events";
    public const string Pause = "pause";
    public const string Resume = "resume";
    public const string Scan = "scan";
    public const string Update = "update";
    public const string GetSettings = "get-settings";
    public const string SetSettings = "set-settings";
    public const string StartScanJob = "start-scan-job";
    public const string GetScanJob = "get-scan-job";
    public const string CancelScanJob = "cancel-scan-job";

    /// <summary>Yalnızca yönetici (yükseltilmiş) istemcilerin çalıştırabildiği komutlar.</summary>
    public static bool RequiresAdministrator(string command)
        => command is Pause or Resume or Scan or Update or SetSettings;
}

/// <summary>Servise gönderilen tek satırlık JSON istek.</summary>
internal sealed record IpcRequest
{
    /// <summary>Komut adı (<see cref="IpcCommands"/>).</summary>
    public string Command { get; init; } = string.Empty;

    /// <summary><c>scan</c> için yollar.</summary>
    public IReadOnlyList<string>? Paths { get; init; }

    /// <summary><c>pause</c> için dakika; <c>events</c> için en çok kaç olay.</summary>
    public int? Count { get; init; }

    /// <summary><c>set-settings</c> için yeni ayarlar.</summary>
    public KalkanSettings? Settings { get; init; }

    /// <summary><c>get-scan-job</c> ve <c>cancel-scan-job</c> için iş kimliği.</summary>
    public string? JobId { get; init; }
}

/// <summary>Servisin tek satırlık JSON yanıtı.</summary>
internal sealed record IpcResponse
{
    /// <summary>Komut başarılı mı.</summary>
    public bool Ok { get; init; }

    /// <summary>Başarısızsa nedeni.</summary>
    public string? Error { get; init; }

    /// <summary>Servis durumu.</summary>
    public ServiceStatus? Status { get; init; }

    /// <summary>Son olaylar (en yeni sonda).</summary>
    public IReadOnlyList<ProtectionEvent>? Events { get; init; }

    /// <summary>Geçerli ayarlar.</summary>
    public KalkanSettings? Settings { get; init; }

    /// <summary>Tarama işi anlık durumu ve sonuçları.</summary>
    public ScanJobSnapshot? ScanJob { get; init; }

    /// <summary>Başarılı yanıt.</summary>
    public static IpcResponse Success() => new() { Ok = true };

    /// <summary>Hata yanıtı.</summary>
    public static IpcResponse Failure(string error) => new() { Ok = false, Error = error };
}

/// <summary>Koruma servisinin anlık durumu.</summary>
internal sealed record ServiceStatus
{
    public string Version { get; init; } = string.Empty;
    public DateTimeOffset StartedAt { get; init; }
    public bool RealtimeEnabled { get; init; }
    public bool Paused { get; init; }
    public DateTimeOffset? PausedUntil { get; init; }
    public IReadOnlyList<string> WatchedPaths { get; init; } = [];
    public long FilesScanned { get; init; }
    public long ThreatsFound { get; init; }
    public long Quarantined { get; init; }
    public long DroppedEvents { get; init; }
    public bool ScanRunning { get; init; }
    public DateTimeOffset? NextScheduledScan { get; init; }
    public DateTimeOffset? NextUpdate { get; init; }
    public IReadOnlyList<string> Engines { get; init; } = [];
}

/// <summary>Servisin kaydettiği olay (tehdit, tarama bitişi, güncelleme, hata).</summary>
/// <param name="Time">Olay zamanı.</param>
/// <param name="Kind"><c>threat</c>, <c>suspicious</c>, <c>scan</c>, <c>update</c>, <c>pause</c>, <c>error</c>.</param>
/// <param name="Path">İlgili dosya veya yol.</param>
/// <param name="Threat">Tehdit adı.</param>
/// <param name="Action"><c>reported</c>, <c>quarantined</c>, <c>quarantine-failed</c> ya da boş.</param>
/// <param name="Detail">Ek açıklama.</param>
internal sealed record ProtectionEvent(
    DateTimeOffset Time,
    string Kind,
    string? Path = null,
    string? Threat = null,
    string? Action = null,
    string? Detail = null);

/// <summary>Servis üzerinden yürütülen tarama işinin anlık durumu ve sonucu.</summary>
internal sealed record ScanJobSnapshot
{
    public string JobId { get; init; } = string.Empty;
    public string State { get; init; } = "Running";
    public DateTimeOffset StartedAt { get; init; }
    public long DurationMs { get; init; }
    public long FilesScanned { get; init; }
    public long FilesSkipped { get; init; }
    public long BytesScanned { get; init; }
    public long ThreatsFound { get; init; }
    public long EngineErrors { get; init; }
    public long PartialScans { get; init; }
    public long FailedScans { get; init; }
    public bool WasCancelled { get; init; }
    public string? CurrentPath { get; init; }
    public string? Error { get; init; }
    public IReadOnlyList<ScanJobThreat> Threats { get; init; } = [];
}

/// <summary>Servis tarama işinde bulunan tek bir tehdit kaydı.</summary>
internal sealed record ScanJobThreat(
    string Path,
    long Length,
    string? Sha256,
    string Verdict,
    string? ThreatName,
    string Severity,
    string? Engine,
    string? TrustLevel,
    string? Publisher,
    string? Note,
    string Coverage);

/// <summary>Satır tabanlı JSON dönüşümü.</summary>
internal static class IpcJson
{
    /// <summary>Tek satırlık mesajın en çok bayt boyu (kötü niyetli büyük girdiye karşı).</summary>
    public const int MaxMessageBytes = 256 * 1024;

    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };
}
