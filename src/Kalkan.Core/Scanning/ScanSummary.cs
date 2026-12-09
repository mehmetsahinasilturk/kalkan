namespace Kalkan.Core.Scanning;

/// <summary>Taramada raporlanan, tehdit olmayan bir durum (atlanan dosya, erişilemeyen klasör, motor hatası).</summary>
public sealed record ScanIssue(string Path, string Message);

/// <summary>Tamamlanmış (veya iptal edilmiş) bir taramanın özeti.</summary>
/// <param name="StartedAt">Başlangıç zamanı.</param>
/// <param name="Duration">Toplam süre.</param>
/// <param name="FilesScanned">Taranan dosya sayısı.</param>
/// <param name="FilesSkipped">Atlanan dosya sayısı.</param>
/// <param name="BytesScanned">Taranan toplam bayt.</param>
/// <param name="EngineErrors">Motor hatası sayısı.</param>
/// <param name="Threats">Zararlı veya şüpheli bulunan dosyalar.</param>
/// <param name="Issues">Kayıt altına alınan sorunlar (en fazla <see cref="ScanOptions.MaxRecordedIssues"/>).</param>
/// <param name="TotalIssues">Kayıt sınırından bağımsız toplam sorun sayısı.</param>
/// <param name="WasCancelled">Tarama kullanıcı tarafından iptal edildi mi.</param>
public sealed record ScanSummary(
    DateTimeOffset StartedAt,
    TimeSpan Duration,
    long FilesScanned,
    long FilesSkipped,
    long BytesScanned,
    long EngineErrors,
    IReadOnlyList<FileScanResult> Threats,
    IReadOnlyList<ScanIssue> Issues,
    long TotalIssues,
    bool WasCancelled,
    long PartialScans = 0,
    long FailedScans = 0)
{
    /// <summary>En az bir tehdit bulunduysa <c>true</c>.</summary>
    public bool HasThreats => Threats.Count > 0;

    /// <summary>En az bir motor hatası, kısmi tarama veya başarısız tarama varsa <c>true</c>.</summary>
    public bool HasIncompleteCoverage => EngineErrors > 0 || PartialScans > 0 || FailedScans > 0;
}
