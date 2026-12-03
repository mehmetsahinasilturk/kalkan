namespace Kalkan.Core.Scanning;

/// <summary>Tarama sırasında anlık durum görüntüsü.</summary>
/// <param name="FilesScanned">Taranmış dosya sayısı.</param>
/// <param name="FilesSkipped">Atlanmış dosya sayısı.</param>
/// <param name="ThreatsFound">Bulunan tehdit (zararlı + şüpheli) sayısı.</param>
/// <param name="BytesScanned">Taranan toplam bayt.</param>
/// <param name="CurrentPath">En son işlenen dosya.</param>
/// <param name="Elapsed">Taramanın başlangıcından beri geçen süre.</param>
public sealed record ScanProgress(
    long FilesScanned,
    long FilesSkipped,
    long ThreatsFound,
    long BytesScanned,
    string? CurrentPath,
    TimeSpan Elapsed);
