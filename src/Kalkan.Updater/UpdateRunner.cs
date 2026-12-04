using Kalkan.Storage.Updates;
using Microsoft.Extensions.Logging;

namespace Kalkan.Updater;

/// <summary>Bir kaynağın bir çalışmadaki sonucu.</summary>
/// <param name="Status">Sonuç.</param>
/// <param name="Message">Kullanıcıya gösterilecek açıklama.</param>
/// <param name="Version">Etkin içeriğin sürümü.</param>
/// <param name="ItemCount">Etkin kayıt/kural sayısı.</param>
/// <param name="ETag">Yeni ETag (varsa).</param>
public sealed record UpdateOutcome(UpdateStatus Status, string Message, string? Version = null, long? ItemCount = null, string? ETag = null);

/// <summary>Bir güncelleme kaynağı (YARA Forge, MalwareBazaar, ClamAV freshclam...).</summary>
/// <remarks>
/// Sözleşme: yeni içerik indirilir → doğrulanır → ancak doğrulama geçerse etkinleştirilir. Herhangi bir adım
/// başarısız olursa önceki içerik değişmeden kalmalıdır.
/// </remarks>
public interface IUpdateSource
{
    /// <summary>Kaynak adı (durum tablosundaki anahtar).</summary>
    string Name { get; }

    /// <summary>İki başarılı deneme arasındaki en kısa süre (sağlayıcının kullanım kurallarına göre).</summary>
    TimeSpan MinimumInterval { get; }

    /// <summary><c>--force</c> en kısa süreyi aşabilir mi. Sağlayıcı aşırı istekte IP engelliyorsa <c>false</c>.</summary>
    bool AllowForce { get; }

    /// <summary>Güncellemeyi çalıştırır.</summary>
    /// <param name="previous">Kaynağın önceki durumu (ETag, sürüm).</param>
    /// <param name="cancellationToken">İptal belirteci.</param>
    Task<UpdateOutcome> UpdateAsync(UpdateState? previous, CancellationToken cancellationToken);
}

/// <summary>
/// Kaynakları sırayla çalıştırır, en kısa aralıkları uygular, hataları yalıtır ve durumu kaydeder.
/// </summary>
public sealed partial class UpdateRunner
{
    private readonly UpdateStateStore _state;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;

    /// <summary>Bir çalıştırıcı oluşturur.</summary>
    public UpdateRunner(UpdateStateStore state, ILogger? logger = null, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        _state = state;
        _logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Verilen kaynakları çalıştırır. Bir kaynağın hatası diğerlerini durdurmaz.</summary>
    public async Task<IReadOnlyList<(string Source, UpdateOutcome Outcome)>> RunAsync(
        IEnumerable<IUpdateSource> sources, bool force, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sources);
        var results = new List<(string, UpdateOutcome)>();

        foreach (IUpdateSource source in sources)
        {
            cancellationToken.ThrowIfCancellationRequested();
            UpdateState? previous = _state.Get(source.Name);
            DateTimeOffset now = _time.GetUtcNow();

            if (previous?.LastAttempt is { } last && now - last < source.MinimumInterval && (!force || !source.AllowForce))
            {
                TimeSpan wait = source.MinimumInterval - (now - last);
                string reason = force && !source.AllowForce
                    ? $"Sağlayıcı sık isteği engellediği için --force bu kaynakta geçerli değil; {Math.Ceiling(wait.TotalMinutes)} dk sonra tekrar deneyin."
                    : $"Son denemeden bu yana çok kısa süre geçti; {Math.Ceiling(wait.TotalMinutes)} dk sonra tekrar deneyin (veya --force).";
                results.Add((source.Name, new UpdateOutcome(UpdateStatus.Skipped, reason, previous.Version, previous.ItemCount)));
                continue;
            }

            UpdateOutcome outcome;
            try
            {
                outcome = await source.UpdateAsync(previous, cancellationToken);
            }
            catch (UpdateException ex)
            {
                outcome = new UpdateOutcome(UpdateStatus.Failed, ex.Message + " Önceki içerik yerinde kaldı.", previous?.Version, previous?.ItemCount);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or InvalidOperationException)
            {
                outcome = new UpdateOutcome(UpdateStatus.Failed, $"Beklenmeyen hata: {ex.Message}. Önceki içerik yerinde kaldı.", previous?.Version, previous?.ItemCount);
                LogUnexpected(_logger, source.Name, ex);
            }

            LogOutcome(_logger, source.Name, outcome.Status, outcome.Message);
            bool success = outcome.Status is UpdateStatus.Updated or UpdateStatus.UpToDate;
            // "Yapılandırılmamış" gibi atlamalar deneme sayılmaz; aralık sayacını başlatmaz.
            if (outcome.Status != UpdateStatus.Skipped)
            {
                _state.Save(new UpdateState(
                    source.Name,
                    success ? outcome.Version ?? previous?.Version : previous?.Version,
                    success ? outcome.ETag ?? previous?.ETag : previous?.ETag,
                    now,
                    success ? now : previous?.LastSuccess,
                    outcome.Status,
                    outcome.Message,
                    outcome.ItemCount ?? previous?.ItemCount));
            }

            results.Add((source.Name, outcome));
        }

        return results;
    }

    [LoggerMessage(EventId = 3001, Level = LogLevel.Information, Message = "Güncelleme {Source}: {Status} - {Message}")]
    private static partial void LogOutcome(ILogger logger, string source, UpdateStatus status, string message);

    [LoggerMessage(EventId = 3002, Level = LogLevel.Error, Message = "Güncelleme {Source} beklenmeyen hata")]
    private static partial void LogUnexpected(ILogger logger, string source, Exception exception);
}
