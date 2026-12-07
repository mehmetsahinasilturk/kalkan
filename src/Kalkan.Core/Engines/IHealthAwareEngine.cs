namespace Kalkan.Core.Engines;

/// <summary>Harici bağımlılığı olan bir tarama motorunun canlı sağlık durumu.</summary>
public enum EngineHealthState
{
    /// <summary>Motor yapılandırma nedeniyle kapalı.</summary>
    Disabled = 0,

    /// <summary>İlk bağlantı veya yeniden bağlanma deneniyor.</summary>
    Connecting = 1,

    /// <summary>Motor sağlıklı ve tarama yapabilir durumda.</summary>
    Healthy = 2,

    /// <summary>Bağlantı koptu; motor taramaları geçici olarak atlıyor ve yeniden bağlanmayı bekliyor.</summary>
    Degraded = 3,
}

/// <summary>Bir tarama motorunun anlık sağlık özeti.</summary>
/// <param name="EngineName">Motorun kısa adı (ör. "ClamAV").</param>
/// <param name="State">Güncel sağlık durumu.</param>
/// <param name="EngineVersion">Bağlı motor sürümü (varsa).</param>
/// <param name="LastHealthyUtc">Motorun son kez sağlıklı yanıt verdiği UTC zamanı.</param>
/// <param name="NextRetryUtc">Bir sonraki yeniden bağlanma denemesinin planlanan UTC zamanı.</param>
/// <param name="ConsecutiveFailures">Art arda başarısız olan yoklama sayısı.</param>
/// <param name="LastError">Son başarısız bağlantı veya tarama hata mesajı.</param>
public sealed record EngineHealthSnapshot(
    string EngineName,
    EngineHealthState State,
    string? EngineVersion = null,
    DateTimeOffset? LastHealthyUtc = null,
    DateTimeOffset? NextRetryUtc = null,
    int ConsecutiveFailures = 0,
    string? LastError = null);

/// <summary>
/// Sağlık durumunu raporlayabilen ve çalışma anında yeniden bağlanabilen tarama motoru sözleşmesi.
/// </summary>
public interface IHealthAwareEngine
{
    /// <summary>Motorun anlık sağlık özetini döndürür.</summary>
    EngineHealthSnapshot GetHealthSnapshot();

    /// <summary>
    /// Harici motorun erişilebilirliğini tek seferlik yoklar; bağlantı geri geldiyse durumu <see cref="EngineHealthState.Healthy"/> yapar.
    /// </summary>
    Task<bool> ProbeHealthAsync(CancellationToken cancellationToken);

    /// <summary>Bir sonraki yeniden deneme zamanını durum özetine kaydeder.</summary>
    void SetNextRetryUtc(DateTimeOffset? nextRetryUtc);

    /// <summary>Motorun sağlık durumu değiştiğinde (ör. Healthy ↔ Degraded) tetiklenir.</summary>
    event EventHandler<EngineHealthSnapshot>? HealthChanged;
}