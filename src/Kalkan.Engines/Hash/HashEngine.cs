using Kalkan.Core.Engines;
using Kalkan.Core.Scanning;

namespace Kalkan.Engines.Hash;

/// <summary>
/// SHA-256 özetini bilinen zararlılar veritabanında arayan motor.
/// </summary>
/// <remarks>
/// En ucuz motordur: dosya içeriğini hiç okumaz, orkestratörün önceden hesapladığı özeti kullanır.
/// Bu yüzden her zaman ilk sırada çalışır. Kesin eşleşme olduğu için yanlış pozitif riski yalnızca
/// besleme kaynağının kalitesine bağlıdır (3. Aşamada kaynak doğrulaması eklenecek).
/// Sınırı: tek bir bayt değişikliği (yeniden paketleme, farklı derleme) eşleşmeyi bozar.
/// </remarks>
public sealed class HashEngine : IScanEngine
{
    private readonly IHashDatabase _database;

    /// <summary>Verilen veritabanını kullanan bir hash motoru oluşturur.</summary>
    public HashEngine(IHashDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        _database = database;
    }

    /// <inheritdoc/>
    public string Name => "Hash";

    /// <inheritdoc/>
    public EngineCost Cost => EngineCost.Cheap;

    /// <summary>Veritabanındaki imza sayısı.</summary>
    public int SignatureCount => _database.Count;

    /// <inheritdoc/>
    public Task InitializeAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public ValueTask<EngineResult> ScanAsync(ScanTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);

        EngineResult result = _database.TryLookup(target.Sha256, out HashSignature? signature)
            ? EngineResult.Detected(signature.ThreatName, signature.Severity, $"Kaynak: {signature.Source}")
            : EngineResult.Clean;

        return ValueTask.FromResult(result);
    }
}
