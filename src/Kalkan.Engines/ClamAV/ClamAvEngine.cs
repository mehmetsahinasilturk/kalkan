using System.Net.Sockets;
using Kalkan.Core.Detection;
using Kalkan.Core.Engines;
using Kalkan.Core.Scanning;

namespace Kalkan.Engines.ClamAV;

/// <summary>
/// Yerel clamd sürecine içerik gönderip taratan motor (ADR 0003).
/// </summary>
/// <remarks>
/// <para>
/// clamd ayrı bir süreçtir: GPL lisansı Kalkan'a geçmez, imzaların ~1 GB belleği Kalkan'ın sürecine eklenmez
/// ve clamd çökerse Kalkan çökmez. <c>allowDeferredConnect</c> etkinse başlatmada veya çalışma anında
/// clamd'ye ulaşılamadığında motor devre kesici (<see cref="EngineHealthState.Degraded"/>) durumuna geçer,
/// diğer motorlar kesintisiz taramaya devam eder ve <see cref="ProbeHealthAsync"/> ile bağlantı geri geldiğinde
/// motor otomatik yeniden devreye girer.
/// </para>
/// <para><b>Tespit adları ve yanlış pozitif politikası:</b></para>
/// <list type="bullet">
/// <item><c>Heuristics.*</c> (ör. şifreli arşiv, kimlik avı sezgileri) kesin tespit sayılmaz; puanlı şüphe olarak
/// bildirilir ve tek başına eşiği geçmez. Bu sezgiler meşru dosyalarda da sık tetiklenir.</item>
/// <item><c>PUA.*</c> (istenmeyen olabilecek uygulama): orta seviye tespit.</item>
/// <item>Test imzaları (EICAR vb.): düşük seviye.</item>
/// <item>Diğerleri: yüksek seviye.</item>
/// </list>
/// </remarks>
public sealed class ClamAvEngine : IScanEngine, IHealthAwareEngine
{
    /// <summary>Tespit adlarına eklenen önek.</summary>
    public const string ThreatPrefix = "ClamAV.";

    /// <summary><c>Heuristics.*</c> sonuçlarına verilen şüphe puanı (varsayılan eşik 60'ın altında).</summary>
    public const int HeuristicScore = 40;

    private readonly ClamdClient _client;
    private readonly bool _allowDeferredConnect;
    private readonly TimeProvider _time;
    private readonly Lock _snapshotLock = new();

    private int _state;
    private int _probing;
    private string? _version;
    private DateTimeOffset? _lastHealthyUtc;
    private DateTimeOffset? _nextRetryUtc;
    private int _consecutiveFailures;
    private string? _lastError;

    /// <summary>Verilen istemciyi kullanan bir motor oluşturur (başlatmada anında bağlantı gerektirir).</summary>
    public ClamAvEngine(ClamdClient client)
        : this(client, allowDeferredConnect: false, timeProvider: null)
    {
    }

    /// <summary>
    /// Verilen istemciyi kullanan bir motor oluşturur.
    /// </summary>
    /// <param name="client">clamd TCP istemcisi.</param>
    /// <param name="allowDeferredConnect">
    /// <c>true</c> ise başlatmada bağlantı kurulamazsa istisna fırlatmak yerine <see cref="EngineHealthState.Degraded"/>
    /// durumunda açılır ve çalışma anında yeniden bağlanmayı destekler.
    /// </param>
    /// <param name="timeProvider">Zaman damgaları için saat sağlayıcısı (boşsa <see cref="TimeProvider.System"/>).</param>
    public ClamAvEngine(ClamdClient client, bool allowDeferredConnect, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
        _allowDeferredConnect = allowDeferredConnect;
        _time = timeProvider ?? TimeProvider.System;
        _state = (int)(allowDeferredConnect ? EngineHealthState.Connecting : EngineHealthState.Healthy);
    }

    /// <inheritdoc/>
    public string Name => "ClamAV";

    /// <inheritdoc/>
    public EngineCost Cost => EngineCost.Expensive;

    /// <summary>Başlatmada veya son sağlık yoklamasında okunan clamd sürümü.</summary>
    public string? Version => Volatile.Read(ref _version);

    /// <summary>Motorun anlık sağlık durumu.</summary>
    public EngineHealthState State => (EngineHealthState)Volatile.Read(ref _state);

    /// <inheritdoc/>
    public event EventHandler<EngineHealthSnapshot>? HealthChanged;

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">
    /// <c>allowDeferredConnect</c> kapalıyken clamd'ye ulaşılamıyorsa (orkestratör motoru devre dışı bırakır).
    /// </exception>
    public async Task InitializeAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (!await _client.PingAsync(cancellationToken))
            {
                string message = $"clamd ({_client.Options}) PING'e beklenen yanıtı vermedi.";
                TransitionToDegraded(message);
                if (!_allowDeferredConnect)
                {
                    throw new InvalidOperationException(message);
                }

                return;
            }

            string version = await _client.GetVersionAsync(cancellationToken);
            TransitionToHealthy(version);
        }
        catch (ClamdException ex)
        {
            TransitionToDegraded(ex.Message);
            if (!_allowDeferredConnect)
            {
                throw new InvalidOperationException(ex.Message, ex);
            }
        }
    }

    /// <inheritdoc/>
    public async Task<bool> ProbeHealthAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.CompareExchange(ref _probing, 1, 0) != 0)
        {
            return State == EngineHealthState.Healthy;
        }

        try
        {
            if (!await _client.PingAsync(cancellationToken))
            {
                TransitionToDegraded($"clamd ({_client.Options}) PING'e beklenen yanıtı vermedi.");
                return false;
            }

            string? version = Version;
            if (State != EngineHealthState.Healthy || string.IsNullOrWhiteSpace(version))
            {
                version = await _client.GetVersionAsync(cancellationToken);
            }

            TransitionToHealthy(version);
            return true;
        }
        catch (Exception ex) when (ex is ClamdException or SocketException or IOException or TimeoutException)
        {
            TransitionToDegraded(ex.Message);
            return false;
        }
        finally
        {
            Volatile.Write(ref _probing, 0);
        }
    }

    /// <inheritdoc/>
    public EngineHealthSnapshot GetHealthSnapshot()
    {
        lock (_snapshotLock)
        {
            return BuildSnapshotUnsafe();
        }
    }

    /// <inheritdoc/>
    public void SetNextRetryUtc(DateTimeOffset? nextRetryUtc)
    {
        lock (_snapshotLock)
        {
            _nextRetryUtc = nextRetryUtc;
        }
    }

    /// <inheritdoc/>
    public async ValueTask<EngineResult> ScanAsync(ScanTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);

        if (_allowDeferredConnect && State != EngineHealthState.Healthy)
        {
            return EngineResult.NotScanned("ClamAV bağlantısı bekleniyor.");
        }

        if (target.Length > _client.Options.MaxStreamBytes)
        {
            return EngineResult.NotScanned($"ClamAV akış sınırını ({_client.Options.MaxStreamBytes / (1024 * 1024)} MB) aşıyor.");
        }

        ClamdScanResult result;
        try
        {
            await using Stream content = target.OpenRead();
            result = await _client.ScanStreamAsync(content, cancellationToken);
        }
        catch (Exception ex) when (ex is ClamdException or SocketException or IOException or TimeoutException)
        {
            if (_allowDeferredConnect)
            {
                TransitionToDegraded(ex.Message);
                return EngineResult.NotScanned("ClamAV geçici olarak erişilemez; yeniden bağlanılıyor.");
            }

            return EngineResult.Failed(ex.Message);
        }

        return Map(result);
    }

    /// <summary>clamd yanıtını motor sonucuna dönüştürür.</summary>
    internal static EngineResult Map(ClamdScanResult result) => result.Status switch
    {
        ClamdScanStatus.Clean => EngineResult.Clean,
        ClamdScanStatus.Found when result.Signature!.StartsWith("Heuristics.", StringComparison.Ordinal)
            => EngineResult.Suspicious(HeuristicScore, [$"ClamAV sezgisi: {result.Signature}"]),
        ClamdScanStatus.Found => EngineResult.Detected(ThreatPrefix + result.Signature, SeverityOf(result.Signature!)),
        _ => EngineResult.Failed($"clamd hatası: {result.RawResponse}"),
    };

    private void TransitionToHealthy(string? version)
    {
        EngineHealthSnapshot? changedSnapshot = null;
        DateTimeOffset now = _time.GetUtcNow();

        lock (_snapshotLock)
        {
            var previous = (EngineHealthState)Volatile.Read(ref _state);
            if (!string.IsNullOrWhiteSpace(version))
            {
                Volatile.Write(ref _version, version);
            }

            Volatile.Write(ref _state, (int)EngineHealthState.Healthy);
            _lastHealthyUtc = now;
            _nextRetryUtc = null;
            _consecutiveFailures = 0;
            _lastError = null;

            if (previous != EngineHealthState.Healthy)
            {
                changedSnapshot = BuildSnapshotUnsafe();
            }
        }

        if (changedSnapshot is not null)
        {
            HealthChanged?.Invoke(this, changedSnapshot);
        }
    }

    private void TransitionToDegraded(string errorMessage)
    {
        EngineHealthSnapshot? changedSnapshot = null;

        lock (_snapshotLock)
        {
            var previous = (EngineHealthState)Volatile.Read(ref _state);
            Volatile.Write(ref _state, (int)EngineHealthState.Degraded);
            _consecutiveFailures++;
            _lastError = errorMessage;

            if (previous != EngineHealthState.Degraded)
            {
                changedSnapshot = BuildSnapshotUnsafe();
            }
        }

        if (changedSnapshot is not null)
        {
            HealthChanged?.Invoke(this, changedSnapshot);
        }
    }

    private EngineHealthSnapshot BuildSnapshotUnsafe() => new(
        EngineName: Name,
        State: (EngineHealthState)Volatile.Read(ref _state),
        EngineVersion: Volatile.Read(ref _version),
        LastHealthyUtc: _lastHealthyUtc,
        NextRetryUtc: _nextRetryUtc,
        ConsecutiveFailures: _consecutiveFailures,
        LastError: _lastError);

    private static Severity SeverityOf(string signature)
    {
        if (signature.Contains(".Test.", StringComparison.OrdinalIgnoreCase)
            || signature.Contains("EICAR", StringComparison.OrdinalIgnoreCase))
        {
            return Severity.Low;
        }

        return signature.StartsWith("PUA.", StringComparison.Ordinal) ? Severity.Medium : Severity.High;
    }
}