using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>
/// Servisin adlandırılmış boru sunucusu. Satır tabanlı JSON; her bağlantı tek istek/yanıt.
/// </summary>
/// <remarks>
/// Güvenlik: boru ACL'i yalnızca SYSTEM, Yöneticiler ve kimliği doğrulanmış yerel kullanıcılara izin verir, ağ
/// (uzak) erişimi reddeder. Durumu okumak herkese açık; duraklatma, tarama, güncelleme ve ayar değiştirme yalnızca
/// yükseltilmiş yönetici istemcilere (kötü amaçlı bir kullanıcı sürecinin korumayı kapatmasını önlemek için).
/// </remarks>
internal sealed partial class PipeServer : IDisposable
{
    private const int MaxInstances = 8;
    private const int MaxScanPathsPerRequest = 64;
    private static readonly TimeSpan ConnectionTimeout = TimeSpan.FromSeconds(5);

    private readonly ProtectionCore _core;
    private readonly string _pipeName;
    private readonly Func<NamedPipeServerStream, bool> _isAdministrator;
    private readonly Func<NamedPipeServerStream, string> _getCallerId;
    private readonly Func<NamedPipeServerStream, IReadOnlyList<string>, bool> _canCallerReadPaths;
    private readonly ScanJobManager? _scanJobs;
    private readonly Func<IReadOnlyList<string>, bool> _startScan;
    private readonly Func<bool> _startUpdate;
    private readonly Func<KalkanSettings, Task> _applySettings;
    private readonly ILogger _logger;
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _connectionSlots = new(MaxInstances, MaxInstances);
    private readonly List<Task> _loops = [];

    public PipeServer(
        ProtectionCore core,
        Func<IReadOnlyList<string>, bool> startScan,
        Func<bool> startUpdate,
        Func<KalkanSettings, Task> applySettings,
        ILogger logger,
        string pipeName = ServiceClient.DefaultPipeName,
        Func<NamedPipeServerStream, bool>? isAdministrator = null,
        ScanJobManager? scanJobs = null,
        Func<NamedPipeServerStream, string>? getCallerId = null,
        Func<NamedPipeServerStream, IReadOnlyList<string>, bool>? canCallerReadPaths = null)
    {
        _core = core;
        _startScan = startScan;
        _startUpdate = startUpdate;
        _applySettings = applySettings;
        _logger = logger;
        _pipeName = pipeName;
        _isAdministrator = isAdministrator ?? CallerIsAdministrator;
        _scanJobs = scanJobs;
        _getCallerId = getCallerId ?? GetCallerSid;
        _canCallerReadPaths = canCallerReadPaths ?? CallerCanReadPaths;
    }

    /// <summary>Dinlemeye başlar. İlk boru örneği <see cref="PipeOptions.FirstPipeInstance"/> ile açılır.</summary>
    public void Start()
    {
        NamedPipeServerStream firstPipe = CreatePipe(firstInstance: true);
        _loops.Add(Task.Run(() => AcceptLoopAsync(firstPipe, _stop.Token)));
    }

    private async Task AcceptLoopAsync(NamedPipeServerStream? initialPipe, CancellationToken cancellationToken)
    {
        NamedPipeServerStream? nextPipe = initialPipe;
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            bool slotAcquired = false;
            try
            {
                await _connectionSlots.WaitAsync(cancellationToken);
                slotAcquired = true;

                pipe = nextPipe ?? CreatePipe(firstInstance: false);
                nextPipe = null;

                await pipe.WaitForConnectionAsync(cancellationToken);

                NamedPipeServerStream connected = pipe;
                pipe = null;
                slotAcquired = false;
                _ = HandleAndDisposeAsync(connected, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
            {
                LogConnectionFailed(_logger, ex.GetType().Name + ": " + ex.Message);
                await Task.Delay(TimeSpan.FromMilliseconds(200), CancellationToken.None);
            }
            finally
            {
                if (pipe is not null)
                {
                    await pipe.DisposeAsync();
                }

                if (slotAcquired)
                {
                    _connectionSlots.Release();
                }
            }
        }

        if (nextPipe is not null)
        {
            await nextPipe.DisposeAsync();
        }
    }

    private async Task HandleAndDisposeAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        try
        {
            await HandleAsync(pipe, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Normal durdurma.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            LogConnectionFailed(_logger, ex.GetType().Name + ": " + ex.Message);
        }
        finally
        {
            await pipe.DisposeAsync();
            _connectionSlots.Release();
        }
    }

    private NamedPipeServerStream CreatePipe(bool firstInstance)
    {
        var security = new PipeSecurity();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var users = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);

        // Uzak (ağ) erişim kesin reddedilir; sonra yerel izinler verilir.
        security.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(admins, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(users, PipeAccessRights.ReadWrite, AccessControlType.Allow));

        PipeOptions options = PipeOptions.Asynchronous | (firstInstance ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        return NamedPipeServerStreamAcl.Create(
            _pipeName, PipeDirection.InOut, MaxInstances, PipeTransmissionMode.Byte, options, 0, 0, security);
    }

    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(ConnectionTimeout);

        IpcResponse response;
        try
        {
            string? line = await ServiceClient.ReadLineAsync(pipe, timeout.Token);
            IpcRequest? request = line is null ? null : JsonSerializer.Deserialize<IpcRequest>(line, IpcJson.Options);
            response = request is null
                ? IpcResponse.Failure("Geçersiz istek.")
                : await ExecuteAsync(request, pipe);
        }
        catch (JsonException)
        {
            response = IpcResponse.Failure("İstek ayrıştırılamadı.");
        }
        catch (IOException ex) when (ex.Message.Contains("büyük", StringComparison.OrdinalIgnoreCase))
        {
            response = IpcResponse.Failure("İstek boyutu izin verilen sınırı aşıyor.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return; // İstemci süresinde göndermedi.
        }

        byte[] payload = [.. JsonSerializer.SerializeToUtf8Bytes(response, IpcJson.Options), (byte)'\n'];
        await pipe.WriteAsync(payload, timeout.Token);
        await pipe.FlushAsync(timeout.Token);
        pipe.WaitForPipeDrain();
    }

    internal async Task<IpcResponse> ExecuteAsync(IpcRequest request, NamedPipeServerStream? caller)
    {
        if (IpcCommands.RequiresAdministrator(request.Command) && (caller is null || !_isAdministrator(caller)))
        {
            LogDenied(_logger, request.Command);
            return IpcResponse.Failure("Bu komut için yönetici (yükseltilmiş) yetkisi gerekir.");
        }

        switch (request.Command)
        {
            case IpcCommands.Status:
                return new IpcResponse { Ok = true, Status = _core.GetStatus() };

            case IpcCommands.Events:
                return new IpcResponse { Ok = true, Events = _core.Events.Latest(Math.Clamp(request.Count ?? 50, 1, 500)) };

            case IpcCommands.GetSettings:
                return new IpcResponse { Ok = true, Settings = _core.Settings };

            case IpcCommands.Pause:
                _core.Pause(request.Count);
                return new IpcResponse { Ok = true, Status = _core.GetStatus() };

            case IpcCommands.Resume:
                _core.Resume();
                return new IpcResponse { Ok = true, Status = _core.GetStatus() };

            case IpcCommands.Scan:
                IReadOnlyList<string> paths = request.Paths ?? [];
                if (paths.Count is 0 or > MaxScanPathsPerRequest || paths.Any(p => string.IsNullOrWhiteSpace(p) || !Path.IsPathFullyQualified(p)))
                {
                    return IpcResponse.Failure($"1 ile {MaxScanPathsPerRequest} arasında tam (mutlak) yol verilmeli.");
                }

                return _startScan(paths)
                    ? IpcResponse.Success()
                    : IpcResponse.Failure("Bir tarama zaten sürüyor.");

            case IpcCommands.Update:
                return _startUpdate() ? IpcResponse.Success() : IpcResponse.Failure("Bir güncelleme zaten sürüyor.");

            case IpcCommands.SetSettings:
                if (request.Settings is null)
                {
                    return IpcResponse.Failure("Ayarlar verilmedi.");
                }

                IReadOnlyList<string> errors = request.Settings.Validate();
                if (errors.Count > 0)
                {
                    return IpcResponse.Failure(string.Join(" ", errors));
                }

                await _applySettings(request.Settings);
                return new IpcResponse { Ok = true, Settings = _core.Settings };

            case IpcCommands.StartScanJob:
                if (_scanJobs is null)
                {
                    return IpcResponse.Failure("Tarama işi servisi etkin değil.");
                }

                IReadOnlyList<string> jobPaths = request.Paths ?? [];
                if (jobPaths.Count is 0 or > MaxScanPathsPerRequest || jobPaths.Any(p => string.IsNullOrWhiteSpace(p) || !Path.IsPathFullyQualified(p)))
                {
                    return IpcResponse.Failure($"1 ile {MaxScanPathsPerRequest} arasında tam (mutlak) yol verilmeli.");
                }

                if (caller is null || !_canCallerReadPaths(caller, jobPaths))
                {
                    LogDenied(_logger, request.Command);
                    return IpcResponse.Failure("İstenen yollardan birine okuma yetkiniz yok.");
                }

                (ScanJobSnapshot? startedJob, string? startError) = _scanJobs.Start(jobPaths, _getCallerId(caller));
                return startedJob is not null
                    ? new IpcResponse { Ok = true, ScanJob = startedJob }
                    : IpcResponse.Failure(startError ?? "Tarama başlatılamadı.");

            case IpcCommands.GetScanJob:
                if (_scanJobs is null || string.IsNullOrWhiteSpace(request.JobId) || caller is null)
                {
                    return IpcResponse.Failure("Geçersiz tarama işi sorgusu.");
                }

                (ScanJobSnapshot? queriedJob, string? queryError) = _scanJobs.Get(request.JobId, _getCallerId(caller), _isAdministrator(caller));
                return queriedJob is not null
                    ? new IpcResponse { Ok = true, ScanJob = queriedJob }
                    : IpcResponse.Failure(queryError ?? "Tarama işi bulunamadı.");

            case IpcCommands.CancelScanJob:
                if (_scanJobs is null || string.IsNullOrWhiteSpace(request.JobId) || caller is null)
                {
                    return IpcResponse.Failure("Geçersiz tarama iptal isteği.");
                }

                (ScanJobSnapshot? cancelledJob, string? cancelError) = _scanJobs.Cancel(request.JobId, _getCallerId(caller), _isAdministrator(caller));
                return cancelledJob is not null
                    ? new IpcResponse { Ok = true, ScanJob = cancelledJob }
                    : IpcResponse.Failure(cancelError ?? "Tarama işi iptal edilemedi.");

            default:
                return IpcResponse.Failure($"Bilinmeyen komut: {request.Command}");
        }
    }

    /// <summary>İstemci yükseltilmiş yönetici mi (kimliğe bürünerek kontrol edilir).</summary>
    private static bool CallerIsAdministrator(NamedPipeServerStream pipe)
    {
        bool result = false;
        pipe.RunAsClient(() =>
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            result = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        });
        return result;
    }

    private static string GetCallerSid(NamedPipeServerStream pipe)
    {
        string sid = string.Empty;
        pipe.RunAsClient(() =>
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            sid = identity.User?.Value ?? identity.Name;
        });
        return sid;
    }

    private static bool CallerCanReadPaths(NamedPipeServerStream pipe, IReadOnlyList<string> paths)
    {
        bool allowed = false;
        pipe.RunAsClient(() =>
        {
            try
            {
                foreach (string rawPath in paths)
                {
                    string full = Path.GetFullPath(rawPath);
                    if (File.Exists(full))
                    {
                        using var stream = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    }
                    else if (Directory.Exists(full))
                    {
                        _ = Directory.EnumerateFileSystemEntries(full).Take(1).ToList();
                    }
                    else
                    {
                        allowed = false;
                        return;
                    }
                }

                allowed = true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException)
            {
                allowed = false;
            }
        });
        return allowed;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _stop.Cancel();
        try
        {
            Task.WaitAll([.. _loops], TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
            // İptal edilen döngüler.
        }

        _connectionSlots.Dispose();
        _stop.Dispose();
    }

    [LoggerMessage(EventId = 3201, Level = LogLevel.Warning, Message = "Boru bağlantısı işlenemedi: {Reason}")]
    private static partial void LogConnectionFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 3202, Level = LogLevel.Warning, Message = "Yetkisiz komut reddedildi: {Command}")]
    private static partial void LogDenied(ILogger logger, string command);
}
