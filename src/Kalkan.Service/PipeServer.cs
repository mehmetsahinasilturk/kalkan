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

    private readonly ProtectionCore _core;
    private readonly string _pipeName;
    private readonly Func<NamedPipeServerStream, bool> _isAdministrator;
    private readonly Func<IReadOnlyList<string>, bool> _startScan;
    private readonly Func<bool> _startUpdate;
    private readonly Func<KalkanSettings, Task> _applySettings;
    private readonly ILogger _logger;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Task> _loops = [];

    public PipeServer(
        ProtectionCore core,
        Func<IReadOnlyList<string>, bool> startScan,
        Func<bool> startUpdate,
        Func<KalkanSettings, Task> applySettings,
        ILogger logger,
        string pipeName = ServiceClient.DefaultPipeName,
        Func<NamedPipeServerStream, bool>? isAdministrator = null)
    {
        _core = core;
        _startScan = startScan;
        _startUpdate = startUpdate;
        _applySettings = applySettings;
        _logger = logger;
        _pipeName = pipeName;
        _isAdministrator = isAdministrator ?? CallerIsAdministrator;
    }

    /// <summary>Dinlemeye başlar.</summary>
    public void Start()
    {
        for (int i = 0; i < 2; i++)
        {
            _loops.Add(Task.Run(() => AcceptLoopAsync(_stop.Token)));
        }
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = CreatePipe();
                await pipe.WaitForConnectionAsync(cancellationToken);
                await HandleAsync(pipe, cancellationToken);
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
            }
        }
    }

    private NamedPipeServerStream CreatePipe()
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

        return NamedPipeServerStreamAcl.Create(
            _pipeName, PipeDirection.InOut, MaxInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
    }

    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));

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
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return; // İstemci süresinde göndermedi.
        }

        byte[] payload = [.. JsonSerializer.SerializeToUtf8Bytes(response, IpcJson.Options), (byte)'\n'];
        await pipe.WriteAsync(payload, cancellationToken);
        await pipe.FlushAsync(cancellationToken);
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
                if (paths.Count == 0 || paths.Any(p => !Path.IsPathFullyQualified(p)))
                {
                    return IpcResponse.Failure("Tam (mutlak) yol verilmeli.");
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

        _stop.Dispose();
    }

    [LoggerMessage(EventId = 3201, Level = LogLevel.Warning, Message = "Boru bağlantısı işlenemedi: {Reason}")]
    private static partial void LogConnectionFailed(ILogger logger, string reason);

    [LoggerMessage(EventId = 3202, Level = LogLevel.Warning, Message = "Yetkisiz komut reddedildi: {Command}")]
    private static partial void LogDenied(ILogger logger, string command);
}
