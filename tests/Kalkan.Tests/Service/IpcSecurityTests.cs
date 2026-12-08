using System.IO.Pipes;
using System.Text;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Service;
using Kalkan.Tests.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;

namespace Kalkan.Tests.Service;

/// <summary>
/// FAZ 3: Named Pipe IPC güvenliği (FirstPipeInstance, eşzamanlı yavaş istemci DoS, boyut sınırı, yetki ayrımı).
/// </summary>
public sealed class IpcSecurityTests : IDisposable
{
    private readonly TempDirectory _home = new();

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        _home.Dispose();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private ProtectionCore NewCore()
        => new(new AppPaths(_home.Path), new KalkanSettings(), NullLoggerFactory.Instance, time: new FakeTimeProvider());

    private static PipeServer CreateServer(ProtectionCore core, string pipeName, bool isAdmin)
        => new(
            core,
            _ => true,
            () => true,
            s => { core.ApplySettings(s); return Task.CompletedTask; },
            NullLogger.Instance,
            pipeName,
            _ => isAdmin);

    [Fact]
    public void FirstPipeInstance_rejects_squatted_pipe_name()
    {
        string pipeName = "kalkan-squat-" + Guid.NewGuid().ToString("N");
        using var rogue = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 2, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using ProtectionCore core = NewCore();
        using PipeServer server = CreateServer(core, pipeName, isAdmin: true);

        Should.Throw<UnauthorizedAccessException>(() => server.Start());
    }

    [Fact]
    public async Task Slow_idle_clients_do_not_block_legitimate_status_requests()
    {
        string pipeName = "kalkan-dos-" + Guid.NewGuid().ToString("N");
        using ProtectionCore core = NewCore();
        using PipeServer server = CreateServer(core, pipeName, isAdmin: false);
        server.Start();

        // 3 yavaş/boş istemci bağlanıp hiçbir şey göndermeden beklerken 4. istemci anında yanıt almalı.
        await using var slow1 = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await using var slow2 = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await using var slow3 = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await slow1.ConnectAsync(2000, Ct);
        await slow2.ConnectAsync(2000, Ct);
        await slow3.ConnectAsync(2000, Ct);

        var client = new ServiceClient(pipeName, TimeSpan.FromSeconds(2));
        IpcResponse response = await client.SendAsync(new IpcRequest { Command = IpcCommands.Status }, Ct);

        response.Ok.ShouldBeTrue();
        response.Status.ShouldNotBeNull();
    }

    [Fact]
    public async Task Oversized_ipc_message_is_rejected_without_crashing_server()
    {
        string pipeName = "kalkan-size-" + Guid.NewGuid().ToString("N");
        using ProtectionCore core = NewCore();
        using PipeServer server = CreateServer(core, pipeName, isAdmin: false);
        server.Start();

        await using (var raw = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await raw.ConnectAsync(2000, Ct);
            byte[] huge = new byte[IpcJson.MaxMessageBytes + 1024];
            Array.Fill(huge, (byte)'a');
            huge[^1] = (byte)'\n';
            try
            {
                await raw.WriteAsync(huge, Ct);
                await raw.FlushAsync(Ct);
            }
            catch (IOException)
            {
                // Sunucu büyük mesajı erken reddedip boruyu kapatabilir.
            }
        }

        // Sunucu hâlâ sağlıklı olmalı ve yeni istekleri karşılamalı.
        var client = new ServiceClient(pipeName, TimeSpan.FromSeconds(2));
        IpcResponse status = await client.SendAsync(new IpcRequest { Command = IpcCommands.Status }, Ct);
        status.Ok.ShouldBeTrue();
    }

    [Theory]
    [InlineData(IpcCommands.Pause)]
    [InlineData(IpcCommands.Resume)]
    [InlineData(IpcCommands.Scan)]
    [InlineData(IpcCommands.Update)]
    [InlineData(IpcCommands.SetSettings)]
    public async Task Non_admin_caller_is_denied_for_all_privileged_commands(string command)
    {
        string pipeName = "kalkan-auth-" + Guid.NewGuid().ToString("N");
        using ProtectionCore core = NewCore();
        using PipeServer server = CreateServer(core, pipeName, isAdmin: false);
        server.Start();

        var client = new ServiceClient(pipeName, TimeSpan.FromSeconds(2));
        IpcResponse response = await client.SendAsync(new IpcRequest { Command = command }, Ct);

        response.Ok.ShouldBeFalse();
        response.Error!.ShouldContain("yönetici");
    }

    [Fact]
    public async Task Malformed_json_returns_clean_failure_and_keeps_server_alive()
    {
        string pipeName = "kalkan-badjson-" + Guid.NewGuid().ToString("N");
        using ProtectionCore core = NewCore();
        using PipeServer server = CreateServer(core, pipeName, isAdmin: false);
        server.Start();

        await using (var raw = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await raw.ConnectAsync(2000, Ct);
            byte[] bad = Encoding.UTF8.GetBytes("{bozuk-json\n");
            await raw.WriteAsync(bad, Ct);
            await raw.FlushAsync(Ct);
            string? reply = await ServiceClient.ReadLineAsync(raw, Ct);
            reply.ShouldNotBeNull();
            reply.ShouldContain("\"ok\":false");
        }

        var client = new ServiceClient(pipeName, TimeSpan.FromSeconds(2));
        (await client.SendAsync(new IpcRequest { Command = IpcCommands.Status }, Ct)).Ok.ShouldBeTrue();
    }
}