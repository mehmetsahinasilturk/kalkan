using Kalkan.Runtime.Ipc;

namespace Kalkan.UI.Services;

/// <summary>Koruma servisine komut gönderme soyutlaması (testte sahte uygulanır).</summary>
internal interface IServiceGateway
{
    /// <exception cref="ServiceUnavailableException">Servise ulaşılamazsa.</exception>
    Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken);
}

/// <summary>Gerçek adlandırılmış boru bağlantısı.</summary>
internal sealed class PipeServiceGateway(ServiceClient client) : IServiceGateway
{
    public Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken)
        => client.SendAsync(request, cancellationToken);
}
