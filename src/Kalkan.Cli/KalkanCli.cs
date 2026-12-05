using System.CommandLine;
using Kalkan.Cli.Commands;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;

namespace Kalkan.Cli;

/// <summary>Komut satırı uygulamasının giriş noktası ve komut ağacı.</summary>
internal static class KalkanCli
{
    /// <summary>Argümanları ayrıştırır ve ilgili komutu çalıştırır.</summary>
    /// <returns>Süreç çıkış kodu (bkz. <see cref="ExitCodes"/>).</returns>
    public static async Task<int> RunAsync(string[] args, CliContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(context);

        var root = new RootCommand("Kalkan: Windows Defender'ın yanında çalışan ek katman virüs tarayıcısı.")
        {
            ScanCommand.Create(context),
            HashCommand.Create(context),
            QuarantineCommand.Create(context),
            HistoryCommand.Create(context),
            EnginesCommand.Create(context),
            UpdateCommand.Create(context),
            DbCommand.Create(context),
            TestFileCommand.Create(context),
            ServiceCommand.Create(context),
            SelfUpdateCommand.Create(context),
            WebCommand.Create(context),
        };

        ParseResult parseResult = root.Parse(args);
        var configuration = new InvocationConfiguration
        {
            Output = context.Out,
            Error = context.Error,
        };

        return await parseResult.InvokeAsync(configuration, cancellationToken);
    }
}
