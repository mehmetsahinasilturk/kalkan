using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Core.Hashing;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan hash</c>: dosyaların SHA-256 özetini yazdırır (sha256sum biçiminde).</summary>
internal static class HashCommand
{
    public static Command Create(CliContext context)
    {
        var files = new Argument<string[]>("dosyalar")
        {
            Description = "Özeti hesaplanacak dosyalar.",
            Arity = ArgumentArity.OneOrMore,
        };

        var command = new Command("hash", "Dosyaların SHA-256 özetini yazdırır.") { files };
        command.SetAction((parseResult, cancellationToken) =>
            RunAsync(context, parseResult.GetValue(files) ?? [], cancellationToken));
        return command;
    }

    internal static async Task<int> RunAsync(CliContext context, IReadOnlyList<string> files, CancellationToken cancellationToken)
    {
        var hasher = new StreamingSha256Hasher();
        int exitCode = ExitCodes.Clean;

        foreach (string file in files)
        {
            try
            {
                string fullPath = Path.GetFullPath(file);
                await using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                Sha256Hash hash = await hasher.ComputeSha256Async(stream, cancellationToken);
                await context.Out.WriteLineAsync($"{hash}  {fullPath}");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                await context.Error.WriteLineAsync($"Hata: {file}: {ex.Message}");
                exitCode = ExitCodes.Error;
            }
        }

        return exitCode;
    }
}
