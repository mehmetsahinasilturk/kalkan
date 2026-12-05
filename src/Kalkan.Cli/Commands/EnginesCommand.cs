using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Core.Engines;
using Kalkan.Storage;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan engines</c>: motorların durumunu (çalışıyor mu, sürüm, kural/imza sayısı) gösterir.</summary>
internal static class EnginesCommand
{
    public static Command Create(CliContext context)
    {
        var clamd = new Option<string?>("--clamd") { Description = "clamd adresi (varsayılan 127.0.0.1:3310)." };
        var require = new Option<string[]>("--require")
        {
            Description = "Bu motorlardan biri çalışmıyorsa hata koduyla çık (ör. --require ClamAV --require YARA). CI ve kurulum kontrolü için.",
        };

        var command = new Command("engines", "Tarama motorlarının durumunu gösterir.") { clamd, require };
        command.SetAction((parseResult, cancellationToken) => RunAsync(
            context, parseResult.GetValue(clamd), parseResult.GetValue(require) ?? [], cancellationToken));
        return command;
    }

    internal static async Task<int> RunAsync(CliContext context, string? clamdEndpoint, IReadOnlyList<string> required, CancellationToken cancellationToken)
    {
        if (!DbCommand.TryOpen(context, out KalkanDatabase? database))
        {
            return ExitCodes.Error;
        }

        EngineSetup setup;
        try
        {
            setup = EngineSetup.Create(context.Paths, context.GetEnvironmentVariable, database, new EngineSelection(ClamdEndpoint: clamdEndpoint));
        }
        catch (ArgumentException ex)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }

        using (setup)
        {
            var failed = new List<string>();
            foreach (IScanEngine engine in setup.Engines)
            {
                try
                {
                    await engine.InitializeAsync(cancellationToken);
                    await context.Out.WriteLineAsync($"[ OK ] {setup.Describe([engine])[0]}");
                }
                catch (Exception ex) when (ex is InvalidOperationException)
                {
                    failed.Add(engine.Name);
                    await context.Out.WriteLineAsync($"[KAPALI] {engine.Name}: {ex.Message}");
                }
            }

            if (setup.Yara is { CompileIssues.Count: > 0 } yara)
            {
                foreach (var issue in yara.CompileIssues)
                {
                    await context.Out.WriteLineAsync($"         YARA derleme hatası: {issue.Origin}: {issue.Message}");
                }
            }

            string[] missing = [.. required.Where(r => failed.Contains(r, StringComparer.OrdinalIgnoreCase)
                || !setup.Engines.Any(e => string.Equals(e.Name, r, StringComparison.OrdinalIgnoreCase)))];
            if (missing.Length > 0)
            {
                await context.Error.WriteLineAsync($"Hata: gerekli motor(lar) çalışmıyor: {string.Join(", ", missing)}");
                return ExitCodes.Error;
            }

            return ExitCodes.Clean;
        }
    }
}
