using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Engines.Hash;

namespace Kalkan.Cli.Commands;

/// <summary>
/// <c>kalkan testfile</c>: Kalkan'a özgü zararsız test dosyasını üretir.
/// </summary>
/// <remarks>
/// EICAR dosyasını Windows Defender anında kaldırdığı için uçtan uca deneme her zaman mümkün değildir.
/// Bu dosyayı hiçbir antivirüs tanımaz; yalnızca Kalkan "Kalkan.Test.HarmlessSignature" olarak tespit eder.
/// </remarks>
internal static class TestFileCommand
{
    /// <summary>Klasör verildiğinde kullanılan dosya adı.</summary>
    public const string DefaultFileName = "kalkan-test-signature.txt";

    public static Command Create(CliContext context)
    {
        var path = new Argument<string>("yol")
        {
            Description = "Dosya yolu veya klasör (varsayılan: geçerli klasör).",
            DefaultValueFactory = _ => ".",
        };
        var force = new Option<bool>("--force") { Description = "Mevcut dosyanın üzerine yaz." };

        var command = new Command("testfile", "Tespit hattını sınamak için zararsız bir test dosyası oluşturur.") { path, force };
        command.SetAction((parseResult, cancellationToken) =>
            RunAsync(context, parseResult.GetValue(path)!, parseResult.GetValue(force), cancellationToken));
        return command;
    }

    internal static async Task<int> RunAsync(CliContext context, string path, bool force, CancellationToken cancellationToken)
    {
        string target;
        try
        {
            target = Path.GetFullPath(path);
            if (Directory.Exists(target))
            {
                target = Path.Combine(target, DefaultFileName);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            await context.Error.WriteLineAsync($"Hata: geçersiz yol: {ex.Message}");
            return ExitCodes.Error;
        }

        if (File.Exists(target) && !force)
        {
            await context.Error.WriteLineAsync($"Hata: dosya zaten var: {target} (üzerine yazmak için --force).");
            return ExitCodes.Error;
        }

        try
        {
            await File.WriteAllBytesAsync(target, BuiltInSignatures.HarmlessTestBytes, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await context.Error.WriteLineAsync($"Hata: dosya yazılamadı: {ex.Message}");
            return ExitCodes.Error;
        }

        await context.Out.WriteLineAsync($"Zararsız test dosyası oluşturuldu: {target}");
        await context.Out.WriteLineAsync($"Taramak için: kalkan scan \"{target}\"");
        await context.Out.WriteLineAsync($"Beklenen tespit: {BuiltInSignatures.HarmlessTestThreatName}");
        return ExitCodes.Clean;
    }
}
