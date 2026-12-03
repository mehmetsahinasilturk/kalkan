using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Cli.Output;
using Kalkan.Engines.Hash;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan db</c>: hash imza veritabanını yönetir.</summary>
internal static class DbCommand
{
    public static Command Create(CliContext context)
    {
        var info = new Command("info", "İmza veritabanının durumunu gösterir.");
        info.SetAction((_, _) => InfoAsync(context));

        var file = new Argument<string>("dosya") { Description = "İçe aktarılacak hash listesi (satır başına: sha256[;ad[;seviye]])." };
        var force = new Option<bool>("--force") { Description = "Aynı adlı mevcut listenin üzerine yaz." };
        var import = new Command("import", "Bir hash listesini doğrulayıp imza klasörüne ekler.") { file, force };
        import.SetAction((parseResult, _) => ImportAsync(context, parseResult.GetValue(file)!, parseResult.GetValue(force)));

        return new Command("db", "Hash imza veritabanı işlemleri.") { info, import };
    }

    internal static async Task<int> InfoAsync(CliContext context)
    {
        SignatureLoadResult load = SignatureLoader.Load(context.Paths, []);

        await context.Out.WriteLineAsync($"İmza klasörü : {context.Paths.SignaturesDirectory}");
        await context.Out.WriteLineAsync($"Toplam imza  : {DisplayFormat.Number(load.Database.Count)}");
        foreach ((string source, int count) in load.Database.CountBySource().OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
        {
            await context.Out.WriteLineAsync($"  {source,-30} {DisplayFormat.Number(count),10}");
        }

        foreach (SignatureFileLoad file in load.Files)
        {
            string status = file.Error ?? $"{file.Result!.Added} eklendi, {file.Result.Duplicates} tekrar, {file.Result.Invalid} geçersiz";
            await context.Out.WriteLineAsync($"  - {Path.GetFileName(file.FilePath)}: {status}");
        }

        return ExitCodes.Clean;
    }

    internal static async Task<int> ImportAsync(CliContext context, string sourcePath, bool force)
    {
        string fullSource;
        try
        {
            fullSource = Path.GetFullPath(sourcePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            await context.Error.WriteLineAsync($"Hata: geçersiz yol: {ex.Message}");
            return ExitCodes.Error;
        }

        if (!File.Exists(fullSource))
        {
            await context.Error.WriteLineAsync($"Hata: dosya bulunamadı: {fullSource}");
            return ExitCodes.Error;
        }

        // Önce doğrula: hatalı bir dosya imza klasörüne hiç girmemeli.
        HashImportResult result;
        try
        {
            result = new HashDatabaseBuilder().ImportFile(fullSource);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await context.Error.WriteLineAsync($"Hata: dosya okunamadı: {ex.Message}");
            return ExitCodes.Error;
        }

        if (result.Added == 0)
        {
            await context.Error.WriteLineAsync("Hata: dosyada geçerli bir SHA-256 kaydı bulunamadı.");
            foreach (string sample in result.InvalidSamples)
            {
                await context.Error.WriteLineAsync($"  {sample}");
            }

            return ExitCodes.Error;
        }

        if (result.Invalid > 0)
        {
            await context.Error.WriteLineAsync($"Uyarı: {result.Invalid} geçersiz satır tarama sırasında yok sayılacak:");
            foreach (string sample in result.InvalidSamples)
            {
                await context.Error.WriteLineAsync($"  {sample}");
            }
        }

        Directory.CreateDirectory(context.Paths.SignaturesDirectory);
        string destination = Path.Combine(context.Paths.SignaturesDirectory, Path.GetFileNameWithoutExtension(fullSource) + ".txt");

        if (!string.Equals(destination, fullSource, StringComparison.OrdinalIgnoreCase))
        {
            if (File.Exists(destination) && !force)
            {
                await context.Error.WriteLineAsync($"Hata: aynı adlı liste zaten var: {destination} (üzerine yazmak için --force).");
                return ExitCodes.Error;
            }

            File.Copy(fullSource, destination, overwrite: force);
        }

        await context.Out.WriteLineAsync($"{DisplayFormat.Number(result.Added)} imza içe aktarıldı ({result.Duplicates} tekrar) -> {destination}");
        return ExitCodes.Clean;
    }
}
