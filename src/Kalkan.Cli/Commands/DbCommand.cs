using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Cli.Output;
using Kalkan.Engines.Hash;
using Kalkan.Storage;
using Kalkan.Storage.Signatures;
using Microsoft.Data.Sqlite;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan db</c>: kalıcı hash imza veritabanını (SQLite) yönetir.</summary>
internal static class DbCommand
{
    public static Command Create(CliContext context)
    {
        var info = new Command("info", "İmza veritabanının durumunu gösterir.");
        info.SetAction((_, _) => InfoAsync(context));

        var file = new Argument<string>("dosya") { Description = "İçe aktarılacak hash listesi (satır başına: sha256[;ad[;seviye]])." };
        var import = new Command("import", "Bir hash listesini doğrulayıp veritabanına ekler.") { file };
        import.SetAction((parseResult, _) => ImportAsync(context, parseResult.GetValue(file)!));

        var source = new Argument<string>("kaynak") { Description = "Silinecek kaynak etiketi (db info çıktısındaki ad, ör. user:liste.txt)." };
        var remove = new Command("remove", "Bir kaynağa ait tüm hash imzalarını veritabanından çıkarır.") { source };
        remove.SetAction((parseResult, _) => RemoveAsync(context, parseResult.GetValue(source)!));

        return new Command("db", "Hash imza veritabanı işlemleri.") { info, import, remove };
    }

    internal static async Task<int> InfoAsync(CliContext context)
    {
        if (!TryOpen(context, out KalkanDatabase? database))
        {
            return ExitCodes.Error;
        }

        var store = new HashSignatureStore(database);
        IReadOnlyDictionary<string, int> bySource = store.CountBySource();
        int builtIn = BuiltInSignatures.All.Count;

        await context.Out.WriteLineAsync($"Veritabanı   : {database.FilePath}");
        await context.Out.WriteLineAsync($"Toplam imza  : {DisplayFormat.Number(builtIn + bySource.Values.Sum())}");
        await context.Out.WriteLineAsync($"  {BuiltInSignatures.Source,-30} {DisplayFormat.Number(builtIn),10}");
        foreach ((string name, int count) in bySource)
        {
            await context.Out.WriteLineAsync($"  {name,-30} {DisplayFormat.Number(count),10}");
        }

        return ExitCodes.Clean;
    }

    internal static async Task<int> ImportAsync(CliContext context, string sourcePath)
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

        // Önce yalnızca doğrula: hiç geçerli satırı olmayan dosya veritabanına dokunmamalı.
        HashImportResult validation;
        try
        {
            validation = new HashDatabaseBuilder().ImportFile(fullSource);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            await context.Error.WriteLineAsync($"Hata: dosya okunamadı: {ex.Message}");
            return ExitCodes.Error;
        }

        if (validation.Added == 0)
        {
            await context.Error.WriteLineAsync("Hata: dosyada geçerli bir SHA-256 kaydı bulunamadı.");
            foreach (string sample in validation.InvalidSamples)
            {
                await context.Error.WriteLineAsync($"  {sample}");
            }

            return ExitCodes.Error;
        }

        if (validation.Invalid > 0)
        {
            await context.Error.WriteLineAsync($"Uyarı: {validation.Invalid} geçersiz satır atlanacak:");
            foreach (string sample in validation.InvalidSamples)
            {
                await context.Error.WriteLineAsync($"  {sample}");
            }
        }

        if (!TryOpen(context, out KalkanDatabase? database))
        {
            return ExitCodes.Error;
        }

        HashImportResult result;
        try
        {
            result = new HashSignatureStore(database).ImportFile(fullSource);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SqliteException)
        {
            await context.Error.WriteLineAsync($"Hata: içe aktarma başarısız, veritabanı değişmedi: {ex.Message}");
            return ExitCodes.Error;
        }

        await context.Out.WriteLineAsync(
            $"{DisplayFormat.Number(result.Added)} imza eklendi, {DisplayFormat.Number(result.Duplicates)} zaten kayıtlıydı (kaynak: user:{Path.GetFileName(fullSource)}).");
        return ExitCodes.Clean;
    }

    internal static async Task<int> RemoveAsync(CliContext context, string source)
    {
        if (!TryOpen(context, out KalkanDatabase? database))
        {
            return ExitCodes.Error;
        }

        int removed = new HashSignatureStore(database).RemoveSource(source);
        if (removed == 0)
        {
            await context.Error.WriteLineAsync($"Hata: '{source}' kaynağına ait imza yok (kaynaklar için: kalkan db info).");
            return ExitCodes.Error;
        }

        await context.Out.WriteLineAsync($"{DisplayFormat.Number(removed)} imza silindi (kaynak: {source}).");
        return ExitCodes.Clean;
    }

    internal static bool TryOpen(CliContext context, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out KalkanDatabase? database)
    {
        try
        {
            database = KalkanDatabase.Open(context.Paths.DatabasePath);
            return true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or SqliteException or IOException or UnauthorizedAccessException)
        {
            context.Error.WriteLine($"Hata: veritabanı açılamadı: {ex.Message}");
            database = null;
            return false;
        }
    }
}
