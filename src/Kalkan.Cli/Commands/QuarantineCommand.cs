using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Cli.Output;
using Kalkan.Storage;
using Kalkan.Storage.Quarantine;
using Microsoft.Data.Sqlite;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan quarantine</c>: karantina kasasını listeler, geri yükler ve (onayla) kalıcı olarak siler.</summary>
/// <remarks>
/// Geri alınamaz veya riskli işlemler (kalıcı silme, zararlı dosyayı geri yükleme) her zaman açık onay ister:
/// etkileşimli konsolda "evet" yazılır, betiklerde <c>--yes</c> verilir. Onay yoksa işlem yapılmaz.
/// </remarks>
internal static class QuarantineCommand
{
    public static Command Create(CliContext context)
    {
        var all = new Option<bool>("--all", "-a") { Description = "Geri yüklenmiş ve silinmiş kayıtları da göster." };
        var list = new Command("list", "Karantinadaki dosyaları listeler.") { all };
        list.SetAction((parseResult, _) => ListAsync(context, parseResult.GetValue(all)));

        var restoreId = new Argument<string>("kimlik") { Description = "Öğe kimliği (list çıktısındaki 8 karakter yeterli)." };
        var to = new Option<string?>("--to") { Description = "Özgün konum yerine bu yola geri yükle." };
        var overwrite = new Option<bool>("--overwrite") { Description = "Hedefte dosya varsa üzerine yaz." };
        var restoreYes = new Option<bool>("--yes", "-y") { Description = "Onay sorma (betikler için)." };
        var restore = new Command("restore", "Dosyayı karantinadan geri yükler.") { restoreId, to, overwrite, restoreYes };
        restore.SetAction((parseResult, cancellationToken) => RestoreAsync(
            context,
            parseResult.GetValue(restoreId)!,
            parseResult.GetValue(to),
            parseResult.GetValue(overwrite),
            parseResult.GetValue(restoreYes),
            cancellationToken));

        var deleteId = new Argument<string>("kimlik") { Description = "Öğe kimliği." };
        var deleteYes = new Option<bool>("--yes", "-y") { Description = "Onay sorma (betikler için). Silme geri alınamaz." };
        var delete = new Command("delete", "Karantinadaki dosyayı KALICI olarak siler (geri alınamaz).") { deleteId, deleteYes };
        delete.SetAction((parseResult, _) => DeleteAsync(context, parseResult.GetValue(deleteId)!, parseResult.GetValue(deleteYes)));

        return new Command("quarantine", "Karantina kasası işlemleri.") { list, restore, delete };
    }

    internal static async Task<int> ListAsync(CliContext context, bool includeInactive)
    {
        if (!TryOpenVault(context, out QuarantineVault? vault))
        {
            return ExitCodes.Error;
        }

        IReadOnlyList<QuarantineItem> items = vault.List(includeInactive);
        if (items.Count == 0)
        {
            await context.Out.WriteLineAsync(includeInactive ? "Karantina kaydı yok." : "Karantinada dosya yok.");
            return ExitCodes.Clean;
        }

        await context.Out.WriteLineAsync($"{"Kimlik",-9} {"Tarih",-16} {"Durum",-13} {"Boyut",9}  Tehdit / Özgün yol");
        foreach (QuarantineItem item in items)
        {
            await context.Out.WriteLineAsync(
                $"{item.ShortId,-9} {DisplayFormat.Timestamp(item.QuarantinedAt),-16} {DisplayFormat.QuarantineStatus(item.Status),-13} {DisplayFormat.Bytes(item.Length),9}  {item.ThreatName}");
            await context.Out.WriteLineAsync($"{string.Empty,-50}{item.OriginalPath}");
        }

        return ExitCodes.Clean;
    }

    internal static async Task<int> RestoreAsync(
        CliContext context, string id, string? destination, bool overwrite, bool yes, CancellationToken cancellationToken)
    {
        if (!TryOpenVault(context, out QuarantineVault? vault))
        {
            return ExitCodes.Error;
        }

        QuarantineItem? item;
        try
        {
            item = vault.Find(id);
        }
        catch (QuarantineException ex)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }

        if (item is null)
        {
            await context.Error.WriteLineAsync($"Hata: karantina öğesi bulunamadı: {id}");
            return ExitCodes.Error;
        }

        string target = destination ?? item.OriginalPath;
        if (!yes)
        {
            await context.Out.WriteLineAsync($"UYARI: Bu dosya '{item.ThreatName}' olarak tespit edilmişti. Geri yüklenirse yeniden çalıştırılabilir hale gelir.");
            if (!await context.ConfirmAsync($"'{target}' konumuna geri yüklensin mi?"))
            {
                await context.Error.WriteLineAsync("İptal edildi: onay verilmedi (betiklerde --yes kullanın).");
                return ExitCodes.Error;
            }
        }

        try
        {
            string restored = await vault.RestoreAsync(item.Id, destination, overwrite, cancellationToken);
            await context.Out.WriteLineAsync($"Geri yüklendi: {restored}");
            return ExitCodes.Clean;
        }
        catch (Exception ex) when (ex is QuarantineException or IOException or UnauthorizedAccessException)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }
    }

    internal static async Task<int> DeleteAsync(CliContext context, string id, bool yes)
    {
        if (!TryOpenVault(context, out QuarantineVault? vault))
        {
            return ExitCodes.Error;
        }

        QuarantineItem? item;
        try
        {
            item = vault.Find(id);
        }
        catch (QuarantineException ex)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }

        if (item is null)
        {
            await context.Error.WriteLineAsync($"Hata: karantina öğesi bulunamadı: {id}");
            return ExitCodes.Error;
        }

        if (!yes && !await context.ConfirmAsync(
                $"'{item.OriginalPath}' ({item.ThreatName}) KALICI olarak silinecek ve geri alınamayacak. Devam edilsin mi?"))
        {
            await context.Error.WriteLineAsync("İptal edildi: onay verilmedi (betiklerde --yes kullanın). Dosya karantinada kalmaya devam ediyor.");
            return ExitCodes.Error;
        }

        try
        {
            vault.Delete(item.Id);
            await context.Out.WriteLineAsync($"Kalıcı olarak silindi: {item.ShortId} ({item.OriginalPath})");
            return ExitCodes.Clean;
        }
        catch (QuarantineException ex)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }
    }

    private static bool TryOpenVault(CliContext context, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out QuarantineVault? vault)
    {
        vault = null;
        if (!DbCommand.TryOpen(context, out KalkanDatabase? database))
        {
            return false;
        }

        try
        {
            vault = new QuarantineVault(context.Paths.QuarantineDirectory, database);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SqliteException)
        {
            context.Error.WriteLine($"Hata: karantina kasası açılamadı: {ex.Message}");
            return false;
        }
    }
}
