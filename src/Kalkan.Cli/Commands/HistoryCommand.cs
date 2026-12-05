using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Cli.Output;
using Kalkan.Storage;
using Kalkan.Storage.History;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan history</c>: geçmiş taramaları ve bulunan tehditleri gösterir.</summary>
internal static class HistoryCommand
{
    public static Command Create(CliContext context)
    {
        var limit = new Option<int>("--limit", "-n")
        {
            Description = "Gösterilecek tarama sayısı (1-1000).",
            DefaultValueFactory = _ => 10,
        };
        var id = new Option<long?>("--id") { Description = "Bu taramanın tehditlerini ayrıntılı göster." };

        var command = new Command("history", "Tarama geçmişini gösterir.") { limit, id };
        command.SetAction((parseResult, _) => RunAsync(context, parseResult.GetValue(limit), parseResult.GetValue(id)));
        return command;
    }

    internal static async Task<int> RunAsync(CliContext context, int limit, long? scanId)
    {
        if (limit is < 1 or > 1000)
        {
            await context.Error.WriteLineAsync("Hata: --limit 1 ile 1000 arasında olmalıdır.");
            return ExitCodes.Error;
        }

        if (!DbCommand.TryOpen(context, out KalkanDatabase? database))
        {
            return ExitCodes.Error;
        }

        var store = new ScanHistoryStore(database);
        if (scanId is { } idValue)
        {
            IReadOnlyList<ScanHistoryThreat> threats = store.GetThreats(idValue);
            if (threats.Count == 0)
            {
                await context.Out.WriteLineAsync($"#{idValue} taramasında tehdit kaydı yok.");
                return ExitCodes.Clean;
            }

            foreach (ScanHistoryThreat threat in threats)
            {
                await context.Out.WriteLineAsync($"[{DisplayFormat.Severity(threat.Severity)}] {threat.ThreatName} ({threat.Engine ?? "-"})");
                await context.Out.WriteLineAsync($"    Yol    : {threat.Path}");
                await context.Out.WriteLineAsync($"    İşlem  : {DisplayFormat.Action(new ThreatOutcome(threat.Action))}");
            }

            return ExitCodes.Clean;
        }

        IReadOnlyList<ScanHistoryEntry> entries = store.ListRecent(limit);
        if (entries.Count == 0)
        {
            await context.Out.WriteLineAsync("Henüz tarama kaydı yok.");
            return ExitCodes.Clean;
        }

        await context.Out.WriteLineAsync($"{"#",-6} {"Tarih",-16} {"Süre",-9} {"Dosya",10} {"Tehdit",7}  Kökler");
        foreach (ScanHistoryEntry entry in entries)
        {
            string threats = entry.ThreatCount > 0 ? entry.ThreatCount.ToString(DisplayFormat.Culture) : "-";
            string cancelled = entry.WasCancelled ? " (iptal)" : string.Empty;
            await context.Out.WriteLineAsync(
                $"{entry.Id,-6} {DisplayFormat.Timestamp(entry.StartedAt),-16} {DisplayFormat.Duration(entry.Duration),-9} {DisplayFormat.Number(entry.FilesScanned),10} {threats,7}  {entry.Roots}{cancelled}");
        }

        await context.Out.WriteLineAsync("Ayrıntı için: kalkan history --id <#>");
        return ExitCodes.Clean;
    }
}
