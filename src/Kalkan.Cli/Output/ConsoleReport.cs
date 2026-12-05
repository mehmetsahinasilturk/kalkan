using Kalkan.Core.Scanning;
using Kalkan.Storage.History;

namespace Kalkan.Cli.Output;

/// <summary>Tarama özetini insan tarafından okunabilir biçimde yazar.</summary>
internal static class ConsoleReport
{
    private const int DefaultIssueLimit = 20;
    private const string Rule = "────────────────────────────────────────────────────────";

    public static void Write(
        TextWriter output,
        ScanSummary summary,
        IReadOnlyList<string> engineDescriptions,
        IReadOnlyDictionary<string, ThreatOutcome> outcomes,
        bool quarantineRequested,
        bool showAllIssues,
        bool useColor)
    {
        output.WriteLine();
        output.WriteLine("Kalkan tarama raporu");
        output.WriteLine(Rule);
        output.WriteLine($"Taranan dosya   : {DisplayFormat.Number(summary.FilesScanned)}");
        output.WriteLine($"Atlanan dosya   : {DisplayFormat.Number(summary.FilesSkipped)}");
        output.WriteLine($"Taranan veri    : {DisplayFormat.Bytes(summary.BytesScanned)}");
        output.WriteLine($"Süre            : {DisplayFormat.Duration(summary.Duration)}");
        output.WriteLine($"Motorlar        : {string.Join(", ", engineDescriptions)}");
        if (summary.EngineErrors > 0)
        {
            output.WriteLine($"Motor hataları  : {DisplayFormat.Number(summary.EngineErrors)}");
        }

        output.Write("Sonuç           : ");
        if (summary.HasThreats)
        {
            WriteColored(output, $"TEHDİT BULUNDU ({summary.Threats.Count})", ConsoleColor.Red, useColor);
        }
        else if (summary.WasCancelled)
        {
            WriteColored(output, "İPTAL EDİLDİ (tarama tamamlanmadı)", ConsoleColor.Yellow, useColor);
        }
        else
        {
            WriteColored(output, "TEMİZ", ConsoleColor.Green, useColor);
        }

        output.WriteLine();

        if (summary.HasThreats)
        {
            output.WriteLine();
            output.WriteLine("Tehditler");
            output.WriteLine(Rule);
            foreach (FileScanResult threat in summary.Threats)
            {
                WriteColored(output, $"[{DisplayFormat.Severity(threat.MaxSeverity)}] ", ConsoleColor.Red, useColor);
                output.WriteLine($"{threat.ThreatName} ({DisplayFormat.Verdict(threat.Verdict)})");
                output.WriteLine($"    Yol     : {threat.Path}");
                output.WriteLine($"    SHA-256 : {threat.Sha256}");
                output.WriteLine($"    Motor   : {threat.PrimaryDetection?.EngineName ?? string.Join(", ", threat.Findings.Where(f => f.Result.Kind == Core.Engines.EngineResultKind.Suspicious).Select(f => f.EngineName))}");
                foreach (string reason in threat.Findings.SelectMany(f => f.Result.Reasons ?? []).Take(5))
                {
                    output.WriteLine($"    Gerekçe : {reason}");
                }

                if (threat.Trust is { } trust && trust.Level != Core.Trust.TrustLevel.Unknown)
                {
                    output.WriteLine($"    İmza    : {DisplayFormat.Trust(trust)}");
                }

                if (threat.Note is { } note)
                {
                    output.WriteLine($"    Not     : {note}");
                }
                ThreatOutcome outcome = outcomes.GetValueOrDefault(threat.Path) ?? new ThreatOutcome(ThreatAction.Reported);
                output.WriteLine($"    İşlem   : {DisplayFormat.Action(outcome)}");
            }

            output.WriteLine();
            if (!quarantineRequested)
            {
                output.WriteLine("Dosyalar yerinde bırakıldı. Karantinaya almak için taramayı --quarantine ile tekrarlayın.");
            }
            else if (outcomes.Values.Any(o => o.Action == ThreatAction.Quarantined))
            {
                output.WriteLine("Karantinadaki dosyalar: kalkan quarantine list  |  geri yükleme: kalkan quarantine restore <kimlik>");
            }
        }

        if (summary.TotalIssues > 0)
        {
            int limit = showAllIssues ? summary.Issues.Count : Math.Min(DefaultIssueLimit, summary.Issues.Count);
            output.WriteLine();
            output.WriteLine($"Atlanan öğeler ve uyarılar (gösterilen {limit} / toplam {DisplayFormat.Number(summary.TotalIssues)})");
            output.WriteLine(Rule);
            foreach (ScanIssue issue in summary.Issues.Take(limit))
            {
                output.WriteLine($"  {issue.Path}");
                output.WriteLine($"      {issue.Message}");
            }

            if (!showAllIssues && summary.TotalIssues > limit)
            {
                output.WriteLine("  (Tamamı için --verbose kullanın; ayrıntılar günlük dosyasında.)");
            }
        }
    }

    private static void WriteColored(TextWriter output, string text, ConsoleColor color, bool useColor)
    {
        if (!useColor)
        {
            output.Write(text);
            return;
        }

        ConsoleColor previous = Console.ForegroundColor;
        Console.ForegroundColor = color;
        output.Write(text);
        output.Flush();
        Console.ForegroundColor = previous;
    }
}
