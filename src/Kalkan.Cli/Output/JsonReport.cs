using System.Text.Json;
using System.Text.Json.Serialization;
using Kalkan.Core.Scanning;
using Kalkan.Storage.History;

namespace Kalkan.Cli.Output;

/// <summary>Bir tehdit için uygulanan işlem ve ayrıntısı (karantina kimliği veya hata nedeni).</summary>
internal sealed record ThreatOutcome(ThreatAction Action, string? Detail = null);

/// <summary>Tarama özetini makine tarafından okunabilir JSON olarak yazar (betikler ve ileride UI/servis için).</summary>
/// <remarks>
/// Şema sürümü 1; sonraki aşamalarda yalnızca alan eklendi (<c>disabledEngines</c>; tehdit başına <c>action</c>,
/// <c>signature</c>, <c>publisher</c>, <c>note</c>, <c>reasons</c>),
/// mevcut alanlar değişmedi.
/// </remarks>
internal static class JsonReport
{
    private static readonly JsonSerializerOptions s_options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    public static void Write(
        TextWriter output,
        ScanSummary summary,
        IEnumerable<string> engineNames,
        IEnumerable<(string Engine, string Reason)> disabledEngines,
        int signatureCount,
        IReadOnlyDictionary<string, ThreatOutcome> outcomes)
    {
        var document = new JsonScanReport(
            SchemaVersion: 1,
            StartedAt: summary.StartedAt,
            DurationMs: (long)summary.Duration.TotalMilliseconds,
            Cancelled: summary.WasCancelled,
            Engines: [.. engineNames],
            DisabledEngines: [.. disabledEngines.Select(d => new JsonDisabledEngine(d.Engine, d.Reason))],
            HashSignatureCount: signatureCount,
            FilesScanned: summary.FilesScanned,
            FilesSkipped: summary.FilesSkipped,
            BytesScanned: summary.BytesScanned,
            EngineErrors: summary.EngineErrors,
            Threats: [.. summary.Threats.Select(t =>
            {
                ThreatOutcome outcome = outcomes.GetValueOrDefault(t.Path) ?? new ThreatOutcome(ThreatAction.Reported);
                return new JsonThreat(
                    t.Path,
                    t.Sha256?.ToString(),
                    t.Verdict.ToString(),
                    t.ThreatName,
                    t.MaxSeverity.ToString(),
                    t.PrimaryDetection?.EngineName,
                    outcome.Action,
                    outcome.Detail,
                    t.Trust?.Level.ToString(),
                    t.Trust?.Publisher,
                    t.Note,
                    [.. t.Findings.SelectMany(f => f.Result.Reasons ?? [])]);
            })],
            TotalIssues: summary.TotalIssues,
            Issues: [.. summary.Issues.Select(i => new JsonIssue(i.Path, i.Message))]);

        output.WriteLine(JsonSerializer.Serialize(document, s_options));
    }

    internal sealed record JsonScanReport(
        int SchemaVersion,
        DateTimeOffset StartedAt,
        long DurationMs,
        bool Cancelled,
        IReadOnlyList<string> Engines,
        IReadOnlyList<JsonDisabledEngine> DisabledEngines,
        int HashSignatureCount,
        long FilesScanned,
        long FilesSkipped,
        long BytesScanned,
        long EngineErrors,
        IReadOnlyList<JsonThreat> Threats,
        long TotalIssues,
        IReadOnlyList<JsonIssue> Issues);

    internal sealed record JsonDisabledEngine(string Engine, string Reason);

    internal sealed record JsonThreat(
        string Path,
        string? Sha256,
        string Verdict,
        string? ThreatName,
        string Severity,
        string? Engine,
        ThreatAction Action,
        string? ActionDetail,
        string? Signature,
        string? Publisher,
        string? Note,
        IReadOnlyList<string> Reasons);

    internal sealed record JsonIssue(string Path, string Message);
}
