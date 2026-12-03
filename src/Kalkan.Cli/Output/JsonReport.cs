using System.Text.Json;
using System.Text.Json.Serialization;
using Kalkan.Core.Scanning;

namespace Kalkan.Cli.Output;

/// <summary>Tarama özetini makine tarafından okunabilir JSON olarak yazar (betikler ve ileride UI/servis için).</summary>
internal static class JsonReport
{
    private static readonly JsonSerializerOptions s_options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    public static void Write(TextWriter output, ScanSummary summary, IEnumerable<string> engineNames, int signatureCount)
    {
        var document = new JsonScanReport(
            SchemaVersion: 1,
            StartedAt: summary.StartedAt,
            DurationMs: (long)summary.Duration.TotalMilliseconds,
            Cancelled: summary.WasCancelled,
            Engines: [.. engineNames],
            HashSignatureCount: signatureCount,
            FilesScanned: summary.FilesScanned,
            FilesSkipped: summary.FilesSkipped,
            BytesScanned: summary.BytesScanned,
            EngineErrors: summary.EngineErrors,
            Threats: [.. summary.Threats.Select(t => new JsonThreat(
                t.Path,
                t.Sha256?.ToString(),
                t.Verdict.ToString(),
                t.ThreatName,
                t.MaxSeverity.ToString(),
                t.PrimaryDetection?.EngineName))],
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
        int HashSignatureCount,
        long FilesScanned,
        long FilesSkipped,
        long BytesScanned,
        long EngineErrors,
        IReadOnlyList<JsonThreat> Threats,
        long TotalIssues,
        IReadOnlyList<JsonIssue> Issues);

    internal sealed record JsonThreat(string Path, string? Sha256, string Verdict, string? ThreatName, string Severity, string? Engine);

    internal sealed record JsonIssue(string Path, string Message);
}
