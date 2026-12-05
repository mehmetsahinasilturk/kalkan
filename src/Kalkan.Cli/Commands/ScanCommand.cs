using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Cli.Output;
using Kalkan.Core.Detection;
using Kalkan.Core.Hashing;
using Kalkan.Core.IO;
using Kalkan.Core.Scanning;
using Kalkan.Core.Trust;
using Kalkan.Engines.Trust;
using Kalkan.Storage;
using Kalkan.Storage.History;
using Kalkan.Storage.Quarantine;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan scan</c>: dosya ve klasörleri tarar.</summary>
internal static partial class ScanCommand
{
    private const long BytesPerMegabyte = 1024L * 1024;

    public static Command Create(CliContext context)
    {
        var paths = new Argument<string[]>("yollar")
        {
            Description = "Taranacak dosya veya klasörler.",
            Arity = ArgumentArity.OneOrMore,
        };
        var json = new Option<bool>("--json")
        {
            Description = "Sonucu JSON olarak yaz (betikler için).",
        };
        var quarantine = new Option<bool>("--quarantine", "-q")
        {
            Description = "Zararlı bulunan dosyaları şifreli karantinaya taşı (şüpheliler yalnızca raporlanır; Windows klasörüne dokunulmaz).",
        };
        var threads = new Option<int>("--threads", "-t")
        {
            Description = "Aynı anda taranacak dosya sayısı (1-64).",
            DefaultValueFactory = _ => ScanOptions.DefaultParallelism,
        };
        var maxSize = new Option<long>("--max-size")
        {
            Description = "MB cinsinden dosya boyutu sınırı; daha büyük dosyalar atlanır (0 = sınırsız).",
            DefaultValueFactory = _ => ScanOptions.DefaultMaxFileSizeBytes / BytesPerMegabyte,
        };
        var hashDb = new Option<string[]>("--hashdb")
        {
            Description = "Yalnızca bu tarama için ek hash listesi (birden çok kez verilebilir).",
        };
        var rules = new Option<string[]>("--rules")
        {
            Description = "Yalnızca bu tarama için ek YARA kural dosyası (birden çok kez verilebilir).",
        };
        var clamd = new Option<string?>("--clamd")
        {
            Description = $"clamd adresi (yalnızca bu bilgisayar; varsayılan 127.0.0.1:3310 veya {EngineSetup.ClamdVariable}).",
        };
        var noClamAv = new Option<bool>("--no-clamav") { Description = "ClamAV motorunu kullanma." };
        var noYara = new Option<bool>("--no-yara") { Description = "YARA motorunu kullanma." };
        var noHeuristic = new Option<bool>("--no-heuristic") { Description = "PE sezgisel analizini kullanma." };
        var exclude = new Option<string[]>("--exclude", "-x")
        {
            Description = "Hariç tutulacak klasör veya dosya (birden çok kez verilebilir).",
        };
        var excludeExt = new Option<string[]>("--exclude-ext")
        {
            Description = "Hariç tutulacak uzantı, ör. .iso (birden çok kez verilebilir).",
        };
        var followLinks = new Option<bool>("--follow-links")
        {
            Description = "Junction ve sembolik bağlantı klasörlerine de gir (döngü korumalı).",
        };
        var verbose = new Option<bool>("--verbose", "-v")
        {
            Description = "Tüm uyarıları göster ve ayrıntılı günlük tut.",
        };

        var command = new Command("scan", "Dosya veya klasörleri tarar.")
        {
            paths, json, quarantine, threads, maxSize, hashDb, rules, clamd, noClamAv, noYara, noHeuristic, exclude, excludeExt, followLinks, verbose,
        };

        command.SetAction((parseResult, cancellationToken) => RunAsync(
            context,
            new ScanRequest(
                Paths: parseResult.GetValue(paths) ?? [],
                Json: parseResult.GetValue(json),
                Threads: parseResult.GetValue(threads),
                MaxSizeMegabytes: parseResult.GetValue(maxSize),
                HashDbFiles: parseResult.GetValue(hashDb) ?? [],
                ExcludePaths: parseResult.GetValue(exclude) ?? [],
                ExcludeExtensions: parseResult.GetValue(excludeExt) ?? [],
                FollowLinks: parseResult.GetValue(followLinks),
                Verbose: parseResult.GetValue(verbose))
            {
                Quarantine = parseResult.GetValue(quarantine),
                RuleFiles = parseResult.GetValue(rules) ?? [],
                ClamdEndpoint = parseResult.GetValue(clamd),
                UseClamAv = !parseResult.GetValue(noClamAv),
                UseYara = !parseResult.GetValue(noYara),
                UseHeuristics = !parseResult.GetValue(noHeuristic),
            },
            cancellationToken));

        return command;
    }

    internal static async Task<int> RunAsync(CliContext context, ScanRequest request, CancellationToken cancellationToken)
    {
        if (!TryBuildOptions(context, request, out ScanOptions? options))
        {
            return ExitCodes.Error;
        }

        string? missingFile = request.HashDbFiles.Concat(request.RuleFiles).FirstOrDefault(f => !File.Exists(f));
        if (missingFile is not null)
        {
            await context.Error.WriteLineAsync($"Hata: dosya bulunamadı: {missingFile}");
            return ExitCodes.Error;
        }

        string[] missingPaths = [.. request.Paths.Where(p => !File.Exists(p) && !Directory.Exists(p))];
        if (missingPaths.Length == request.Paths.Count)
        {
            await context.Error.WriteLineAsync("Hata: verilen yolların hiçbiri bulunamadı: " + string.Join(", ", missingPaths));
            return ExitCodes.Error;
        }

        foreach (string missing in missingPaths)
        {
            await context.Error.WriteLineAsync($"Uyarı: yol bulunamadı, atlanıyor: {missing}");
        }

        using ILoggerFactory loggerFactory = CliLogging.Create(context.Paths, request.Verbose);
        ILogger logger = loggerFactory.CreateLogger("Kalkan.Cli.Scan");

        KalkanDatabase database;
        EngineSetup engines;
        try
        {
            database = KalkanDatabase.Open(context.Paths.DatabasePath);
            engines = EngineSetup.Create(context.Paths, context.GetEnvironmentVariable, database, new EngineSelection(
                request.UseClamAv, request.UseYara, request.ClamdEndpoint, request.HashDbFiles, request.RuleFiles, request.UseHeuristics));
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or SqliteException or IOException or UnauthorizedAccessException)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }

        using (engines)
        {
            foreach (string warning in engines.Warnings)
            {
                await context.Error.WriteLineAsync($"Uyarı: {warning}");
            }

            // Güven katmanı: tehdit adayı dosyaların dijital imzası (Authenticode + Windows katalog) doğrulanır.
            var orchestrator = new ScanOrchestrator(
                engines.Engines,
                new StreamingSha256Hasher(),
                loggerFactory.CreateLogger<ScanOrchestrator>(),
                new AuthenticodeTrustProvider());
            try
            {
                await orchestrator.InitializeAsync(cancellationToken);
            }
            catch (InvalidOperationException ex)
            {
                await context.Error.WriteLineAsync($"Hata: {ex.Message}");
                return ExitCodes.Error;
            }

            await ReportEngineStatusAsync(context, engines, orchestrator);
            IReadOnlyList<string> engineDescriptions = engines.Describe(orchestrator.ActiveEngines);
            LogScanStarting(logger, request.Paths, options.MaxDegreeOfParallelism, engineDescriptions);

            if (!request.Json)
            {
                await context.Out.WriteLineAsync($"Kalkan taraması başlıyor: {string.Join(", ", engineDescriptions)}; {options.MaxDegreeOfParallelism} iş parçacığı. İptal için Ctrl+C.");
            }

            ScanSummary summary;
            await using (LiveProgressPrinter? printer = context.IsInteractive && !request.Json ? new LiveProgressPrinter(context.Out) : null)
            {
                summary = await orchestrator.ScanPathsAsync(request.Paths, options, printer, cancellationToken);
            }

            IReadOnlyDictionary<string, ThreatOutcome> outcomes = request.Quarantine
                ? await QuarantineThreatsAsync(context, database, summary, logger)
                : new Dictionary<string, ThreatOutcome>();

            RecordHistory(context, database, summary, request.Paths, engineDescriptions, outcomes, logger);

            if (request.Json)
            {
                JsonReport.Write(context.Out, summary, orchestrator.ActiveEngines.Select(e => e.Name), orchestrator.DisabledEngines, engines.HashSignatureCount, outcomes);
            }
            else
            {
                ConsoleReport.Write(context.Out, summary, engineDescriptions, outcomes, request.Quarantine, request.Verbose, context.IsInteractive);
                await context.Out.WriteLineAsync($"Günlük: {context.Paths.LogsDirectory}");
            }

            if (summary.HasThreats)
            {
                return ExitCodes.ThreatsFound;
            }

            return summary.WasCancelled ? ExitCodes.Cancelled : ExitCodes.Clean;
        }
    }

    /// <summary>
    /// Kesin tespitleri karantinaya alır. Şüpheliler (yalnızca puanlı sezgi) taşınmaz: yanlış pozitif riskini
    /// kullanıcının kararına bırakmak için yalnızca raporlanır.
    /// </summary>
    private static async Task<IReadOnlyDictionary<string, ThreatOutcome>> QuarantineThreatsAsync(
        CliContext context, KalkanDatabase database, ScanSummary summary, ILogger logger)
    {
        var outcomes = new Dictionary<string, ThreatOutcome>(StringComparer.OrdinalIgnoreCase);
        if (!summary.HasThreats)
        {
            return outcomes;
        }

        var vault = new QuarantineVault(context.Paths.QuarantineDirectory, database);
        foreach (FileScanResult threat in summary.Threats)
        {
            if (threat.Verdict != Verdict.Malicious)
            {
                outcomes[threat.Path] = new ThreatOutcome(ThreatAction.Reported, "şüpheli; otomatik taşınmaz");
                continue;
            }

            // İkinci emniyet: güven katmanı zaten Microsoft imzalı dosyayı "şüpheli"ye indirir; yine de asla taşınmaz.
            if (threat.Trust?.Level == TrustLevel.MicrosoftSigned)
            {
                outcomes[threat.Path] = new ThreatOutcome(ThreatAction.Reported, "Microsoft imzalı; otomatik taşınmaz");
                continue;
            }

            try
            {
                // Karantina, tarama iptal edilse bile yarıda kesilmez; bir dosyanın işlemi kısa sürer.
                QuarantineItem item = await vault.QuarantineAsync(
                    new QuarantineRequest(threat.Path, threat.ThreatName ?? "Kalkan.Unknown", threat.PrimaryDetection?.EngineName, threat.Sha256),
                    allowProtectedPath: false,
                    CancellationToken.None);
                outcomes[threat.Path] = new ThreatOutcome(ThreatAction.Quarantined, item.ShortId);
                LogQuarantined(logger, threat.Path, item.Id, threat.ThreatName);
            }
            catch (Exception ex) when (ex is QuarantineException or IOException or UnauthorizedAccessException)
            {
                outcomes[threat.Path] = new ThreatOutcome(ThreatAction.QuarantineFailed, ex.Message);
                LogQuarantineFailed(logger, threat.Path, ex.Message);
                await context.Error.WriteLineAsync($"Uyarı: {ex.Message}");
            }
        }

        return outcomes;
    }

    private static void RecordHistory(
        CliContext context,
        KalkanDatabase database,
        ScanSummary summary,
        IReadOnlyList<string> roots,
        IReadOnlyList<string> engines,
        IReadOnlyDictionary<string, ThreatOutcome> outcomes,
        ILogger logger)
    {
        try
        {
            new ScanHistoryStore(database).Record(
                summary,
                roots.Select(Path.GetFullPath),
                engines,
                outcomes.ToDictionary(p => p.Key, p => p.Value.Action, StringComparer.OrdinalIgnoreCase));
        }
        catch (SqliteException ex)
        {
            // Geçmişin yazılamaması taramanın sonucunu değiştirmez.
            LogHistoryFailed(logger, ex.Message);
            context.Error.WriteLine($"Uyarı: tarama geçmişi kaydedilemedi: {ex.Message}");
        }
    }

    private static async Task ReportEngineStatusAsync(CliContext context, EngineSetup engines, ScanOrchestrator orchestrator)
    {
        foreach ((string engine, string reason) in orchestrator.DisabledEngines)
        {
            await context.Error.WriteLineAsync($"Uyarı: {engine} motoru devre dışı: {reason}");
        }

        if (engines.Yara is { } yara)
        {
            foreach (var issue in yara.CompileIssues)
            {
                await context.Error.WriteLineAsync($"Uyarı: YARA kuralı derlenemedi, atlandı: {issue.Origin}: {issue.Message}");
            }
        }
    }

    private static bool TryBuildOptions(CliContext context, ScanRequest request, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out ScanOptions? options)
    {
        options = null;

        if (request.Threads is < 1 or > 64)
        {
            context.Error.WriteLine("Hata: --threads 1 ile 64 arasında olmalıdır.");
            return false;
        }

        if (request.MaxSizeMegabytes < 0 || request.MaxSizeMegabytes > long.MaxValue / BytesPerMegabyte)
        {
            context.Error.WriteLine("Hata: --max-size 0 veya pozitif bir MB değeri olmalıdır.");
            return false;
        }

        var exclusions = new ExclusionList();
        try
        {
            foreach (string path in request.ExcludePaths)
            {
                exclusions.AddPath(path);
            }

            foreach (string extension in request.ExcludeExtensions)
            {
                exclusions.AddExtension(extension);
            }
        }
        catch (ArgumentException ex)
        {
            context.Error.WriteLine($"Hata: geçersiz istisna: {ex.Message}");
            return false;
        }

        options = new ScanOptions
        {
            MaxDegreeOfParallelism = request.Threads,
            MaxFileSizeBytes = request.MaxSizeMegabytes * BytesPerMegabyte,
            Exclusions = exclusions,
            FollowDirectoryLinks = request.FollowLinks,
            MaxRecordedIssues = request.Verbose ? 100_000 : 1_000,
        };
        return true;
    }

    [LoggerMessage(EventId = 2001, Level = LogLevel.Information, Message = "Tarama başlıyor: {Paths}, paralellik {Parallelism}, motorlar {Engines}")]
    private static partial void LogScanStarting(ILogger logger, IReadOnlyList<string> paths, int parallelism, IReadOnlyList<string> engines);

    [LoggerMessage(EventId = 2002, Level = LogLevel.Warning, Message = "Karantinaya alındı: {Path} -> {Id} ({ThreatName})")]
    private static partial void LogQuarantined(ILogger logger, string path, string id, string? threatName);

    [LoggerMessage(EventId = 2003, Level = LogLevel.Error, Message = "Karantinaya alınamadı: {Path}: {Reason}")]
    private static partial void LogQuarantineFailed(ILogger logger, string path, string reason);

    [LoggerMessage(EventId = 2004, Level = LogLevel.Warning, Message = "Tarama geçmişi kaydedilemedi: {Reason}")]
    private static partial void LogHistoryFailed(ILogger logger, string reason);
}

/// <summary><c>kalkan scan</c> komutunun ayrıştırılmış argümanları.</summary>
internal sealed record ScanRequest(
    IReadOnlyList<string> Paths,
    bool Json,
    int Threads,
    long MaxSizeMegabytes,
    IReadOnlyList<string> HashDbFiles,
    IReadOnlyList<string> ExcludePaths,
    IReadOnlyList<string> ExcludeExtensions,
    bool FollowLinks,
    bool Verbose)
{
    /// <summary>Zararlıları karantinaya al.</summary>
    public bool Quarantine { get; init; }

    /// <summary>Ek YARA kural dosyaları.</summary>
    public IReadOnlyList<string> RuleFiles { get; init; } = [];

    /// <summary>clamd adresi.</summary>
    public string? ClamdEndpoint { get; init; }

    /// <summary>ClamAV kullanılsın mı.</summary>
    public bool UseClamAv { get; init; } = true;

    /// <summary>YARA kullanılsın mı.</summary>
    public bool UseYara { get; init; } = true;

    /// <summary>Sezgisel motor kullanılsın mı.</summary>
    public bool UseHeuristics { get; init; } = true;
}
