using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Cli.Output;
using Kalkan.Core.Hashing;
using Kalkan.Core.IO;
using Kalkan.Core.Scanning;
using Kalkan.Engines.Hash;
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
            Description = "Ek hash listesi dosyası (birden çok kez verilebilir).",
        };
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
            paths, json, threads, maxSize, hashDb, exclude, excludeExt, followLinks, verbose,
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
                Verbose: parseResult.GetValue(verbose)),
            cancellationToken));

        return command;
    }

    internal static async Task<int> RunAsync(CliContext context, ScanRequest request, CancellationToken cancellationToken)
    {
        if (!TryBuildOptions(context, request, out ScanOptions? options))
        {
            return ExitCodes.Error;
        }

        string? missingHashDb = request.HashDbFiles.FirstOrDefault(f => !File.Exists(f));
        if (missingHashDb is not null)
        {
            await context.Error.WriteLineAsync($"Hata: hash listesi bulunamadı: {missingHashDb}");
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

        SignatureLoadResult signatures = SignatureLoader.Load(context.Paths, request.HashDbFiles);
        await ReportSignatureProblemsAsync(context, signatures);

        var orchestrator = new ScanOrchestrator(
            [new HashEngine(signatures.Database)],
            new StreamingSha256Hasher(),
            loggerFactory.CreateLogger<ScanOrchestrator>());

        LogScanStarting(logger, request.Paths, options.MaxDegreeOfParallelism, signatures.Database.Count);

        if (!request.Json)
        {
            await context.Out.WriteLineAsync($"Kalkan taraması başlıyor ({DisplayFormat.Number(signatures.Database.Count)} hash imzası, {options.MaxDegreeOfParallelism} iş parçacığı). İptal için Ctrl+C.");
        }

        ScanSummary summary;
        try
        {
            await using LiveProgressPrinter? printer = context.IsInteractive && !request.Json
                ? new LiveProgressPrinter(context.Out)
                : null;
            summary = await orchestrator.ScanPathsAsync(request.Paths, options, printer, cancellationToken);
        }
        catch (InvalidOperationException ex)
        {
            // Hiçbir motor başlatılamadı.
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }

        if (request.Json)
        {
            JsonReport.Write(context.Out, summary, orchestrator.ActiveEngines.Select(e => e.Name), signatures.Database.Count);
        }
        else
        {
            ConsoleReport.Write(context.Out, summary, orchestrator.ActiveEngines, signatures.Database.Count, request.Verbose, context.IsInteractive);
            await context.Out.WriteLineAsync($"Günlük: {context.Paths.LogsDirectory}");
        }

        if (summary.HasThreats)
        {
            return ExitCodes.ThreatsFound;
        }

        return summary.WasCancelled ? ExitCodes.Cancelled : ExitCodes.Clean;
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

    private static async Task ReportSignatureProblemsAsync(CliContext context, SignatureLoadResult signatures)
    {
        foreach (SignatureFileLoad load in signatures.Files)
        {
            if (load.Error is not null)
            {
                await context.Error.WriteLineAsync($"Uyarı: hash listesi okunamadı: {load.FilePath}: {load.Error}");
            }
            else if (load.Result is { Invalid: > 0 } result)
            {
                await context.Error.WriteLineAsync(
                    $"Uyarı: {load.FilePath} içinde {result.Invalid} geçersiz satır atlandı (ilk: {result.InvalidSamples[0]}).");
            }
        }
    }

    [LoggerMessage(EventId = 2001, Level = LogLevel.Information, Message = "Tarama başlıyor: {Paths}, paralellik {Parallelism}, {SignatureCount} hash imzası")]
    private static partial void LogScanStarting(ILogger logger, IReadOnlyList<string> paths, int parallelism, int signatureCount);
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
    bool Verbose);
