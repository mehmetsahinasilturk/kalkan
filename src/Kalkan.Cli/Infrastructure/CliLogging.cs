using Kalkan.Runtime;

using System.Globalization;
using Microsoft.Extensions.Logging;
using Serilog;
using Serilog.Events;

namespace Kalkan.Cli.Infrastructure;

/// <summary>Serilog tabanlı, döner dosyalara yazan günlükleme kurulumu.</summary>
internal static class CliLogging
{
    /// <summary>Günlük dosyası başına en fazla boyut (10 MB).</summary>
    private const long MaxFileSizeBytes = 10L * 1024 * 1024;

    /// <summary>Saklanan en fazla günlük dosyası sayısı.</summary>
    private const int RetainedFiles = 14;

    /// <summary>Yeni bir günlük fabrikası oluşturur. Çağıran, işi bitince Dispose etmelidir (dosyalar boşaltılır).</summary>
    public static ILoggerFactory Create(AppPaths paths, bool verbose)
    {
        Directory.CreateDirectory(paths.LogsDirectory);

        Serilog.Core.Logger serilog = new LoggerConfiguration()
            .MinimumLevel.Is(verbose ? LogEventLevel.Debug : LogEventLevel.Information)
            .Enrich.WithProperty("App", "kalkan-cli")
            .WriteTo.File(
                Path.Combine(paths.LogsDirectory, "kalkan-cli-.log"),
                formatProvider: CultureInfo.InvariantCulture,
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: RetainedFiles,
                fileSizeLimitBytes: MaxFileSizeBytes,
                rollOnFileSizeLimit: true,
                shared: true)
            .CreateLogger();

        return LoggerFactory.Create(builder => builder
            .SetMinimumLevel(Microsoft.Extensions.Logging.LogLevel.Trace)
            .AddSerilog(serilog, dispose: true));
    }
}
