using System.Globalization;
using Kalkan.Runtime;
using Kalkan.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Serilog;

AppPaths paths = AppPaths.ForService();
Directory.CreateDirectory(paths.LogsDirectory);

Serilog.Core.Logger serilog = new LoggerConfiguration()
    .MinimumLevel.Information()
    .Enrich.WithProperty("App", "kalkan-service")
    .WriteTo.File(
        Path.Combine(paths.LogsDirectory, "kalkan-service-.log"),
        formatProvider: CultureInfo.InvariantCulture,
        rollingInterval: RollingInterval.Day,
        retainedFileCountLimit: 14,
        fileSizeLimitBytes: 10L * 1024 * 1024,
        rollOnFileSizeLimit: true,
        shared: true)
    .CreateLogger();

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "Kalkan");
builder.Logging.ClearProviders();
builder.Logging.AddSerilog(serilog, dispose: true);
builder.Services.AddSingleton(paths);
builder.Services.AddHostedService<KalkanWorker>();

await builder.Build().RunAsync();
