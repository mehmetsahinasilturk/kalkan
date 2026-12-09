using System.Security.AccessControl;
using System.Security.Principal;
using Kalkan.Core.Engines;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>Servis ana işi: çekirdeği başlatır, izleyiciyi, zamanlayıcıyı ve boru sunucusunu bağlar.</summary>
internal sealed partial class KalkanWorker(AppPaths paths, ILoggerFactory loggerFactory) : BackgroundService
{
    private readonly ILogger _logger = loggerFactory.CreateLogger<KalkanWorker>();
    private readonly Lock _monitorGate = new();
    private ProtectionCore? _core;
    private RealtimeMonitor? _monitor;
    private ActivityMonitor? _activity;
    private CancellationTokenSource? _usbStop;
    private Task? _usbTask;

    /// <inheritdoc/>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            DataDirectorySecurity.Protect(paths, _logger);
            KalkanSettings settings;
            try
            {
                settings = SettingsStore.Load(paths.SettingsPath);
            }
            catch (InvalidDataException ex)
            {
                // Bozuk ayar dosyası korumayı kapatmamalı: varsayılanlarla devam, dosya olduğu gibi bırakılır.
                LogSettingsInvalid(_logger, ex.Message);
                settings = new KalkanSettings();
            }

            using var core = new ProtectionCore(paths, settings, loggerFactory, allowDeferredClamAv: true);
            _core = core;
            await core.InitializeAsync(stoppingToken);

            var update = new UpdateJob(core, paths, loggerFactory, Environment.GetEnvironmentVariable);
            var maintenance = new MaintenanceWorker(core, update, loggerFactory.CreateLogger<MaintenanceWorker>());
            core.DroppedEvents = () => _monitor?.DroppedEvents ?? 0;
            core.WatchedPaths = () => _monitor?.WatchedPaths ?? [];
            RestartMonitor(core);
            RestartBehaviorMonitors(core, stoppingToken);

            using var scanJobs = new ScanJobManager(core);
            using var pipe = new PipeServer(
                core,
                maintenance.StartManualScan,
                maintenance.StartUpdate,
                async newSettings =>
                {
                    SettingsStore.Save(paths.SettingsPath, newSettings);
                    core.ApplySettings(newSettings);
                    RestartMonitor(core);
                    RestartBehaviorMonitors(core, stoppingToken);
                    await Task.CompletedTask;
                },
                loggerFactory.CreateLogger<PipeServer>(),
                scanJobs: scanJobs);
            pipe.Start();
            var healthMonitor = new EngineHealthMonitor(
                () => core.HealthAwareEngines,
                loggerFactory.CreateLogger<EngineHealthMonitor>());
            core.EngineHealthChanged += (_, snapshot) =>
            {
                if (snapshot.State == EngineHealthState.Degraded)
                {
                    healthMonitor.SignalWakeUp();
                }
            };

            string engines = string.Join(", ", core.EngineDescriptions);
            LogStarted(_logger, engines);

            using var healthStop = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            Task healthTask = healthMonitor.RunAsync(healthStop.Token);
            try
            {
                await maintenance.RunAsync(TimeSpan.FromSeconds(30), stoppingToken);
            }
            finally
            {
                await healthStop.CancelAsync();
                try
                {
                    await healthTask;
                }
                catch (OperationCanceledException)
                {
                    // Normal durdurma.
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal durdurma.
        }
        finally
        {
            lock (_monitorGate)
            {
                _monitor?.Dispose();
                _monitor = null;
                StopBehaviorMonitors();
            }
        }
    }

    private void StopBehaviorMonitors()
    {
        _activity?.Dispose();
        _activity = null;
        if (_usbStop is not null)
        {
            _usbStop.Cancel();
            try
            {
                _usbTask?.Wait(TimeSpan.FromSeconds(5));
            }
            catch (AggregateException)
            {
                // İptal.
            }

            _usbStop.Dispose();
            _usbStop = null;
            _usbTask = null;
        }
    }

    private void RestartBehaviorMonitors(ProtectionCore core, CancellationToken stoppingToken)
    {
        lock (_monitorGate)
        {
            StopBehaviorMonitors();
            RansomwareSettings ransomware = core.Settings.Ransomware;
            if (ransomware.Enabled)
            {
                var detector = new RansomwareDetector(ransomware, EntropySampler.LooksEncrypted);
                var activity = new ActivityMonitor(
                    detector,
                    ScheduleCalculator.RansomwareRoots(ransomware),
                    core.IsExcluded,
                    core.ReportRansomware,
                    logger: loggerFactory.CreateLogger<ActivityMonitor>());
                activity.Start();
                _activity = activity;
            }

            if (core.Settings.Usb.ScanOnInsert)
            {
                var usb = new UsbMonitor(UsbMonitor.ListRemovableDrives, core.HandleUsbInsertedAsync, logger: loggerFactory.CreateLogger<UsbMonitor>());
                _usbStop = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                CancellationToken token = _usbStop.Token;
                _usbTask = Task.Run(() => usb.RunAsync(token), CancellationToken.None);
            }
        }
    }

    private void RestartMonitor(ProtectionCore core)
    {
        lock (_monitorGate)
        {
            _monitor?.Dispose();
            _monitor = null;
            if (!core.Settings.Realtime.Enabled)
            {
                return;
            }

            var monitor = new RealtimeMonitor(
                core,
                new RealtimeOptions { Paths = ScheduleCalculator.WatchRoots(core.Settings.Realtime), IsExcluded = core.IsExcluded },
                logger: loggerFactory.CreateLogger<RealtimeMonitor>());
            monitor.Start();
            _monitor = monitor;
            string watched = string.Join(", ", monitor.WatchedPaths);
            LogWatching(_logger, watched);
        }
    }

    [LoggerMessage(EventId = 3401, Level = LogLevel.Information, Message = "Kalkan servisi başladı. Motorlar: {Engines}")]
    private static partial void LogStarted(ILogger logger, string engines);

    [LoggerMessage(EventId = 3402, Level = LogLevel.Information, Message = "Gerçek zamanlı izleme: {Paths}")]
    private static partial void LogWatching(ILogger logger, string paths);

    [LoggerMessage(EventId = 3403, Level = LogLevel.Error, Message = "Ayar dosyası geçersiz, varsayılanlar kullanılıyor: {Reason}")]
    private static partial void LogSettingsInvalid(ILogger logger, string reason);
}

/// <summary>Servis veri klasörünün ACL'i: yalnızca SYSTEM ve Yöneticiler (karantina ve imzalara kurcalamaya karşı).</summary>
internal static partial class DataDirectorySecurity
{
    /// <summary>Klasör <c>%ProgramData%\Kalkan</c> ise erişimi kısıtlar. <c>KALKAN_HOME</c> ile verilen özel kökler değiştirilmez.</summary>
    public static void Protect(AppPaths paths, ILogger logger)
    {
        string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Kalkan");
        Directory.CreateDirectory(paths.Root);
        if (!string.Equals(Path.GetFullPath(paths.Root), expected, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        try
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (WellKnownSidType sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(sid, null),
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            new DirectoryInfo(paths.Root).SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidOperationException)
        {
            LogAclFailed(logger, ex.Message);
        }
    }

    [LoggerMessage(EventId = 3410, Level = LogLevel.Error, Message = "Veri klasörü ACL'i ayarlanamadı: {Reason}")]
    private static partial void LogAclFailed(ILogger logger, string reason);
}
