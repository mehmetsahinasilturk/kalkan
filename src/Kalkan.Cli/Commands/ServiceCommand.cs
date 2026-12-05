using System.CommandLine;
using System.Text.Json;
using Kalkan.Cli.Infrastructure;
using Kalkan.Cli.Output;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Updater.ClamAV;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan service</c>: Windows servisini kurar/yönetir ve çalışan servisle konuşur.</summary>
internal static class ServiceCommand
{
    private const string ServiceName = "Kalkan";
    private const string DefaultBinary = "kalkan-service.exe";

    public static Command Create(CliContext context)
    {
        var binary = new Option<string?>("--binary") { Description = "kalkan-service.exe yolu (varsayılan: kalkan.exe'nin yanındaki)." };
        var minutes = new Option<int?>("--minutes") { Description = "Duraklatma süresi (dakika, 1-1440; varsayılan 15)." };
        var count = new Option<int>("--count", "-n") { Description = "Gösterilecek olay sayısı.", DefaultValueFactory = _ => 20 };
        var paths = new Argument<string[]>("paths") { Description = "Taranacak tam yollar.", Arity = ArgumentArity.OneOrMore };

        var install = new Command("install", "Kalkan servisini kurar (yönetici gerekir; otomatik başlar).") { binary };
        install.SetAction((r, ct) => InstallAsync(context, r.GetValue(binary), ct));
        var uninstall = new Command("uninstall", "Kalkan servisini kaldırır (yönetici gerekir; veriler silinmez).");
        uninstall.SetAction((_, ct) => ScAsync(context, ["delete", ServiceName], "Servis kaldırıldı.", ct));
        var start = new Command("start", "Servisi başlatır.");
        start.SetAction((_, ct) => ScAsync(context, ["start", ServiceName], "Servis başlatıldı.", ct));
        var stop = new Command("stop", "Servisi durdurur.");
        stop.SetAction((_, ct) => ScAsync(context, ["stop", ServiceName], "Servis durduruldu.", ct));

        var status = new Command("status", "Koruma durumunu gösterir.");
        status.SetAction((_, ct) => StatusAsync(context, ct));
        var pause = new Command("pause", "Gerçek zamanlı korumayı süreli duraklatır (yönetici gerekir).") { minutes };
        pause.SetAction((r, ct) => PauseAsync(context, r.GetValue(minutes), ct));
        var resume = new Command("resume", "Duraklatılmış korumayı sürdürür (yönetici gerekir).");
        resume.SetAction((_, ct) => SimpleAsync(context, new IpcRequest { Command = IpcCommands.Resume }, "Koruma sürdürüldü.", ct));
        var events = new Command("events", "Son koruma olaylarını listeler.") { count };
        events.SetAction((r, ct) => EventsAsync(context, r.GetValue(count), ct));
        var scan = new Command("scan", "Servise tarama başlattırır (yönetici gerekir).") { paths };
        scan.SetAction((r, ct) => SimpleAsync(
            context,
            new IpcRequest { Command = IpcCommands.Scan, Paths = [.. (r.GetValue(paths) ?? []).Select(Path.GetFullPath)] },
            "Tarama başlatıldı. İlerleme için: kalkan service events",
            ct));
        var update = new Command("update", "Servise güncelleme başlattırır (yönetici gerekir).");
        update.SetAction((_, ct) => SimpleAsync(context, new IpcRequest { Command = IpcCommands.Update }, "Güncelleme başlatıldı.", ct));
        var settings = new Command("settings", "Servis ayarlarını JSON olarak gösterir.");
        settings.SetAction((_, ct) => SettingsAsync(context, ct));

        var extensionDirectory = new Argument<string?>("klasör") { Description = "Eklentinin yazılacağı tam yol; boş bırakılırsa otomatik yazma kapatılır.", Arity = ArgumentArity.ZeroOrOne };
        var webExtension = new Command("web-extension", "Otomatik güncellemede web eklentisinin yazılacağı klasörü ayarlar (yönetici gerekir).") { extensionDirectory };
        webExtension.SetAction((parseResult, ct) => WebExtensionAsync(context, parseResult.GetValue(extensionDirectory), ct));

        return new Command("service", "Kalkan arka plan servisi (gerçek zamanlı koruma).")
        {
            install, uninstall, start, stop, status, pause, resume, events, scan, update, settings, webExtension,
        };
    }

    internal static async Task<int> InstallAsync(CliContext context, string? binary, CancellationToken cancellationToken)
    {
        string path = Path.GetFullPath(binary ?? Path.Combine(AppContext.BaseDirectory, DefaultBinary));
        if (!File.Exists(path))
        {
            await context.Error.WriteLineAsync($"Hata: servis dosyası bulunamadı: {path}");
            return ExitCodes.Error;
        }

        int code = await ScAsync(
            context,
            ["create", ServiceName, "binPath=", path, "start=", "auto", "DisplayName=", "Kalkan Koruma"],
            "Servis kuruldu.",
            cancellationToken);
        if (code != ExitCodes.Clean)
        {
            return code;
        }

        // Çökme halinde otomatik yeniden başlat; açıklama ekle. Başarısızlık kurulumu geçersiz kılmaz.
        await RunScAsync(context, ["description", ServiceName, "Kalkan ek katman virüs koruması (Windows Defender ile birlikte çalışır)."], cancellationToken);
        await RunScAsync(context, ["failure", ServiceName, "reset=", "86400", "actions=", "restart/60000/restart/60000//0"], cancellationToken);
        await context.Out.WriteLineAsync("Başlatmak için: kalkan service start");
        return ExitCodes.Clean;
    }

    private static async Task<ProcessResult> RunScAsync(CliContext context, IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        IProcessRunner runner = context.ProcessRunner ?? new ProcessRunner();
        return await runner.RunAsync("sc.exe", arguments, TimeSpan.FromSeconds(30), cancellationToken);
    }

    private static async Task<int> ScAsync(CliContext context, IReadOnlyList<string> arguments, string success, CancellationToken cancellationToken)
    {
        ProcessResult result;
        try
        {
            result = await RunScAsync(context, arguments, cancellationToken);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            await context.Error.WriteLineAsync("Hata: sc.exe çalıştırılamadı: " + ex.Message);
            return ExitCodes.Error;
        }

        if (result.ExitCode != 0 || result.TimedOut)
        {
            string reason = result.TimedOut ? "zaman aşımı" : result.Output.Trim();
            await context.Error.WriteLineAsync($"Hata: sc.exe başarısız (kod {result.ExitCode}). Yönetici olarak çalıştırdığınızdan emin olun. {reason}");
            return ExitCodes.Error;
        }

        await context.Out.WriteLineAsync(success);
        return ExitCodes.Clean;
    }

    private static async Task<(IpcResponse? Response, int Code)> SendAsync(CliContext context, IpcRequest request, CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse response = await new ServiceClient(context.ServicePipeName).SendAsync(request, cancellationToken);
            if (!response.Ok)
            {
                await context.Error.WriteLineAsync("Hata: " + (response.Error ?? "bilinmeyen hata"));
                return (null, ExitCodes.Error);
            }

            return (response, ExitCodes.Clean);
        }
        catch (ServiceUnavailableException ex)
        {
            await context.Error.WriteLineAsync("Hata: " + ex.Message);
            await context.Error.WriteLineAsync("Servis kurulu ve çalışıyor mu? (kalkan service install / start)");
            return (null, ExitCodes.Error);
        }
    }

    internal static async Task<int> SimpleAsync(CliContext context, IpcRequest request, string success, CancellationToken cancellationToken)
    {
        (IpcResponse? response, int code) = await SendAsync(context, request, cancellationToken);
        if (response is null)
        {
            return code;
        }

        await context.Out.WriteLineAsync(success);
        return ExitCodes.Clean;
    }

    internal static Task<int> PauseAsync(CliContext context, int? minutes, CancellationToken cancellationToken)
    {
        if (minutes is < 1 or > 1440)
        {
            context.Error.WriteLine("Hata: --minutes 1 ile 1440 arasında olmalıdır.");
            return Task.FromResult(ExitCodes.Error);
        }

        return SimpleAsync(
            context,
            new IpcRequest { Command = IpcCommands.Pause, Count = minutes },
            $"Koruma {minutes ?? 15} dakika duraklatıldı; süre dolunca kendiliğinden sürer.",
            cancellationToken);
    }

    internal static async Task<int> StatusAsync(CliContext context, CancellationToken cancellationToken)
    {
        (IpcResponse? response, int code) = await SendAsync(context, new IpcRequest { Command = IpcCommands.Status }, cancellationToken);
        if (response?.Status is not { } s)
        {
            return code == ExitCodes.Clean ? ExitCodes.Error : code;
        }

        TextWriter o = context.Out;
        await o.WriteLineAsync($"Kalkan servisi {s.Version} ({s.StartedAt.LocalDateTime:g} tarihinden beri çalışıyor)");
        await o.WriteLineAsync($"  Gerçek zamanlı koruma : {(!s.RealtimeEnabled ? "kapalı" : s.Paused ? $"DURAKLATILDI ({s.PausedUntil?.LocalDateTime:t} saatine kadar)" : "açık")}");
        await o.WriteLineAsync($"  İzlenen klasörler     : {(s.WatchedPaths.Count == 0 ? "-" : string.Join("; ", s.WatchedPaths))}");
        await o.WriteLineAsync($"  Taranan dosya         : {DisplayFormat.Number(s.FilesScanned)}");
        await o.WriteLineAsync($"  Bulunan tehdit        : {DisplayFormat.Number(s.ThreatsFound)} (karantinaya alınan: {DisplayFormat.Number(s.Quarantined)})");
        if (s.DroppedEvents > 0)
        {
            await o.WriteLineAsync($"  Atlanan olay          : {DisplayFormat.Number(s.DroppedEvents)} (yoğunluk nedeniyle)");
        }

        await o.WriteLineAsync($"  Tarama sürüyor        : {(s.ScanRunning ? "evet" : "hayır")}");
        await o.WriteLineAsync($"  Sonraki zamanlı tarama: {(s.NextScheduledScan is { } n ? n.LocalDateTime.ToString("g", DisplayFormat.Culture) : "-")}");
        await o.WriteLineAsync($"  Sonraki güncelleme    : {(s.NextUpdate is { } u ? u.LocalDateTime.ToString("g", DisplayFormat.Culture) : "-")}");
        await o.WriteLineAsync($"  Motorlar              : {string.Join(", ", s.Engines)}");
        return ExitCodes.Clean;
    }

    internal static async Task<int> EventsAsync(CliContext context, int count, CancellationToken cancellationToken)
    {
        (IpcResponse? response, int code) = await SendAsync(context, new IpcRequest { Command = IpcCommands.Events, Count = count }, cancellationToken);
        if (response is null)
        {
            return code;
        }

        IReadOnlyList<ProtectionEvent> events = response.Events ?? [];
        if (events.Count == 0)
        {
            await context.Out.WriteLineAsync("Henüz olay yok.");
            return ExitCodes.Clean;
        }

        foreach (ProtectionEvent e in events)
        {
            string detail = string.Join(" | ", new[] { e.Threat, e.Path, e.Action, e.Detail }.Where(x => !string.IsNullOrEmpty(x)));
            await context.Out.WriteLineAsync($"{e.Time.LocalDateTime.ToString("G", DisplayFormat.Culture)}  [{e.Kind}] {detail}");
        }

        return ExitCodes.Clean;
    }

    internal static async Task<int> WebExtensionAsync(CliContext context, string? directory, CancellationToken cancellationToken)
    {
        (IpcResponse? current, int code) = await SendAsync(context, new IpcRequest { Command = IpcCommands.GetSettings }, cancellationToken);
        if (current?.Settings is null)
        {
            return code == ExitCodes.Clean ? ExitCodes.Error : code;
        }

        string? target = string.IsNullOrWhiteSpace(directory) ? null : Path.GetFullPath(directory);
        KalkanSettings updated = current.Settings with { Updates = current.Settings.Updates with { WebExtensionDirectory = target } };
        (IpcResponse? response, int setCode) = await SendAsync(context, new IpcRequest { Command = IpcCommands.SetSettings, Settings = updated }, cancellationToken);
        if (response is null || !response.Ok)
        {
            return setCode == ExitCodes.Clean ? ExitCodes.Error : setCode;
        }

        await context.Out.WriteLineAsync(target is null
            ? "Eklenti otomatik yazımı kapatıldı."
            : $"Her güncellemede eklenti şuraya yazılacak: {target}");
        return ExitCodes.Clean;
    }

    internal static async Task<int> SettingsAsync(CliContext context, CancellationToken cancellationToken)
    {
        (IpcResponse? response, int code) = await SendAsync(context, new IpcRequest { Command = IpcCommands.GetSettings }, cancellationToken);
        if (response?.Settings is null)
        {
            return code == ExitCodes.Clean ? ExitCodes.Error : code;
        }

        await context.Out.WriteLineAsync(JsonSerializer.Serialize(response.Settings, IpcJson.Options));
        return ExitCodes.Clean;
    }
}
