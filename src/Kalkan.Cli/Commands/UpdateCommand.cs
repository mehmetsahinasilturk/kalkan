using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Cli.Output;
using Kalkan.Engines.ClamAV;
using Kalkan.Storage;
using Kalkan.Storage.Signatures;
using Kalkan.Storage.Updates;
using Kalkan.Updater;
using Kalkan.Updater.AbuseCh;
using Kalkan.Updater.ClamAV;
using Kalkan.Updater.Yara;
using Microsoft.Extensions.Logging;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan update</c>: imza ve kuralları günceller, durumu gösterir, geri alır.</summary>
/// <remarks>
/// Kaynaklar: YARA Forge (YARA kuralları), MalwareBazaar (SHA-256, Auth-Key gerekir), ClamAV (freshclam).
/// Kurallar: yalnızca HTTPS; bütünlük doğrulanmadan etkinleştirme yok; başarısız güncelleme önceki içeriği
/// değiştirmez. Zamanlanmış otomatik güncelleme 5. Aşamada servisle gelecek.
/// </remarks>
internal static class UpdateCommand
{
    /// <summary>Kaynak adları (komut satırında).</summary>
    public static readonly string[] SourceNames = [YaraForgeSource.SourceName, MalwareBazaarSource.SourceName, FreshclamSource.SourceName];

    public static Command Create(CliContext context)
    {
        var source = new Option<string[]>("--source", "-s")
        {
            Description = $"Yalnızca bu kaynak(lar)ı güncelle: {string.Join(", ", SourceNames)} (varsayılan: hepsi).",
        };
        source.AcceptOnlyFromAmong(SourceNames);
        var force = new Option<bool>("--force") { Description = "En kısa bekleme süresini yok say (ClamAV ve MalwareBazaar'da geçerli değil: sağlayıcı sık isteği engeller)." };
        var package = new Option<YaraForgePackage>("--yara-package")
        {
            Description = "YARA Forge paketi: Core (önerilen, düşük yanlış pozitif), Extended, Full.",
            DefaultValueFactory = _ => YaraForgePackage.Core,
        };
        var clamd = new Option<string?>("--clamd") { Description = "Güncellemeden sonra RELOAD gönderilecek clamd (yalnızca bu bilgisayar)." };

        var status = new Command("status", "Güncelleme kaynaklarının durumunu gösterir.");
        status.SetAction((_, _) => StatusAsync(context));

        var rollback = new Command("rollback", "YARA Forge kurallarını bir önceki sürüme döndürür.");
        rollback.SetAction((_, _) => RollbackAsync(context));

        var setKey = new Command("set-key", "abuse.ch Auth-Key'ini standart girdiden okuyup şifreli (DPAPI) saklar.");
        setKey.SetAction((_, _) => SetKeyAsync(context));

        var removeKey = new Command("remove-key", "Kayıtlı abuse.ch Auth-Key'ini siler.");
        removeKey.SetAction((_, _) => RemoveKeyAsync(context));

        var command = new Command("update", "İmza ve kuralları günceller (yalnızca HTTPS, bütünlük doğrulamalı).")
        {
            source, force, package, clamd, status, rollback, setKey, removeKey,
        };
        command.SetAction((parseResult, cancellationToken) => RunAsync(
            context,
            parseResult.GetValue(source) ?? [],
            parseResult.GetValue(force),
            parseResult.GetValue(package),
            parseResult.GetValue(clamd),
            cancellationToken));
        return command;
    }

    internal static async Task<int> RunAsync(
        CliContext context, IReadOnlyList<string> selected, bool force, YaraForgePackage package, string? clamdEndpoint, CancellationToken cancellationToken)
    {
        if (!DbCommand.TryOpen(context, out KalkanDatabase? database))
        {
            return ExitCodes.Error;
        }

        ClamdClient? clamd;
        try
        {
            string? endpoint = clamdEndpoint ?? context.GetEnvironmentVariable(EngineSetup.ClamdVariable);
            clamd = new ClamdClient(string.IsNullOrWhiteSpace(endpoint) ? new ClamdOptions() : ClamdOptions.Parse(endpoint));
        }
        catch (ArgumentException ex)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }

        using ILoggerFactory loggerFactory = CliLogging.Create(context.Paths, verbose: false);
        using var downloader = new SecureDownloader(context.Paths.UpdateStagingDirectory, context.UpdateHttpHandler);
        var keyStore = new AbuseChKeyStore(context.Paths.AbuseChKeyPath, context.GetEnvironmentVariable);

        var all = new IUpdateSource[]
        {
            new YaraForgeSource(downloader, new RuleDirectorySwitcher(context.Paths.ManagedYaraDirectory), package),
            new MalwareBazaarSource(downloader, new HashSignatureStore(database), keyStore.Get),
            new FreshclamSource(
                FreshclamSource.Locate(context.GetEnvironmentVariable),
                context.Paths.ClamAvDatabaseDirectory,
                context.ProcessRunner ?? new ProcessRunner(),
                clamd),
        };
        IUpdateSource[] sources = selected.Count == 0
            ? all
            : [.. all.Where(s => selected.Contains(s.Name, StringComparer.OrdinalIgnoreCase))];

        var runner = new UpdateRunner(new UpdateStateStore(database), loggerFactory.CreateLogger("Kalkan.Updater"));
        IReadOnlyList<(string Source, UpdateOutcome Outcome)> results = await runner.RunAsync(sources, force, cancellationToken);

        foreach ((string name, UpdateOutcome outcome) in results)
        {
            await context.Out.WriteLineAsync($"[{Label(outcome.Status)}] {name}: {outcome.Message}");
        }

        if (results.Any(r => r.Source == FreshclamSource.SourceName && r.Outcome.Status is UpdateStatus.Updated or UpdateStatus.UpToDate))
        {
            await context.Out.WriteLineAsync($"Not: clamd'yi bu veritabanıyla çalıştırın: DatabaseDirectory {context.Paths.ClamAvDatabaseDirectory}");
        }

        return results.Any(r => r.Outcome.Status == UpdateStatus.Failed) ? ExitCodes.Error : ExitCodes.Clean;
    }

    internal static async Task<int> StatusAsync(CliContext context)
    {
        if (!DbCommand.TryOpen(context, out KalkanDatabase? database))
        {
            return ExitCodes.Error;
        }

        IReadOnlyList<UpdateState> states = new UpdateStateStore(database).GetAll();
        foreach (string name in SourceNames)
        {
            UpdateState? state = states.FirstOrDefault(s => s.Source == name);
            if (state is null)
            {
                await context.Out.WriteLineAsync($"{name,-15} hiç çalıştırılmadı");
                continue;
            }

            string success = state.LastSuccess is { } s ? DisplayFormat.Timestamp(s) : "-";
            string count = state.ItemCount is { } c ? DisplayFormat.Number(c) : "-";
            await context.Out.WriteLineAsync($"{name,-15} [{Label(state.Status)}] sürüm: {state.Version ?? "-"}, kayıt: {count}, son başarı: {success}");
            if (state.Message is { Length: > 0 } message)
            {
                await context.Out.WriteLineAsync($"{string.Empty,-15} {message}");
            }
        }

        var keyStore = new AbuseChKeyStore(context.Paths.AbuseChKeyPath, context.GetEnvironmentVariable);
        await context.Out.WriteLineAsync($"abuse.ch Auth-Key: {keyStore.Describe() ?? "tanımlı değil"}");
        return ExitCodes.Clean;
    }

    internal static async Task<int> RollbackAsync(CliContext context)
    {
        if (!DbCommand.TryOpen(context, out KalkanDatabase? database))
        {
            return ExitCodes.Error;
        }

        try
        {
            string version = new RuleDirectorySwitcher(context.Paths.ManagedYaraDirectory).Rollback();
            var store = new UpdateStateStore(database);
            UpdateState? previous = store.Get(YaraForgeSource.SourceName);
            store.Save(new UpdateState(
                YaraForgeSource.SourceName, version, null, previous?.LastAttempt, previous?.LastSuccess,
                UpdateStatus.UpToDate, $"Kullanıcı isteğiyle {version} sürümüne geri dönüldü.", null));
            await context.Out.WriteLineAsync($"YARA Forge kuralları {version} sürümüne geri döndü.");
            return ExitCodes.Clean;
        }
        catch (Exception ex) when (ex is UpdateException or IOException or UnauthorizedAccessException)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }
    }

    internal static async Task<int> SetKeyAsync(CliContext context)
    {
        // Anahtar komut satırı argümanı olarak alınmaz: kabuk geçmişine ve süreç listesine düşmesin.
        if (context.CanPrompt)
        {
            await context.Out.WriteAsync("abuse.ch Auth-Key (https://auth.abuse.ch): ");
            await context.Out.FlushAsync();
        }

        string? key = (await context.In.ReadLineAsync())?.Trim();
        try
        {
            new AbuseChKeyStore(context.Paths.AbuseChKeyPath, context.GetEnvironmentVariable).Set(key ?? string.Empty);
        }
        catch (ArgumentException ex)
        {
            await context.Error.WriteLineAsync($"Hata: {ex.Message}");
            return ExitCodes.Error;
        }

        await context.Out.WriteLineAsync("Auth-Key şifrelenip kaydedildi (yalnızca bu Windows kullanıcısı çözebilir).");
        return ExitCodes.Clean;
    }

    internal static async Task<int> RemoveKeyAsync(CliContext context)
    {
        bool removed = new AbuseChKeyStore(context.Paths.AbuseChKeyPath, context.GetEnvironmentVariable).Remove();
        await context.Out.WriteLineAsync(removed ? "Kayıtlı Auth-Key silindi." : "Kayıtlı Auth-Key yok.");
        return ExitCodes.Clean;
    }

    private static string Label(UpdateStatus status) => status switch
    {
        UpdateStatus.Updated => "GÜNCELLENDİ",
        UpdateStatus.UpToDate => "GÜNCEL",
        UpdateStatus.Skipped => "ATLANDI",
        UpdateStatus.Failed => "BAŞARISIZ",
        _ => status.ToString(),
    };
}
