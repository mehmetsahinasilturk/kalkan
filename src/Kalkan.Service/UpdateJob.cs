using System.Security.Cryptography;
using Kalkan.Engines.ClamAV;
using Kalkan.Runtime;
using Kalkan.Runtime.Ipc;
using Kalkan.Storage.Signatures;
using Kalkan.Storage.Updates;
using Kalkan.Updater;
using Kalkan.Updater.AbuseCh;
using Kalkan.Updater.ClamAV;
using Kalkan.Updater.SelfUpdate;
using Kalkan.Updater.Web;
using Kalkan.Updater.Yara;
using Microsoft.Extensions.Logging;

namespace Kalkan.Service;

/// <summary>Güncelleme işi: <c>kalkan update</c> ile aynı kaynaklar ve aynı doğrulama kuralları.</summary>
internal interface IUpdateJob
{
    /// <summary>Güncellemeyi çalıştırır; aktif edilen yeni içerik varsa <c>true</c> döner.</summary>
    Task<bool> RunAsync(CancellationToken cancellationToken);
}

/// <summary>Gerçek güncelleme işi.</summary>
internal sealed class UpdateJob(ProtectionCore core, AppPaths paths, ILoggerFactory loggerFactory, Func<string, string?> environment) : IUpdateJob
{
    /// <inheritdoc/>
    public async Task<bool> RunAsync(CancellationToken cancellationToken)
    {
        string? endpoint = environment(EngineSetup.ClamdVariable);
        var clamd = new ClamdClient(string.IsNullOrWhiteSpace(endpoint) ? new ClamdOptions() : ClamdOptions.Parse(endpoint));

        using var downloader = new SecureDownloader(paths.UpdateStagingDirectory);
        var keyStore = new AbuseChKeyStore(paths.AbuseChKeyPath, environment, DataProtectionScope.LocalMachine);
        IUpdateSource[] sources =
        [
            new YaraForgeSource(downloader, new RuleDirectorySwitcher(paths.ManagedYaraDirectory), YaraForgePackage.Core),
            new MalwareBazaarSource(downloader, new HashSignatureStore(core.Database), keyStore.Get),
            new FreshclamSource(FreshclamSource.Locate(environment), paths.ClamAvDatabaseDirectory, new ProcessRunner(), clamd),
        ];

        var runner = new UpdateRunner(new UpdateStateStore(core.Database), loggerFactory.CreateLogger("Kalkan.Updater"));
        IReadOnlyList<(string Source, UpdateOutcome Outcome)> results = await runner.RunAsync(sources, false, cancellationToken);

        bool changed = results.Any(r => r.Outcome.Status == UpdateStatus.Updated);
        string summary = string.Join("; ", results.Select(r => $"{r.Source}: {r.Outcome.Status}"));

        UpdateSettings updates = core.Settings.Updates;
        if (updates.WebLists)
        {
            summary += "; " + await UpdateWebAsync(downloader, updates, cancellationToken);
        }

        core.Events.Add(new ProtectionEvent(DateTimeOffset.UtcNow, "update", Detail: summary));
        return changed;
    }

    /// <summary>Web listelerini yeniler; bir hata diğer güncellemeleri etkilemez. Eklenti klasörü ayarlıysa eklentiyi yeniden yazar.</summary>
    private async Task<string> UpdateWebAsync(SecureDownloader downloader, UpdateSettings updates, CancellationToken cancellationToken)
    {
        try
        {
            var store = new WebListStore(paths.WebDirectory);
            IReadOnlyList<WebUpdateResult> web = await new WebListUpdater(downloader, store).UpdateAsync(WebListSource.Defaults, cancellationToken);
            string text = $"web: {web.Count(r => r.Updated)}/{web.Count} liste";
            if (web.Any(r => r.Updated) && !string.IsNullOrWhiteSpace(updates.WebExtensionDirectory))
            {
                BrowserExtensionBuilder.Build(store.Load(), updates.WebExtensionDirectory, SelfUpdater.CurrentVersion().ToString());
                text += ", eklenti yazıldı";
            }

            return text;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return $"web: hata ({ex.GetType().Name})";
        }
    }
}
