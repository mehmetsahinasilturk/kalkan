using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Core.Trust;
using Kalkan.Engines.Trust;
using Kalkan.Updater;
using Kalkan.Updater.SelfUpdate;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan self-update</c>: yeni sürümü denetler; <c>--download</c> ile indirip doğrular. Kurulumu yapmaz.</summary>
internal static class SelfUpdateCommand
{
    /// <summary>Manifest adresini geçersiz kılan ortam değişkeni (yalnızca HTTPS).</summary>
    public const string UrlVariable = "KALKAN_SELFUPDATE_URL";

    public static Command Create(CliContext context)
    {
        var download = new Option<bool>("--download") { Description = "Yeni sürüm varsa paketi indir, doğrula ve aç (kurulum yapılmaz)." };
        var url = new Option<string?>("--manifest-url") { Description = "Sürüm bildirimi adresi (yalnızca HTTPS)." };
        var command = new Command("self-update", "Kalkan'ın yeni sürümünü denetler (HTTPS + SHA-256 doğrulama; otomatik kurulum yok).") { download, url };
        command.SetAction((parseResult, cancellationToken) => RunAsync(
            context, parseResult.GetValue(download), parseResult.GetValue(url), cancellationToken));
        return command;
    }

    internal static async Task<int> RunAsync(CliContext context, bool download, string? manifestUrl, CancellationToken cancellationToken)
    {
        string text = manifestUrl ?? context.GetEnvironmentVariable(UrlVariable) ?? SelfUpdater.DefaultManifestUrl;
        if (!Uri.TryCreate(text, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            await context.Error.WriteLineAsync("Sürüm bildirimi adresi geçerli bir HTTPS adresi olmalı.");
            return ExitCodes.Error;
        }

        string staging = Path.Combine(context.Paths.Root, "selfupdate");
        try
        {
            using var downloader = new SecureDownloader(Path.Combine(staging, "tmp"), context.UpdateHttpHandler);
            var updater = new SelfUpdater(downloader);
            Version current = SelfUpdater.CurrentVersion();
            SelfUpdateOffer? offer = await updater.CheckAsync(uri, current, cancellationToken);
            if (offer is null)
            {
                await context.Out.WriteLineAsync($"Kalkan güncel (sürüm {current}).");
                return ExitCodes.Clean;
            }

            await context.Out.WriteLineAsync($"Yeni sürüm var: {offer.Version} (kurulu: {current}).");
            if (!string.IsNullOrWhiteSpace(offer.Notes))
            {
                await context.Out.WriteLineAsync(offer.Notes);
            }

            if (!download)
            {
                await context.Out.WriteLineAsync("İndirmek için: kalkan self-update --download");
                return ExitCodes.Clean;
            }

            StagedUpdate staged = await updater.DownloadAndStageAsync(offer, staging, cancellationToken);
            await context.Out.WriteLineAsync($"Paket indirildi ve doğrulandı: {staged.Directory}");
            string exe = Path.Combine(staged.Directory, "kalkan.exe");
            if (File.Exists(exe) && OperatingSystem.IsWindows())
            {
                FileTrust trust = new AuthenticodeTrustProvider().Evaluate(exe);
                string signature = trust.IsValidlySigned ? $"imzalı ({trust.Publisher})" : "İMZASIZ veya geçersiz imza";
                await context.Out.WriteLineAsync($"kalkan.exe imzası: {signature}");
            }

            await context.Out.WriteLineAsync("Kurmak için yönetici PowerShell'de çalıştırın:");
            await context.Out.WriteLineAsync($"  powershell -ExecutionPolicy Bypass -File \"{staged.InstallScript}\"");
            return ExitCodes.Clean;
        }
        catch (UpdateException ex)
        {
            await context.Error.WriteLineAsync($"Güncelleme denetlenemedi: {ex.Message}");
            return ExitCodes.Error;
        }
    }
}
