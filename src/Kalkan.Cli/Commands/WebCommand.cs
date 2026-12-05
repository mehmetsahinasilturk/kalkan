using System.CommandLine;
using Kalkan.Cli.Infrastructure;
using Kalkan.Updater;
using Kalkan.Updater.SelfUpdate;
using Kalkan.Updater.Web;

namespace Kalkan.Cli.Commands;

/// <summary><c>kalkan web</c>: web koruması ve reklam engelleme listeleri, adres denetimi ve Chrome/Edge eklentisi.</summary>
/// <remarks>
/// Gerçek zamanlı koruma tarayıcı eklentisiyle sağlanır (ADR 0014). Sistem DNS'i, proxy'si, hosts dosyası veya tarayıcı
/// politikaları değiştirilmez. Yalnızca liste indirilir; ziyaret edilen adresler hiçbir yere gönderilmez.
/// </remarks>
internal static class WebCommand
{
    public static Command Create(CliContext context)
    {
        var update = new Command("update", "Zararlı, kimlik avı ve reklam listelerini indirir (HTTPS, doğrulamalı).");
        update.SetAction((_, token) => UpdateAsync(context, token));

        var urlArgument = new Argument<string>("url") { Description = "Denetlenecek adres veya alan adı." };
        var check = new Command("check", "Bir adresin engellenip engellenmeyeceğini gösterir (çıkış kodu 1 = engellenir).") { urlArgument };
        check.SetAction((parseResult, _) => CheckAsync(context, parseResult.GetValue(urlArgument)!));

        var status = new Command("status", "Liste boyutlarını gösterir.");
        status.SetAction((_, _) => StatusAsync(context));

        var output = new Option<string?>("--out") { Description = "Eklentinin yazılacağı klasör (varsayılan: <veri klasörü>/web/extension)." };
        var extension = new Command("extension", "Chrome/Edge için 'Kalkan Web Koruması' eklentisini üretir.") { output };
        extension.SetAction((parseResult, _) => ExtensionAsync(context, parseResult.GetValue(output)));

        return new Command("web", "Web koruması ve reklam engelleme (Chrome/Edge eklentisi).") { update, check, status, extension };
    }

    private static async Task<int> UpdateAsync(CliContext context, CancellationToken cancellationToken)
    {
        var store = new WebListStore(context.Paths.WebDirectory);
        using var downloader = new SecureDownloader(Path.Combine(context.Paths.UpdateStagingDirectory, "web"), context.UpdateHttpHandler);
        var updater = new WebListUpdater(downloader, store);
        IReadOnlyList<WebUpdateResult> results = await updater.UpdateAsync(WebListSource.Defaults, cancellationToken);
        foreach (WebUpdateResult result in results)
        {
            string line = result.Updated
                ? $"✔ {result.Source}: {result.Count} alan adı ({result.Category})."
                : $"✘ {result.Source}: {result.Error}";
            await context.Out.WriteLineAsync(line);
        }

        if (results.Any(r => r.Updated))
        {
            await context.Out.WriteLineAsync("Eklentiyi yenilemek için: kalkan web extension");
        }

        return results.All(r => r.Updated) ? ExitCodes.Clean : ExitCodes.Error;
    }

    private static async Task<int> CheckAsync(CliContext context, string url)
    {
        WebVerdict verdict = new WebListStore(context.Paths.WebDirectory).Load().Check(url);
        if (!verdict.Blocked)
        {
            await context.Out.WriteLineAsync($"İzin verilir: {url}");
            return ExitCodes.Clean;
        }

        await context.Out.WriteLineAsync($"ENGELLENİR ({verdict.Category}): {verdict.Domain}");
        return ExitCodes.ThreatsFound;
    }

    private static async Task<int> StatusAsync(CliContext context)
    {
        WebFilter filter = new WebListStore(context.Paths.WebDirectory).Load();
        foreach (WebCategory category in Enum.GetValues<WebCategory>())
        {
            await context.Out.WriteLineAsync($"{category,-9} {filter.Count(category),9} alan adı");
        }

        await context.Out.WriteLineAsync($"Liste klasörü: {context.Paths.WebDirectory}");
        return ExitCodes.Clean;
    }

    private static async Task<int> ExtensionAsync(CliContext context, string? output)
    {
        string directory = output ?? Path.Combine(context.Paths.WebDirectory, "extension");
        WebFilter filter = new WebListStore(context.Paths.WebDirectory).Load();
        BrowserExtensionBuilder.Build(filter, directory, SelfUpdater.CurrentVersion().ToString());
        await context.Out.WriteLineAsync($"Eklenti yazıldı: {directory}");
        await context.Out.WriteLineAsync(
            $"Reklam: {filter.Count(WebCategory.Ads)}, zararlı: {filter.Count(WebCategory.Malware)}, kimlik avı: {filter.Count(WebCategory.Phishing)} alan adı.");
        if (filter.Count(WebCategory.Ads) == 0 && filter.Count(WebCategory.Phishing) == 0)
        {
            await context.Out.WriteLineAsync("Uyarı: listeler boş. Önce 'kalkan web update' çalıştırın.");
        }

        await context.Out.WriteLineAsync("Kurulum: tarayıcıda chrome://extensions (Edge: edge://extensions) → Geliştirici modu → Paketlenmemiş öğe yükle → bu klasör.");
        return ExitCodes.Clean;
    }
}
