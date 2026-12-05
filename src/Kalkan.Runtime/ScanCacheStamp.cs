using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Kalkan.Storage;
using Kalkan.Storage.Updates;

namespace Kalkan.Runtime;

/// <summary>
/// Tarama önbelleğinin damgasını üretir: damga, "temiz" kararını etkileyebilecek her şeyin özetidir
/// (motor kümesi ve sürümleri, güncelleme durumları, kullanıcı kuralları, Kalkan sürümü).
/// Bunlardan biri değişirse eski "temiz" kayıtlar kullanılmaz.
/// </summary>
internal static class ScanCacheStamp
{
    public static string Compute(AppPaths paths, IEnumerable<string> engineDescriptions, KalkanDatabase database)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(engineDescriptions);
        ArgumentNullException.ThrowIfNull(database);

        var text = new StringBuilder();
        text.Append("kalkan=").Append(typeof(ScanCacheStamp).Assembly.GetName().Version).Append('\n');
        foreach (string description in engineDescriptions)
        {
            text.Append("engine=").Append(description).Append('\n');
        }

        foreach (UpdateState state in new UpdateStateStore(database).GetAll().OrderBy(s => s.Source, StringComparer.Ordinal))
        {
            text.Append("update=").Append(state.Source).Append('|').Append(state.Version).Append('|')
                .Append(state.LastSuccess?.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)).Append('|')
                .Append(state.ItemCount?.ToString(CultureInfo.InvariantCulture)).Append('\n');
        }

        text.Append("rules=").Append(DirectoryFingerprint(paths.YaraRulesDirectory)).Append('\n');
        text.Append("yaraforge=").Append(DirectoryFingerprint(paths.ManagedYaraDirectory)).Append('\n');
        text.Append("clamav=").Append(DirectoryFingerprint(paths.ClamAvDatabaseDirectory)).Append('\n');
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString())));
    }

    /// <summary>Klasördeki dosya sayısı, toplam boyutu ve en yeni değişiklik zamanı.</summary>
    internal static string DirectoryFingerprint(string directory)
    {
        if (!Directory.Exists(directory))
        {
            return "-";
        }

        long count = 0;
        long size = 0;
        long newest = 0;
        try
        {
            foreach (FileInfo file in new DirectoryInfo(directory).EnumerateFiles("*", SearchOption.AllDirectories))
            {
                count++;
                size += file.Length;
                newest = Math.Max(newest, file.LastWriteTimeUtc.Ticks);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "?" + Guid.NewGuid().ToString("N"); // Okunamadı: önbelleği kullanma.
        }

        return string.Create(CultureInfo.InvariantCulture, $"{count}:{size}:{newest}");
    }
}
