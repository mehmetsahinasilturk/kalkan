using Kalkan.Runtime;

namespace Kalkan.Service;

/// <summary>Zamanlanmış tarama için sonraki çalışma zamanını hesaplar (saf işlev; kolay test edilir).</summary>
internal static class ScheduleCalculator
{
    private static readonly string[] UserFolders = ["Downloads", "Desktop"];
    private static readonly string[] DocumentFolders = ["Documents", "Pictures", "Desktop", "Downloads"];

    /// <summary>
    /// <paramref name="after"/>'dan sonraki ilk çalışma zamanı; zamanlama kapalıysa <c>null</c>.
    /// Saat, verilen saat diliminin yerel saatidir.
    /// </summary>
    public static DateTimeOffset? NextScan(ScheduleSettings schedule, DateTimeOffset after, TimeZoneInfo zone)
    {
        ArgumentNullException.ThrowIfNull(schedule);
        ArgumentNullException.ThrowIfNull(zone);
        if (!schedule.Enabled || !TimeOnly.TryParseExact(schedule.Time, "HH:mm", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out TimeOnly time))
        {
            return null;
        }

        DateTime localAfter = TimeZoneInfo.ConvertTime(after, zone).DateTime;
        for (int dayOffset = 0; dayOffset <= 8; dayOffset++)
        {
            DateTime candidate = localAfter.Date.AddDays(dayOffset).Add(time.ToTimeSpan());
            if (schedule.Days.Count > 0 && !schedule.Days.Contains(candidate.DayOfWeek))
            {
                continue;
            }

            var result = new DateTimeOffset(candidate, zone.GetUtcOffset(candidate));
            if (result > after)
            {
                return result;
            }
        }

        return null;
    }

    /// <summary>Taranacak kökler; ayarda yoksa kullanıcı profilleri.</summary>
    public static IReadOnlyList<string> ScanRoots(ScheduleSettings schedule)
        => schedule.Paths.Count > 0 ? schedule.Paths : [Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users")];

    /// <summary>İzlenecek klasörler; ayarda yoksa her kullanıcının İndirilenler ve Masaüstü klasörleri.</summary>
    public static IReadOnlyList<string> WatchRoots(RealtimeSettings realtime)
    {
        if (realtime.WatchPaths.Count > 0)
        {
            return realtime.WatchPaths;
        }

        string users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
        if (!Directory.Exists(users))
        {
            return [];
        }

        var roots = new List<string>();
        try
        {
            foreach (string profile in Directory.EnumerateDirectories(users))
            {
                roots.AddRange(UserFolders.Select(name => Path.Combine(profile, name)).Where(Directory.Exists));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Okunamayan profil atlanır.
        }

        return roots;
    }

    /// <summary>Fidye izlemesi için klasörler; ayarda yoksa her kullanıcının Belgeler, Resimler, Masaüstü ve İndirilenler klasörleri.</summary>
    public static IReadOnlyList<string> RansomwareRoots(RansomwareSettings ransomware)
    {
        if (ransomware.WatchPaths.Count > 0)
        {
            return ransomware.WatchPaths;
        }

        string users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
        if (!Directory.Exists(users))
        {
            return [];
        }

        var roots = new List<string>();
        try
        {
            foreach (string profile in Directory.EnumerateDirectories(users))
            {
                roots.AddRange(DocumentFolders.Select(name => Path.Combine(profile, name)).Where(Directory.Exists));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Okunamayan profil atlanır.
        }

        return roots;
    }
}
