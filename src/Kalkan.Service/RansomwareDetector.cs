using Kalkan.Runtime;

namespace Kalkan.Service;

/// <summary>Bir dosyada gözlenen etkinlik türü.</summary>
internal enum FileActivityKind
{
    Created,
    Modified,
    Renamed,
    Deleted,
}

/// <summary>İzlenen klasörde görülen tek bir dosya olayı.</summary>
/// <param name="Path">Dosyanın (yeni) yolu.</param>
/// <param name="OldPath">Yeniden adlandırmada eski yol.</param>
/// <param name="Kind">Olay türü.</param>
/// <param name="At">Olayın gözlendiği an.</param>
internal sealed record FileActivity(string Path, string? OldPath, FileActivityKind Kind, DateTimeOffset At);

/// <summary>Fidye yazılımı davranışı şüphesi.</summary>
/// <param name="Folder">Etkinliğin en yoğun olduğu klasör.</param>
/// <param name="Score">Penceredeki toplam puan.</param>
/// <param name="SuspiciousFiles">Şifrelenmiş görünen dosya sayısı.</param>
/// <param name="Reason">Kullanıcıya gösterilecek özet.</param>
/// <param name="Samples">Birkaç örnek dosya yolu.</param>
/// <param name="At">Uyarı anı.</param>
internal sealed record RansomwareAlert(string Folder, int Score, int SuspiciousFiles, string Reason, IReadOnlyList<string> Samples, DateTimeOffset At);

/// <summary>
/// Dosya olaylarından fidye yazılımı davranışını sezen saf mantık (G/Ç yok; test edilebilir).
/// </summary>
/// <remarks>
/// <para>
/// Kayan bir pencerede (varsayılan 30 sn) her <em>benzersiz</em> dosya en çok bir kez puan getirir:
/// fidye notu adı +5; belge uzantısının değiştirilmesi/eklenmesi +1; rastgeleye yakın (yüksek entropili) içerik +1;
/// belge dosyasının silinmesi +1. Uyarı için hem toplam puan eşiği hem de en az eşik/5 (en az 3) "şifrelenmiş görünen"
/// dosya gerekir; böylece yalnızca toplu silme veya toplu kopyalama uyarı üretmez.
/// </para>
/// <para>
/// Kullanıcı modu izlemesi olayı hangi sürecin yaptığını bilmez; bu yüzden dedektör süreç sonlandırmaz ve dosyaya
/// dokunmaz, yalnızca uyarı üretir.
/// </para>
/// </remarks>
internal sealed class RansomwareDetector
{
    private static readonly HashSet<string> DocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".rtf", ".odt", ".ods", ".csv",
        ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".heic", ".psd", ".mp3", ".mp4", ".mov", ".sql", ".db", ".sqlite", ".zip",
    };

    /// <summary>Zaten sıkıştırılmış/şifreli doğası gereği yüksek entropili veya geçici uzantılar: entropi kanıtı sayılmaz.</summary>
    private static readonly HashSet<string> NaturallyHighEntropy = new(StringComparer.OrdinalIgnoreCase)
    {
        ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".cab", ".msi", ".iso", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic",
        ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".webm", ".flac", ".aac", ".ogg", ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods",
    };

    private static readonly HashSet<string> IgnoredDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".hg", ".svn", ".vs", ".idea", ".next", ".nuxt", ".cache", ".venv",
        "node_modules", "__pycache__", "obj", "bin",
    };

    private static readonly HashSet<string> IgnoredExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".crdownload", ".part", ".partial", ".download", ".temp", ".lnk", ".ini",
    };

    private static readonly string[] NoteFragments =
    [
        "decrypt", "recover", "restore_files", "restore-files", "how_to", "how-to", "readme_for", "read_me_to", "_readme", "!readme", "ransom", "your_files", "your-files", "files_encrypted", "_help_",
    ];

    private readonly RansomwareSettings _settings;
    private readonly Func<string, bool> _looksEncrypted;
    private readonly Dictionary<string, PathState> _paths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _gate = new();
    private DateTimeOffset? _lastAlert;

    /// <param name="settings">Eşik ve pencere ayarları.</param>
    /// <param name="looksEncrypted">Dosyanın içeriği şifrelenmiş görünüyor mu (G/Ç burada; testlerde sahte).</param>
    public RansomwareDetector(RansomwareSettings settings, Func<string, bool> looksEncrypted)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(looksEncrypted);
        _settings = settings;
        _looksEncrypted = looksEncrypted;
    }

    /// <summary>Penceredeki izlenen benzersiz dosya sayısı (testler için).</summary>
    public int TrackedCount
    {
        get
        {
            lock (_gate)
            {
                return _paths.Count;
            }
        }
    }

    /// <summary>Olayı değerlendirir; eşik aşıldıysa uyarı döndürür.</summary>
    public RansomwareAlert? Observe(FileActivity activity)
    {
        ArgumentNullException.ThrowIfNull(activity);
        string extension = System.IO.Path.GetExtension(activity.Path);
        if (IsIgnoredDirectory(activity.Path)
            || (activity.OldPath is not null && IsIgnoredDirectory(activity.OldPath))
            || IgnoredExtensions.Contains(extension))
        {
            return null;
        }

        lock (_gate)
        {
            Prune(activity.At);
            if (!_paths.TryGetValue(activity.Path, out PathState? state))
            {
                state = new PathState(activity.At);
                _paths[activity.Path] = state;
            }

            state.LastSeen = activity.At;
            Score(activity, state);
            return Evaluate(activity.At);
        }
    }

    internal static bool IsIgnoredDirectory(string path)
    {
        string? directory = System.IO.Path.GetDirectoryName(path);
        if (string.IsNullOrEmpty(directory))
        {
            return false;
        }

        foreach (string segment in directory.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (IgnoredDirectories.Contains(segment))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsNoteName(string path)
    {
        string name = System.IO.Path.GetFileNameWithoutExtension(path);
        string extension = System.IO.Path.GetExtension(path);
        if (extension is not ("" or ".txt" or ".html" or ".hta" or ".htm" or ".url"))
        {
            return false;
        }

        return NoteFragments.Any(fragment => name.Contains(fragment, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Adın içinde, başka bir uzantıdan önce belge uzantısı var mı (<c>rapor.docx.locked</c>).</summary>
    internal static bool HasDocumentExtensionBeforeLast(string path)
    {
        string name = System.IO.Path.GetFileName(path);
        string withoutLast = System.IO.Path.GetFileNameWithoutExtension(name);
        return DocumentExtensions.Contains(System.IO.Path.GetExtension(withoutLast));
    }

    private void Score(FileActivity activity, PathState state)
    {
        switch (activity.Kind)
        {
            case FileActivityKind.Deleted:
                if (DocumentExtensions.Contains(System.IO.Path.GetExtension(activity.Path)))
                {
                    state.Deleted = true;
                }

                return;

            case FileActivityKind.Created:
                if (IsNoteName(activity.Path))
                {
                    state.Note = true;
                }
                else if (HasDocumentExtensionBeforeLast(activity.Path) && _looksEncrypted(activity.Path))
                {
                    state.ExtensionChanged = true;
                    state.Entropy = true;
                }

                return;

            case FileActivityKind.Renamed:
                if (IsNoteName(activity.Path))
                {
                    state.Note = true;
                    return;
                }

                if (activity.OldPath is not null && ExtensionChanged(activity.OldPath, activity.Path))
                {
                    state.ExtensionChanged = true;
                }

                SampleEntropy(activity.Path, state);
                return;

            case FileActivityKind.Modified:
                SampleEntropy(activity.Path, state);
                return;
        }
    }

    private static bool ExtensionChanged(string oldPath, string newPath)
    {
        string oldExtension = System.IO.Path.GetExtension(oldPath);
        string newExtension = System.IO.Path.GetExtension(newPath);
        return DocumentExtensions.Contains(oldExtension)
            && !string.Equals(oldExtension, newExtension, StringComparison.OrdinalIgnoreCase)
            && !IgnoredExtensions.Contains(newExtension);
    }

    private void SampleEntropy(string path, PathState state)
    {
        // Aynı dosya için pencerede bir kez örneklenir: yazma sırasında onlarca "Changed" olayı gelir.
        if (state.Sampled || NaturallyHighEntropy.Contains(System.IO.Path.GetExtension(path)))
        {
            return;
        }

        state.Sampled = true;
        state.Entropy = _looksEncrypted(path);
    }

    private RansomwareAlert? Evaluate(DateTimeOffset now)
    {
        int score = 0;
        int suspicious = 0;
        var folders = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var samples = new List<string>();
        foreach ((string path, PathState state) in _paths)
        {
            int points = state.Points;
            if (points == 0)
            {
                continue;
            }

            score += points;
            if (state.Suspicious)
            {
                suspicious++;
                string folder = System.IO.Path.GetDirectoryName(path) ?? path;
                folders[folder] = folders.GetValueOrDefault(folder) + 1;
                if (samples.Count < 5)
                {
                    samples.Add(path);
                }
            }
        }

        int needed = Math.Max(3, _settings.Threshold / 5);
        if (score < _settings.Threshold || suspicious < needed)
        {
            return null;
        }

        if (_lastAlert is { } last && now - last < TimeSpan.FromMinutes(_settings.CooldownMinutes))
        {
            return null;
        }

        _lastAlert = now;
        string topFolder = folders.OrderByDescending(f => f.Value).Select(f => f.Key).FirstOrDefault() ?? string.Empty;
        string reason = $"{_settings.WindowSeconds} saniye içinde {suspicious} dosya şifrelenmiş/yeniden adlandırılmış görünüyor (puan {score}).";
        return new RansomwareAlert(topFolder, score, suspicious, reason, samples, now);
    }

    private void Prune(DateTimeOffset now)
    {
        TimeSpan window = TimeSpan.FromSeconds(_settings.WindowSeconds);
        List<string>? expired = null;
        foreach ((string path, PathState state) in _paths)
        {
            if (now - state.LastSeen > window)
            {
                (expired ??= []).Add(path);
            }
        }

        if (expired is not null)
        {
            foreach (string path in expired)
            {
                _paths.Remove(path);
            }
        }
    }

    private sealed class PathState(DateTimeOffset firstSeen)
    {
        public DateTimeOffset FirstSeen { get; } = firstSeen;

        public DateTimeOffset LastSeen { get; set; } = firstSeen;

        public bool Note { get; set; }

        public bool ExtensionChanged { get; set; }

        public bool Entropy { get; set; }

        public bool Sampled { get; set; }

        public bool Deleted { get; set; }

        public bool Suspicious => Note || ExtensionChanged || Entropy;

        public int Points => (Note ? 5 : 0) + (ExtensionChanged ? 1 : 0) + (Entropy ? 1 : 0) + (Deleted ? 1 : 0);
    }
}

/// <summary>Dosyanın ilk baytlarına bakarak içeriğin rastgeleye yakın (şifrelenmiş/sıkıştırılmış) olup olmadığını söyler.</summary>
internal static class EntropySampler
{
    private const int SampleBytes = 16 * 1024;
    private const int MinimumBytes = 1024;
    private const double Threshold = 7.5;

    /// <summary>Shannon entropisi (bit/bayt, 0-8).</summary>
    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return 0;
        }

        Span<int> counts = stackalloc int[256];
        foreach (byte b in data)
        {
            counts[b]++;
        }

        double entropy = 0;
        foreach (int count in counts)
        {
            if (count == 0)
            {
                continue;
            }

            double p = (double)count / data.Length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }

    /// <summary>Dosya okunabiliyor, en az 1 KB ve ilk 16 KB'ı ≥ 7,5 bit/bayt entropili mi.</summary>
    public static bool LooksEncrypted(string path)
    {
        try
        {
            using var stream = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
                BufferSize = 0,
            });
            byte[] buffer = new byte[SampleBytes];
            int read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return read >= MinimumBytes && Entropy(buffer.AsSpan(0, read)) >= Threshold;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
