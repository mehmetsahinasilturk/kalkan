namespace Kalkan.Core.IO;

/// <summary>
/// Verilen kök yollardaki dosyaları özyinelemeli olarak listeler.
/// </summary>
/// <remarks>
/// Tasarım kararları:
/// <list type="bullet">
/// <item>Özyineleme yerine açık bir yığın kullanılır; çok derin klasör ağaçlarında StackOverflow olmaz.</item>
/// <item>Erişilemeyen bir klasör taramayı durdurmaz; durum raporlanır ve devam edilir.</item>
/// <item>Junction ve sembolik bağlantı klasörleri varsayılan olarak izlenmez. Windows'ta
///   "C:\Users\X\Application Data" gibi uyumluluk junction'ları döngü ve çift tarama yaratır.</item>
/// <item>OneDrive "yalnızca çevrimiçi" dosyaları atlanır; okumak indirmeyi tetikler.
///   Yerelde mevcut OneDrive dosyaları da reparse point taşır ama bağlantı değildir, onlar taranır.</item>
/// </list>
/// </remarks>
public sealed class FileEnumerator
{
    // FileAttributes enum'unda adı olmayan Windows bayrakları (FILE_ATTRIBUTE_RECALL_ON_*).
    private const FileAttributes RecallOnOpen = (FileAttributes)0x0004_0000;
    private const FileAttributes RecallOnDataAccess = (FileAttributes)0x0040_0000;
    private const FileAttributes CloudOnlyMask = FileAttributes.Offline | RecallOnOpen | RecallOnDataAccess;

    private static readonly EnumerationOptions s_listOptions = new()
    {
        IgnoreInaccessible = false,      // Erişim hatalarını görmek ve raporlamak istiyoruz.
        RecurseSubdirectories = false,   // Özyinelemeyi kendimiz yönetiyoruz.
        AttributesToSkip = 0,            // Gizli ve sistem dosyaları da taranmalı.
        ReturnSpecialDirectories = false,
    };

    private readonly ExclusionList _exclusions;
    private readonly bool _followDirectoryLinks;

    /// <summary>Yeni bir gezgin oluşturur.</summary>
    /// <param name="exclusions">Atlanacak yollar ve uzantılar.</param>
    /// <param name="followDirectoryLinks">Junction/sembolik bağlantı klasörlerine girilsin mi (döngü korumalı).</param>
    public FileEnumerator(ExclusionList exclusions, bool followDirectoryLinks = false)
    {
        ArgumentNullException.ThrowIfNull(exclusions);
        _exclusions = exclusions;
        _followDirectoryLinks = followDirectoryLinks;
    }

    /// <summary>Kök yollardaki tüm dosyaların tam yollarını tembel (lazy) olarak döndürür.</summary>
    /// <param name="roots">Dosya veya klasör yolları.</param>
    /// <param name="onIssue">Atlanan veya erişilemeyen öğeler için geri çağrı.</param>
    /// <param name="cancellationToken">İptal belirteci.</param>
    public IEnumerable<string> Enumerate(
        IEnumerable<string> roots,
        Action<EnumerationIssue>? onIssue = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(roots);

        foreach (string root in roots)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(root.Trim().Trim('"'));
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                onIssue?.Invoke(new EnumerationIssue(root, EnumerationIssueKind.InvalidPath, ex.Message));
                continue;
            }

            if (File.Exists(fullPath))
            {
                // Kullanıcı dosyayı açıkça seçti: yalnızca istisna kontrolü yapılır.
                if (!_exclusions.IsExcluded(fullPath))
                {
                    yield return fullPath;
                }

                continue;
            }

            if (!Directory.Exists(fullPath))
            {
                onIssue?.Invoke(new EnumerationIssue(fullPath, EnumerationIssueKind.RootNotFound, "Yol bulunamadı."));
                continue;
            }

            if (_exclusions.IsPathExcluded(fullPath))
            {
                continue;
            }

            foreach (string file in EnumerateTree(fullPath, onIssue, cancellationToken))
            {
                yield return file;
            }
        }
    }

    private IEnumerable<string> EnumerateTree(string root, Action<EnumerationIssue>? onIssue, CancellationToken cancellationToken)
    {
        var pending = new Stack<string>();
        pending.Push(root);

        // Bağlantılar izlendiğinde döngüyü önlemek için ziyaret edilen gerçek yollar.
        HashSet<string>? visited = _followDirectoryLinks
            ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) { root }
            : null;

        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string directory = pending.Pop();

            List<FileSystemInfo>? entries = ReadEntries(directory, onIssue);
            if (entries is null)
            {
                continue;
            }

            foreach (FileSystemInfo entry in entries)
            {
                if (entry is DirectoryInfo subdirectory)
                {
                    if (ShouldDescend(subdirectory, visited, onIssue))
                    {
                        pending.Push(subdirectory.FullName);
                    }
                }
                else if (entry is FileInfo file)
                {
                    if (_exclusions.IsExcluded(file.FullName))
                    {
                        continue;
                    }

                    if ((file.Attributes & CloudOnlyMask) != 0)
                    {
                        onIssue?.Invoke(new EnumerationIssue(
                            file.FullName,
                            EnumerationIssueKind.CloudPlaceholderSkipped,
                            "Dosya yalnızca bulutta; okumak indirmeyi tetikleyeceği için atlandı."));
                        continue;
                    }

                    yield return file.FullName;
                }
            }
        }
    }

    private bool ShouldDescend(DirectoryInfo directory, HashSet<string>? visited, Action<EnumerationIssue>? onIssue)
    {
        if (_exclusions.IsPathExcluded(directory.FullName))
        {
            return false;
        }

        bool isLink = (directory.Attributes & FileAttributes.ReparsePoint) != 0 && directory.LinkTarget is not null;

        if (isLink && !_followDirectoryLinks)
        {
            onIssue?.Invoke(new EnumerationIssue(
                directory.FullName,
                EnumerationIssueKind.DirectoryLinkSkipped,
                $"Bağlantı klasörü izlenmedi (hedef: {directory.LinkTarget})."));
            return false;
        }

        if (visited is not null)
        {
            string realPath = directory.FullName;
            if (isLink)
            {
                try
                {
                    realPath = directory.ResolveLinkTarget(returnFinalTarget: true)?.FullName ?? realPath;
                }
                catch (IOException)
                {
                    // Kırık bağlantı: hedef çözümlenemiyor, girmeye değmez.
                    return false;
                }
            }

            if (!visited.Add(Path.TrimEndingDirectorySeparator(realPath)))
            {
                onIssue?.Invoke(new EnumerationIssue(
                    directory.FullName,
                    EnumerationIssueKind.LinkLoopSkipped,
                    $"Döngü: '{realPath}' zaten taranıyor."));
                return false;
            }
        }

        return true;
    }

    private static List<FileSystemInfo>? ReadEntries(string directory, Action<EnumerationIssue>? onIssue)
    {
        try
        {
            return new DirectoryInfo(directory).EnumerateFileSystemInfos("*", s_listOptions).ToList();
        }
        catch (UnauthorizedAccessException ex)
        {
            onIssue?.Invoke(new EnumerationIssue(directory, EnumerationIssueKind.AccessDenied, ex.Message));
        }
        catch (IOException ex)
        {
            onIssue?.Invoke(new EnumerationIssue(directory, EnumerationIssueKind.IoError, ex.Message));
        }

        return null;
    }
}
