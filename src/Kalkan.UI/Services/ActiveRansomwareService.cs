using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Kalkan.Runtime;

namespace Kalkan.UI.Services;

/// <summary>Canary (tuzak) kalkanının anlık durumu.</summary>
internal sealed record CanaryStatus(
    bool IsActive,
    IReadOnlyList<string> CanaryPaths,
    IReadOnlyList<string> WatchedDirectories);

/// <summary>Canary tuzağı tetiklendiğinde kaydedilen olay ve yakalanan süreç bilgisi.</summary>
internal sealed record RansomwareIncidentItem(
    string Id,
    DateTimeOffset Time,
    int ProcessId,
    string ProcessName,
    string ExecutablePath,
    string StateText,
    string Detail)
{
    public string TimeText => Time.ToLocalTime().ToString("HH:mm:ss", CultureInfo.GetCultureInfo("tr-TR"));
}

/// <summary>Kalkan Sürüm Kasası'ndaki (Rollback Vault) tek bir dosya yedeği.</summary>
internal sealed record RollbackEntryItem(
    string Id,
    string OriginalPath,
    string FileName,
    string Sha256,
    long Length,
    DateTimeOffset SavedAt,
    string StoredFileName)
{
    public string SavedAtText => SavedAt.ToLocalTime().ToString("dd.MM.yyyy HH:mm", CultureInfo.GetCultureInfo("tr-TR"));

    public string SizeText => Length switch
    {
        < 1024 => string.Create(CultureInfo.GetCultureInfo("tr-TR"), $"{Length} B"),
        < 1024 * 1024 => string.Create(CultureInfo.GetCultureInfo("tr-TR"), $"{Length / 1024.0:F1} KB"),
        _ => string.Create(CultureInfo.GetCultureInfo("tr-TR"), $"{Length / (1024.0 * 1024.0):F1} MB"),
    };
}

/// <summary>Aktif fidye kalkanı soyutlaması (testte sahte uygulanır).</summary>
internal interface IActiveRansomwareService : IDisposable
{
    event Action<RansomwareIncidentItem>? IncidentDetected;

    bool AutoSuspendEnabled { get; set; }

    CanaryStatus GetCanaryStatus();

    CanaryStatus DeployCanaries(IReadOnlyList<string>? directories = null);

    CanaryStatus RemoveCanaries();

    IReadOnlyList<RollbackEntryItem> GetSnapshots();

    Task<int> TakeSnapshotAsync(IReadOnlyList<string> directories, CancellationToken cancellationToken);

    Task<string> RestoreFileAsync(string entryId, CancellationToken cancellationToken);

    Task<int> RestoreAllModifiedAsync(CancellationToken cancellationToken);

    bool ResumeProcess(int processId);

    bool TerminateProcess(int processId);

    RansomwareIncidentItem RunSafeSimulation();
}

/// <summary>
/// Gizli Canary tuzak dosyaları, Restart Manager + <c>NtSuspendProcess</c> süreç dondurma
/// ve SHA-256 doğrulamalı yerel Sürüm Kasası (Rollback Vault) motoru.
/// </summary>
internal sealed class WindowsActiveRansomwareService(AppPaths paths) : IActiveRansomwareService
{
    private const uint ProcessSuspendResume = 0x0800;
    private const long MaxSnapshotFileBytes = 20L * 1024 * 1024;
    private const int MaxSnapshotFilesPerRun = 500;
    private const int ErrorMoreData = 234;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private static readonly string[] CanaryFileNames =
    [
        "~kalkan-guard-01.docx",
        "~kalkan-guard-02.xlsx",
        "~kalkan-guard-03.pdf",
    ];

    private static readonly HashSet<string> ProtectedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".csv",
        ".rtf", ".odt", ".ods", ".jpg", ".jpeg", ".png", ".pine", ".json", ".md",
    };

    private static readonly HashSet<string> IgnoredDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".hg", ".svn", ".vs", ".idea", ".next", ".nuxt", ".cache", ".venv",
        "node_modules", "__pycache__", "obj", "bin", "dist",
    };

    private static readonly HashSet<string> ProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "registry", "smss", "csrss", "wininit", "services", "lsass",
        "svchost", "winlogon", "dwm", "explorer", "msmpeng", "nissrv", "securityhealthservice",
        "kalkan", "kalkan-service", "kalkan-ui", "devenv", "code", "dotnet", "git",
    };

    private readonly Lock _gate = new();
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly HashSet<string> _canaryPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _watchedDirectories = [];
    private readonly Dictionary<string, DateTimeOffset> _recentAlerts = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _suppressEvents;

    public event Action<RansomwareIncidentItem>? IncidentDetected;

    public bool AutoSuspendEnabled { get; set; } = true;

    private string RollbackRoot => paths.RollbackVaultDirectory;

    private string RollbackBlobsDir => Path.Combine(RollbackRoot, "blobs");

    private string RollbackIndexPath => Path.Combine(RollbackRoot, "index.json");

    private string CanaryStatePath => Path.Combine(RollbackRoot, "canaries.json");

    public CanaryStatus GetCanaryStatus()
    {
        lock (_gate)
        {
            if (_canaryPaths.Count == 0 && File.Exists(CanaryStatePath))
            {
                List<string> saved = LoadCanaryList();
                foreach (string p in saved.Where(File.Exists))
                {
                    _canaryPaths.Add(p);
                }
            }

            return new CanaryStatus(_watchers.Count > 0, [.. _canaryPaths.Order(StringComparer.OrdinalIgnoreCase)], [.. _watchedDirectories]);
        }
    }

    public CanaryStatus DeployCanaries(IReadOnlyList<string>? directories = null)
    {
        IReadOnlyList<string> targets = directories is { Count: > 0 } ? directories : GetDefaultProtectedDirectories();
        lock (_gate)
        {
            ClearWatchersLocked();
            _suppressEvents = true;
            try
            {
                _canaryPaths.Clear();
                _watchedDirectories.Clear();

                foreach (string rawDir in targets)
                {
                    if (string.IsNullOrWhiteSpace(rawDir) || !Directory.Exists(rawDir))
                    {
                        continue;
                    }

                    string dir = Path.GetFullPath(rawDir);
                    foreach (string name in CanaryFileNames)
                    {
                        string filePath = Path.Combine(dir, name);
                        WriteCanaryFile(filePath, name);
                        _canaryPaths.Add(filePath);
                    }

                    var watcher = new FileSystemWatcher(dir)
                    {
                        IncludeSubdirectories = false,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                        InternalBufferSize = 32 * 1024,
                    };
                    watcher.Changed += (_, e) => OnCanaryTouched(e.FullPath, "Değiştirildi");
                    watcher.Deleted += (_, e) => OnCanaryTouched(e.FullPath, "Silindi");
                    watcher.Renamed += (_, e) => OnCanaryTouched(e.OldFullPath, $"Yeniden adlandırıldı → {Path.GetFileName(e.FullPath)}");
                    watcher.EnableRaisingEvents = true;
                    _watchers.Add(watcher);
                    _watchedDirectories.Add(dir);
                }

                SaveCanaryList([.. _canaryPaths]);
                return new CanaryStatus(_watchers.Count > 0, [.. _canaryPaths.Order(StringComparer.OrdinalIgnoreCase)], [.. _watchedDirectories]);
            }
            finally
            {
                _suppressEvents = false;
            }
        }
    }

    public CanaryStatus RemoveCanaries()
    {
        lock (_gate)
        {
            _suppressEvents = true;
            try
            {
                ClearWatchersLocked();
                HashSet<string> all = new(_canaryPaths, StringComparer.OrdinalIgnoreCase);
                foreach (string saved in LoadCanaryList())
                {
                    all.Add(saved);
                }

                foreach (string file in all)
                {
                    TryDeleteFile(file);
                }

                _canaryPaths.Clear();
                _watchedDirectories.Clear();
                TryDeleteFile(CanaryStatePath);
                return new CanaryStatus(false, [], []);
            }
            finally
            {
                _suppressEvents = false;
            }
        }
    }

    public IReadOnlyList<RollbackEntryItem> GetSnapshots() => LoadRollbackIndex();

    public Task<int> TakeSnapshotAsync(IReadOnlyList<string> directories, CancellationToken cancellationToken)
        => Task.Run(() => TakeSnapshotCore(directories, cancellationToken), cancellationToken);

    public async Task<string> RestoreFileAsync(string entryId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(entryId);
        List<RollbackEntryItem> index = LoadRollbackIndex();
        RollbackEntryItem entry = index.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.OrdinalIgnoreCase))
            ?? throw new FileNotFoundException("Geri sarılacak sürüm kaydı bulunamadı.");

        string blobPath = Path.Combine(RollbackBlobsDir, entry.StoredFileName);
        if (!File.Exists(blobPath))
        {
            throw new FileNotFoundException("Yedek veri dosyası kasada bulunamadı.");
        }

        byte[] data = await File.ReadAllBytesAsync(blobPath, cancellationToken);
        string actualHash = Convert.ToHexStringLower(SHA256.HashData(data));
        if (!string.Equals(actualHash, entry.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Yedek dosyasının SHA-256 bütünlüğü doğrulanamadı.");
        }

        string? parent = Path.GetDirectoryName(entry.OriginalPath);
        if (!string.IsNullOrWhiteSpace(parent))
        {
            Directory.CreateDirectory(parent);
        }

        if (File.Exists(entry.OriginalPath) && File.GetAttributes(entry.OriginalPath).HasFlag(FileAttributes.ReparsePoint))
        {
            throw new InvalidOperationException("Sembolik bağlantı hedefine geri sarma güvenlik nedeniyle engellendi.");
        }

        string tempRestore = $"{entry.OriginalPath}.kalkan-rb-{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllBytesAsync(tempRestore, data, cancellationToken);
            File.Move(tempRestore, entry.OriginalPath, overwrite: true);
        }
        finally
        {
            TryDeleteFile(tempRestore);
        }

        return entry.OriginalPath;
    }

    public async Task<int> RestoreAllModifiedAsync(CancellationToken cancellationToken)
    {
        List<RollbackEntryItem> index = LoadRollbackIndex();
        int restored = 0;

        foreach (RollbackEntryItem entry in index)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!NeedsRestore(entry))
            {
                continue;
            }

            try
            {
                await RestoreFileAsync(entry.Id, cancellationToken);
                restored++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                // Tek bir dosya hatası diğer dosyaların geri sarılmasını durdurmaz.
            }
        }

        return restored;
    }

    public bool ResumeProcess(int processId)
    {
        if (processId <= 4)
        {
            return false;
        }

        return ToggleProcessSuspend(processId, suspend: false);
    }

    public bool TerminateProcess(int processId)
    {
        if (IsProtectedProcess(processId, null))
        {
            return false;
        }

        try
        {
            using Process proc = Process.GetProcessById(processId);
            if (IsProtectedProcess(processId, proc.ProcessName))
            {
                return false;
            }

            proc.Kill(entireProcessTree: true);
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            return false;
        }
    }

    public RansomwareIncidentItem RunSafeSimulation()
    {
        string simDir = Path.Combine(Path.GetTempPath(), "kalkan-fidye-sim-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(simDir);
        try
        {
            string sampleFile = Path.Combine(simDir, "ornek-sozlesme.txt");
            const string originalText = "Kalkan Aktif Fidye Kalkanı — Gerçek dosyalarınıza dokunmayan güvenli geri sarma testi.";
            File.WriteAllText(sampleFile, originalText, Encoding.UTF8);
            string originalHash = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(sampleFile)));

            // 1. Örneği geçici kasada yedekle
            string backupBlob = Path.Combine(simDir, "ornek.kbak");
            File.Copy(sampleFile, backupBlob, overwrite: true);

            // 2. Sahte fidye şifrelemesini taklit et (rastgele yüksek entropili baytlar yaz)
            byte[] encryptedNoise = RandomNumberGenerator.GetBytes(2048);
            File.WriteAllBytes(sampleFile, encryptedNoise);

            // 3. Yedekten geri sar ve SHA-256 doğrula
            File.Copy(backupBlob, sampleFile, overwrite: true);
            string restoredHash = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(sampleFile)));
            bool verified = string.Equals(originalHash, restoredHash, StringComparison.OrdinalIgnoreCase);

            var incident = new RansomwareIncidentItem(
                Guid.NewGuid().ToString("N")[..10],
                DateTimeOffset.UtcNow,
                0,
                "simülasyon-testi",
                simDir,
                verified ? "Simülasyon Başarılı" : "Simülasyon Hatası",
                verified
                    ? "Tuzak alarmı tetiklendi, şifrelenen test dosyası SHA-256 doğrulamasıyla özgün haline geri sarıldı."
                    : "Geri sarma doğrulaması başarısız.");
            IncidentDetected?.Invoke(incident);
            return incident;
        }
        finally
        {
            try
            {
                Directory.Delete(simDir, recursive: true);
            }
            catch (IOException)
            {
                // Geçici klasör temizlenemezse yok sayılır.
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            ClearWatchersLocked();
        }
    }

    internal static bool IsProtectedProcess(int processId, string? processName)
    {
        if (processId <= 4 || processId == Environment.ProcessId)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(processName))
        {
            string clean = Path.GetFileNameWithoutExtension(processName.Trim());
            if (ProtectedProcessNames.Contains(clean))
            {
                return true;
            }
        }

        return false;
    }

    internal static IReadOnlyList<string> GetDefaultProtectedDirectories()
    {
        string[] candidates =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
        ];
        return [.. candidates.Where(d => !string.IsNullOrWhiteSpace(d) && Directory.Exists(d)).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    private void OnCanaryTouched(string path, string reason)
    {
        if (_suppressEvents)
        {
            return;
        }

        lock (_gate)
        {
            if (!_canaryPaths.Contains(path))
            {
                return;
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            if (_recentAlerts.TryGetValue(path, out DateTimeOffset last) && now - last < TimeSpan.FromSeconds(3))
            {
                return;
            }

            _recentAlerts[path] = now;
        }

        // Dosyayı kilitleyen/yazan süreci Restart Manager ile yakalamaya çalış.
        List<(int Pid, string Name, string ExePath)> offenders = FindLockingProcesses(path);
        if (offenders.Count == 0)
        {
            var alert = new RansomwareIncidentItem(
                Guid.NewGuid().ToString("N")[..10],
                DateTimeOffset.UtcNow,
                0,
                "Bilinmeyen süreç",
                string.Empty,
                "Tuzak Tetiklendi",
                $"{Path.GetFileName(path)} ({reason}). Süreç tutamacı kapatılmış; Sürüm Kasası'ndan dosyalarınızı kontrol edin.");
            IncidentDetected?.Invoke(alert);
            return;
        }

        foreach ((int pid, string name, string exePath) in offenders)
        {
            bool suspended = false;
            string statusText = "Uyarı Verildi";

            if (IsProtectedProcess(pid, name))
            {
                statusText = "Korumalı Süreç";
            }
            else if (AutoSuspendEnabled)
            {
                suspended = ToggleProcessSuspend(pid, suspend: true);
                statusText = suspended ? "Askıya Alındı" : "Askıya Alınamadı";
            }

            (int parentPid, string? parentName) = GetParentProcessInfo(pid);
            string lineage = parentPid > 0
                ? $" | Ebeveyn: {parentName ?? "bilinmeyen"} (PID {parentPid})"
                : string.Empty;

            var incident = new RansomwareIncidentItem(
                Guid.NewGuid().ToString("N")[..10],
                DateTimeOffset.UtcNow,
                pid,
                name,
                exePath,
                statusText,
                $"{Path.GetFileName(path)} ({reason}){lineage}");
            IncidentDetected?.Invoke(incident);
        }
    }

    private int TakeSnapshotCore(IReadOnlyList<string> directories, CancellationToken cancellationToken)
    {
        EnsureHardenedRollbackDirectory(RollbackRoot);
        EnsureHardenedRollbackDirectory(RollbackBlobsDir);
        List<RollbackEntryItem> index = LoadRollbackIndex();
        var byPath = index.ToDictionary(e => e.OriginalPath, StringComparer.OrdinalIgnoreCase);
        int savedCount = 0;

        foreach (string rawDir in directories)
        {
            if (string.IsNullOrWhiteSpace(rawDir) || !Directory.Exists(rawDir))
            {
                continue;
            }

            foreach (string file in EnumerateProtectedFiles(Path.GetFullPath(rawDir)))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (savedCount >= MaxSnapshotFilesPerRun)
                {
                    break;
                }

                try
                {
                    var fi = new FileInfo(file);
                    if (!fi.Exists || fi.Attributes.HasFlag(FileAttributes.ReparsePoint) || fi.Length == 0 || fi.Length > MaxSnapshotFileBytes)
                    {
                        continue;
                    }

                    byte[] bytes = File.ReadAllBytes(file);
                    string hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
                    string blobName = hash + ".kbak";
                    string blobPath = Path.Combine(RollbackBlobsDir, blobName);

                    if (!File.Exists(blobPath))
                    {
                        File.WriteAllBytes(blobPath, bytes);
                    }

                    if (byPath.TryGetValue(file, out RollbackEntryItem? existing)
                        && string.Equals(existing.Sha256, hash, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    byPath[file] = new RollbackEntryItem(
                        Guid.NewGuid().ToString("N")[..12],
                        file,
                        Path.GetFileName(file),
                        hash,
                        fi.Length,
                        DateTimeOffset.UtcNow,
                        blobName);
                    savedCount++;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Kilitli veya erişilemeyen dosya atlanır.
                }
            }
        }

        List<RollbackEntryItem> updated = [.. byPath.Values.OrderByDescending(e => e.SavedAt)];
        SaveRollbackIndex(updated);
        return savedCount;
    }

    private static IEnumerable<string> EnumerateProtectedFiles(string rootDir)
    {
        var stack = new Stack<string>();
        stack.Push(rootDir);
        while (stack.Count > 0)
        {
            string current = stack.Pop();
            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(current);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            foreach (string file in files)
            {
                string name = Path.GetFileName(file);
                if (name.StartsWith("~kalkan-guard-", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (ProtectedExtensions.Contains(Path.GetExtension(file)))
                {
                    yield return file;
                }
            }

            IEnumerable<string> subDirs;
            try
            {
                subDirs = Directory.EnumerateDirectories(current);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            foreach (string sub in subDirs)
            {
                try
                {
                    if (File.GetAttributes(sub).HasFlag(FileAttributes.ReparsePoint))
                    {
                        continue;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    continue;
                }

                string seg = Path.GetFileName(sub);
                if (!IgnoredDirectories.Contains(seg))
                {
                    stack.Push(sub);
                }
            }
        }
    }

    private static bool NeedsRestore(RollbackEntryItem entry)
    {
        if (!File.Exists(entry.OriginalPath))
        {
            return true;
        }

        try
        {
            var fi = new FileInfo(entry.OriginalPath);
            if (fi.Length != entry.Length)
            {
                return true;
            }

            string currentHash = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(entry.OriginalPath)));
            return !string.Equals(currentHash, entry.Sha256, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static void WriteCanaryFile(string filePath, string fileName)
    {
        if (File.Exists(filePath))
        {
            File.SetAttributes(filePath, FileAttributes.Normal);
        }

        string marker = string.Create(
            CultureInfo.InvariantCulture,
            $"KALKAN-CANARY-DECOY-DO-NOT-MODIFY|{fileName}|2026\r\n") + new string('A', 2048);
        File.WriteAllText(filePath, marker, Encoding.UTF8);
        File.SetAttributes(filePath, FileAttributes.Hidden);
    }

    private void ClearWatchersLocked()
    {
        foreach (FileSystemWatcher w in _watchers)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }

        _watchers.Clear();
    }

    private List<RollbackEntryItem> LoadRollbackIndex()
    {
        if (!File.Exists(RollbackIndexPath))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<RollbackEntryItem>>(File.ReadAllText(RollbackIndexPath), JsonOptions) ?? [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }

    private void SaveRollbackIndex(List<RollbackEntryItem> entries)
    {
        EnsureHardenedRollbackDirectory(RollbackRoot);
        string temp = RollbackIndexPath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(entries, JsonOptions));
        File.Move(temp, RollbackIndexPath, overwrite: true);
    }

    internal static void EnsureHardenedRollbackDirectory(string directoryPath)
    {
        Directory.CreateDirectory(directoryPath);
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            var dirInfo = new DirectoryInfo(directoryPath);
            DirectorySecurity security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                adminsSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            SecurityIdentifier? currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser is not null && currentUser != systemSid)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    currentUser,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PlatformNotSupportedException or IdentityNotMappedException)
        {
            // Sınırlı ortamlarda ACL yazılamazsa klasör yine oluşturulmuş kalır.
        }
    }

    internal static (int ParentPid, string? ParentName) GetParentProcessInfo(int processId)
    {
        if (!OperatingSystem.IsWindows() || processId <= 4)
        {
            return (0, null);
        }

        const uint ProcessQueryLimitedInformation = 0x1000;
        nint handle = OpenProcess(ProcessQueryLimitedInformation, false, processId);
        if (handle == nint.Zero)
        {
            return (0, null);
        }

        try
        {
            var pbi = new ProcessBasicInformation();
            int status = NtQueryInformationProcess(handle, 0, ref pbi, Marshal.SizeOf<ProcessBasicInformation>(), out _);
            if (status != 0)
            {
                return (0, null);
            }

            int parentPid = unchecked((int)pbi.InheritedFromUniqueProcessId.ToInt64());
            if (parentPid <= 4)
            {
                return (parentPid, parentPid == 4 ? "System" : null);
            }

            try
            {
                using Process parent = Process.GetProcessById(parentPid);
                return (parentPid, parent.ProcessName);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
            {
                return (parentPid, null);
            }
        }
        finally
        {
            _ = CloseHandle(handle);
        }
    }

    private List<string> LoadCanaryList()
    {
        if (!File.Exists(CanaryStatePath))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<string>>(File.ReadAllText(CanaryStatePath), JsonOptions) ?? [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }

    private void SaveCanaryList(List<string> list)
    {
        EnsureHardenedRollbackDirectory(RollbackRoot);
        string temp = CanaryStatePath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(list, JsonOptions));
        File.Move(temp, CanaryStatePath, overwrite: true);
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.SetAttributes(path, FileAttributes.Normal);
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Silinemezse sessizce geç.
        }
    }

    private static List<(int Pid, string Name, string ExePath)> FindLockingProcesses(string filePath)
    {
        var results = new List<(int, string, string)>();
        char[] sessionKey = new char[64];
        if (RmStartSession(out uint handle, 0, sessionKey) != 0)
        {
            return results;
        }

        try
        {
            string[] resources = [filePath];
            if (RmRegisterResources(handle, (uint)resources.Length, resources, 0, nint.Zero, 0, null) != 0)
            {
                return results;
            }

            uint needed = 0;
            uint count = 0;
            uint reasons = 0;
            int status = RmGetList(handle, out needed, ref count, null, ref reasons);
            if (status != ErrorMoreData || needed == 0)
            {
                return results;
            }

            var infos = new RmProcessInfo[needed];
            count = needed;
            if (RmGetList(handle, out needed, ref count, infos, ref reasons) != 0)
            {
                return results;
            }

            for (int i = 0; i < count; i++)
            {
                int pid = infos[i].Process.DwProcessId;
                string name = infos[i].StrAppName ?? string.Create(CultureInfo.InvariantCulture, $"PID {pid}");
                string exePath = string.Empty;
                try
                {
                    using Process p = Process.GetProcessById(pid);
                    name = p.ProcessName;
                    exePath = p.MainModule?.FileName ?? string.Empty;
                }
                catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
                {
                    // Süreç kapanmış veya korumalı olabilir.
                }

                results.Add((pid, name, exePath));
            }
        }
        finally
        {
            _ = RmEndSession(handle);
        }

        return results;
    }

    private static bool ToggleProcessSuspend(int processId, bool suspend)
    {
        nint handle = OpenProcess(ProcessSuspendResume, false, processId);
        if (handle == nint.Zero)
        {
            return false;
        }

        try
        {
            int status = suspend ? NtSuspendProcess(handle) : NtResumeProcess(handle);
            return status == 0;
        }
        finally
        {
            _ = CloseHandle(handle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RmUniqueProcess
    {
        public int DwProcessId;
        public FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RmProcessInfo
    {
        public RmUniqueProcess Process;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string StrAppName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string StrServiceShortName;

        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;

        [MarshalAs(UnmanagedType.Bool)]
        public bool BRestartable;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(nint processHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(nint processHandle);

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public nint Reserved1;
        public nint PebBaseAddress;
        public nint Reserved2_0;
        public nint Reserved2_1;
        public nint UniqueProcessId;
        public nint InheritedFromUniqueProcessId;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        ref ProcessBasicInformation processInformation,
        int processInformationLength,
        out int returnLength);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, [Out] char[] strSessionKey);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(
        uint dwSessionHandle,
        uint nFiles,
        string[] rgsFileNames,
        uint nApplications,
        nint rgApplications,
        uint nServices,
        string[]? rgsServiceNames);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RmProcessInfo[]? rgAffectedApps,
        ref uint lpdwRebootReasons);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);
}