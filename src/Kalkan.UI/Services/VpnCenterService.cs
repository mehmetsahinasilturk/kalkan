using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kalkan.Runtime;

namespace Kalkan.UI.Services;

/// <summary>Cloudflare WARP istemcisinin anlık durumu.</summary>
internal sealed record WarpStatus(
    bool IsCliInstalled,
    bool IsConnected,
    string StatusText,
    string Detail);

/// <summary>Kayıtlı WireGuard istemci tünel profili.</summary>
internal sealed record WireGuardProfileItem(
    string Id,
    string Name,
    string Endpoint,
    string AllowedIps,
    string ConfigContent,
    bool IsConnected,
    DateTimeOffset UpdatedAt)
{
    public string StateText => IsConnected ? "BAĞLI" : "Hazır";

    public string UpdatedAtText => UpdatedAt.ToLocalTime().ToString("dd.MM.yyyy HH:mm", CultureInfo.GetCultureInfo("tr-TR"));
}

/// <summary>Gizli Ağ / VPN (WARP + WireGuard) servis soyutlaması.</summary>
internal interface IVpnCenterService
{
    WarpStatus GetWarpStatus();

    Task<WarpStatus> ConnectWarpAsync(CancellationToken cancellationToken);

    Task<WarpStatus> DisconnectWarpAsync(CancellationToken cancellationToken);

    IReadOnlyList<WireGuardProfileItem> GetProfiles();

    WireGuardProfileItem SaveProfile(string name, string endpoint, string allowedIps, string configContent, string? existingId = null);

    WireGuardProfileItem ImportProfileFile(string confFilePath);

    void DeleteProfile(string id);

    Task<string> ConnectWireGuardAsync(string id, CancellationToken cancellationToken);

    Task<string> DisconnectWireGuardAsync(string id, CancellationToken cancellationToken);
}

/// <summary>
/// Cloudflare WARP (<c>warp-cli.exe</c>) tek tık kontrolü ve yerel WireGuard profil yöneticisi.
/// </summary>
internal sealed class LocalVpnCenterService : IVpnCenterService
{
    private const string EncryptedPrefix = "KALKANWG1:";
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly AppPaths _paths;
    private readonly Func<string?> _findWireGuardExe;
    private readonly Func<string, string[], CancellationToken, Task> _runCli;
    private readonly Lock _gate = new();
    private string? _activeProfileId;

    public LocalVpnCenterService(
        AppPaths paths,
        Func<string?>? findWireGuardExe = null,
        Func<string, string[], CancellationToken, Task>? runCli = null)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _findWireGuardExe = findWireGuardExe ?? FindWireGuardExe;
        _runCli = runCli ?? RunCliAsync;
    }

    private string VpnRoot => Path.Combine(_paths.Root, "vpn");

    private string ProfilesPath => Path.Combine(VpnRoot, "wireguard-profiles.json");

    public WarpStatus GetWarpStatus()
    {
        string? cli = FindWarpCli();
        if (cli is null)
        {
            return new WarpStatus(
                false,
                false,
                "WARP YOK",
                "Cloudflare WARP istemcisi (warp-cli.exe) bulunamadı. İsteğe bağlı kurup tek tıkla yönetebilirsiniz.");
        }

        try
        {
            var psi = new ProcessStartInfo(cli)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add("status");
            using Process? p = Process.Start(psi);
            if (p is null)
            {
                return new WarpStatus(true, false, "BİLİNMİYOR", "WARP durumu okunamadı.");
            }

            string outText = p.StandardOutput.ReadToEnd();
            p.WaitForExit(3000);
            bool connected = outText.Contains("Connected", StringComparison.OrdinalIgnoreCase)
                && !outText.Contains("Disconnected", StringComparison.OrdinalIgnoreCase);
            return new WarpStatus(
                true,
                connected,
                connected ? "BAĞLI (1.1.1.1)" : "BAĞLI DEĞİL",
                string.IsNullOrWhiteSpace(outText) ? "WARP istemcisi hazır." : outText.Trim().Split('\n')[0].Trim());
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException)
        {
            return new WarpStatus(true, false, "HATALI", ex.Message);
        }
    }

    public async Task<WarpStatus> ConnectWarpAsync(CancellationToken cancellationToken)
    {
        string? cli = FindWarpCli();
        if (cli is null)
        {
            return new WarpStatus(
                false,
                false,
                "WARP YOK",
                "warp-cli.exe bulunamadı. Önce Cloudflare WARP kurun veya WireGuard profili kullanın.");
        }

        await RunCliAsync(cli, ["connect"], cancellationToken);
        return GetWarpStatus();
    }

    public async Task<WarpStatus> DisconnectWarpAsync(CancellationToken cancellationToken)
    {
        string? cli = FindWarpCli();
        if (cli is null)
        {
            return GetWarpStatus();
        }

        await RunCliAsync(cli, ["disconnect"], cancellationToken);
        return GetWarpStatus();
    }

    public IReadOnlyList<WireGuardProfileItem> GetProfiles()
    {
        lock (_gate)
        {
            List<WireGuardProfileItem> raw = LoadProfilesLocked();
            return [.. raw
                .Select(p => p with { IsConnected = string.Equals(p.Id, _activeProfileId, StringComparison.OrdinalIgnoreCase) })
                .OrderByDescending(p => p.IsConnected)
                .ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase)];
        }
    }

    public WireGuardProfileItem SaveProfile(string name, string endpoint, string allowedIps, string configContent, string? existingId = null)
    {
        string cleanName = name?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(cleanName))
        {
            throw new ArgumentException("Profil adı boş olamaz.", nameof(name));
        }

        string cleanConfig = configContent?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(cleanConfig))
        {
            throw new ArgumentException("WireGuard yapılandırma içeriği (.conf) boş olamaz.", nameof(configContent));
        }

        string cleanEndpoint = endpoint?.Trim() ?? ExtractField(cleanConfig, "Endpoint");
        string cleanAllowed = string.IsNullOrWhiteSpace(allowedIps) ? "0.0.0.0/0, ::/0" : allowedIps.Trim();

        lock (_gate)
        {
            List<WireGuardProfileItem> items = LoadProfilesLocked();
            string id = string.IsNullOrWhiteSpace(existingId) ? Guid.NewGuid().ToString("N")[..12] : existingId.Trim();
            bool connected = string.Equals(id, _activeProfileId, StringComparison.OrdinalIgnoreCase);

            var item = new WireGuardProfileItem(id, cleanName, cleanEndpoint, cleanAllowed, cleanConfig, connected, DateTimeOffset.UtcNow);
            items.RemoveAll(i => string.Equals(i.Id, id, StringComparison.OrdinalIgnoreCase));
            items.Insert(0, item);
            SaveProfilesLocked(items);
            return item;
        }
    }

    public WireGuardProfileItem ImportProfileFile(string confFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(confFilePath);
        string fullPath = Path.GetFullPath(confFilePath.Trim());
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"WireGuard dosyası bulunamadı: {fullPath}");
        }

        string content = File.ReadAllText(fullPath);
        string name = Path.GetFileNameWithoutExtension(fullPath);
        string endpoint = ExtractField(content, "Endpoint");
        string allowed = ExtractField(content, "AllowedIPs");
        if (string.IsNullOrWhiteSpace(allowed))
        {
            allowed = "0.0.0.0/0, ::/0";
        }

        return SaveProfile(name, endpoint, allowed, content);
    }

    public void DeleteProfile(string id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return;
        }

        lock (_gate)
        {
            string cleanId = id.Trim();
            if (string.Equals(_activeProfileId, cleanId, StringComparison.OrdinalIgnoreCase))
            {
                _activeProfileId = null;
            }

            List<WireGuardProfileItem> items = LoadProfilesLocked();
            items.RemoveAll(i => string.Equals(i.Id, cleanId, StringComparison.OrdinalIgnoreCase));
            SaveProfilesLocked(items);
        }
    }

    public async Task<string> ConnectWireGuardAsync(string id, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        string cleanId = id.Trim();
        WireGuardProfileItem profile = GetProfiles().FirstOrDefault(p => string.Equals(p.Id, cleanId, StringComparison.OrdinalIgnoreCase))
            ?? throw new KeyNotFoundException("WireGuard profili bulunamadı.");

        string? wgExe = _findWireGuardExe();
        if (wgExe is null)
        {
            return $"WireGuard istemcisi (wireguard.exe) kurulu değil; tünel başlatılamadı: {profile.Name}";
        }

        WindowsActiveRansomwareService.EnsureHardenedRollbackDirectory(VpnRoot);
        string confPath = Path.Combine(VpnRoot, $"{profile.Id}.conf");
        await File.WriteAllTextAsync(confPath, profile.ConfigContent, cancellationToken);

        try
        {
            await _runCli(wgExe, ["/installtunnelservice", confPath], cancellationToken);
        }
        catch (InvalidOperationException ex)
        {
            TryDeleteConf(confPath);
            return $"WireGuard tüneli başlatılamadı ({profile.Name}): {ex.Message}";
        }

        lock (_gate)
        {
            _activeProfileId = cleanId;
        }

        return $"WireGuard tüneli etkinleştirildi: {profile.Name}";
    }

    public async Task<string> DisconnectWireGuardAsync(string id, CancellationToken cancellationToken)
    {
        string? cleanId = string.IsNullOrWhiteSpace(id) ? _activeProfileId : id.Trim();
        WireGuardProfileItem? profile = cleanId is null
            ? null
            : GetProfiles().FirstOrDefault(p => string.Equals(p.Id, cleanId, StringComparison.OrdinalIgnoreCase));

        string? wgExe = _findWireGuardExe();
        if (wgExe is not null && profile is not null)
        {
            try
            {
                await _runCli(wgExe, ["/uninstalltunnelservice", profile.Id], cancellationToken);
            }
            catch (InvalidOperationException)
            {
                // Tünel servisi çalışmıyorsa sorun değil.
            }

            TryDeleteConf(Path.Combine(VpnRoot, $"{profile.Id}.conf"));
        }

        lock (_gate)
        {
            if (cleanId is null || string.Equals(_activeProfileId, cleanId, StringComparison.OrdinalIgnoreCase))
            {
                _activeProfileId = null;
            }
        }

        return profile is not null
            ? $"WireGuard tüneli kapatıldı: {profile.Name}"
            : "WireGuard tüneli kapatıldı.";
    }

    private static void TryDeleteConf(string confPath)
    {
        try
        {
            if (File.Exists(confPath))
            {
                File.Delete(confPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Geçici yapılandırma silinemezse yok sayılır.
        }
    }

    internal static string ExtractField(string configText, string key)
    {
        if (string.IsNullOrWhiteSpace(configText))
        {
            return string.Empty;
        }

        foreach (string rawLine in configText.Split('\n'))
        {
            string line = rawLine.Trim();
            int eq = line.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0)
            {
                continue;
            }

            if (line[..eq].Trim().Equals(key, StringComparison.OrdinalIgnoreCase))
            {
                return line[(eq + 1)..].Trim();
            }
        }

        return string.Empty;
    }

    private static string? FindWarpCli()
    {
        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Cloudflare", "Cloudflare WARP", "warp-cli.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Cloudflare", "Cloudflare WARP", "warp-cli.exe"),
        ];
        return candidates.FirstOrDefault(File.Exists);
    }

    private static string? FindWireGuardExe()
    {
        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WireGuard", "wireguard.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "WireGuard", "wireguard.exe"),
        ];
        return candidates.FirstOrDefault(File.Exists);
    }

    private static async Task RunCliAsync(string exePath, string[] args, CancellationToken cancellationToken)
    {
        var psi = new ProcessStartInfo(exePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        using Process p = Process.Start(psi) ?? throw new InvalidOperationException($"İstemci başlatılamadı: {exePath}");
        string stderr = await p.StandardError.ReadToEndAsync(cancellationToken);
        await p.WaitForExitAsync(cancellationToken);
        if (p.ExitCode != 0)
        {
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(stderr) ? "İstemci komutu başarısız." : stderr.Trim());
        }
    }

    private List<WireGuardProfileItem> LoadProfilesLocked()
    {
        if (!File.Exists(ProfilesPath))
        {
            return [];
        }

        try
        {
            string raw = File.ReadAllText(ProfilesPath, Encoding.UTF8);
            string json = raw;
            if (raw.StartsWith(EncryptedPrefix, StringComparison.Ordinal))
            {
                if (!OperatingSystem.IsWindows())
                {
                    return [];
                }

                byte[] cipher = Convert.FromBase64String(raw[EncryptedPrefix.Length..]);
                byte[] plain = ProtectedData.Unprotect(cipher, null, DataProtectionScope.CurrentUser);
                json = Encoding.UTF8.GetString(plain);
            }

            return JsonSerializer.Deserialize<List<WireGuardProfileItem>>(json, JsonOptions) ?? [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or CryptographicException or FormatException)
        {
            return [];
        }
    }

    private void SaveProfilesLocked(List<WireGuardProfileItem> items)
    {
        WindowsActiveRansomwareService.EnsureHardenedRollbackDirectory(VpnRoot);
        string json = JsonSerializer.Serialize(items, JsonOptions);
        string payload = json;
        if (OperatingSystem.IsWindows())
        {
            byte[] cipher = ProtectedData.Protect(Encoding.UTF8.GetBytes(json), null, DataProtectionScope.CurrentUser);
            payload = EncryptedPrefix + Convert.ToBase64String(cipher);
        }

        string temp = ProfilesPath + ".tmp";
        File.WriteAllText(temp, payload, Encoding.UTF8);
        File.Move(temp, ProfilesPath, overwrite: true);
    }
}