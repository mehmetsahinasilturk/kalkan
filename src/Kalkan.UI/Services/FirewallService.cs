using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kalkan.Runtime;

namespace Kalkan.UI.Services;

/// <summary>Anlık tek bir TCP ağ bağlantısı.</summary>
internal sealed record NetworkConnectionItem(
    string ProcessName,
    int ProcessId,
    string ExecutablePath,
    string LocalEndpoint,
    string RemoteEndpoint,
    string StateText,
    bool IsExternal);

/// <summary>Kalkan tarafından oluşturulan iki yönlü güvenlik duvarı engelleme kuralı.</summary>
internal sealed record FirewallRuleItem(
    string Id,
    string AppName,
    string ExecutablePath,
    string DirectionText,
    DateTimeOffset CreatedAt)
{
    public string CreatedAtText => CreatedAt.ToLocalTime().ToString("dd.MM.yyyy HH:mm", CultureInfo.GetCultureInfo("tr-TR"));
}

/// <summary>İki yönlü uygulama güvenlik duvarı soyutlaması (testte sahte uygulanır).</summary>
internal interface IFirewallService
{
    IReadOnlyList<NetworkConnectionItem> GetActiveConnections();

    IReadOnlyList<FirewallRuleItem> GetBlockedRules();

    Task<FirewallRuleItem> BlockApplicationAsync(string executablePath, CancellationToken cancellationToken);

    Task UnblockApplicationAsync(string ruleId, CancellationToken cancellationToken);
}

/// <summary>
/// Windows IP Helper (<c>iphlpapi.dll</c>) ile canlı bağlantıları okur ve Windows Güvenlik Duvarı (<c>netsh advfirewall</c>)
/// üzerinde yalnızca Kalkan önekiyle iki yönlü (Gelen + Giden) uygulama engelleme kuralları yönetir.
/// </summary>
internal sealed class WindowsFirewallService(AppPaths paths) : IFirewallService
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const int ErrorInsufficientBuffer = 122;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private static readonly HashSet<string> ProtectedExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "svchost.exe", "wininit.exe",
        "winlogon.exe", "explorer.exe", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
        "kalkan.exe", "kalkan-service.exe", "kalkan-ui.exe",
    };

    private string RulesFilePath => Path.Combine(paths.Root, "firewall-rules.json");

    public IReadOnlyList<NetworkConnectionItem> GetActiveConnections()
    {
        int bufferSize = 0;
        uint probe = GetExtendedTcpTable(nint.Zero, ref bufferSize, true, AfInet, TcpTableOwnerPidAll, 0);
        if (probe != ErrorInsufficientBuffer && probe != 0)
        {
            return [];
        }

        if (bufferSize <= 0)
        {
            return [];
        }

        nint buffer = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint result = GetExtendedTcpTable(buffer, ref bufferSize, true, AfInet, TcpTableOwnerPidAll, 0);
            if (result != 0)
            {
                return [];
            }

            int rowCount = Marshal.ReadInt32(buffer);
            var processCache = new Dictionary<int, (string Name, string Path)>();
            var list = new List<NetworkConnectionItem>(rowCount);
            int offset = 4;

            for (int i = 0; i < rowCount; i++)
            {
                int state = Marshal.ReadInt32(buffer, offset);
                uint localAddr = unchecked((uint)Marshal.ReadInt32(buffer, offset + 4));
                int localPortRaw = Marshal.ReadInt32(buffer, offset + 8);
                uint remoteAddr = unchecked((uint)Marshal.ReadInt32(buffer, offset + 12));
                int remotePortRaw = Marshal.ReadInt32(buffer, offset + 16);
                int pid = Marshal.ReadInt32(buffer, offset + 20);
                offset += 24;

                int localPort = ((localPortRaw & 0xFF) << 8) | ((localPortRaw >> 8) & 0xFF);
                int remotePort = ((remotePortRaw & 0xFF) << 8) | ((remotePortRaw >> 8) & 0xFF);
                string localIp = new IPAddress(localAddr).ToString();
                string remoteIp = new IPAddress(remoteAddr).ToString();
                bool isExternal = state != 2 && IsExternalAddress(remoteAddr);

                if (!processCache.TryGetValue(pid, out (string Name, string Path) info))
                {
                    info = ResolveProcess(pid);
                    processCache[pid] = info;
                }

                list.Add(new NetworkConnectionItem(
                    info.Name,
                    pid,
                    info.Path,
                    string.Create(CultureInfo.InvariantCulture, $"{localIp}:{localPort}"),
                    state == 2 ? "Dinleniyor" : string.Create(CultureInfo.InvariantCulture, $"{remoteIp}:{remotePort}"),
                    TcpStateLabel(state),
                    isExternal));
            }

            return [.. list.OrderByDescending(c => c.IsExternal).ThenBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase)];
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public IReadOnlyList<FirewallRuleItem> GetBlockedRules() => LoadRules();

    public async Task<FirewallRuleItem> BlockApplicationAsync(string executablePath, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        string fullPath = Path.GetFullPath(executablePath.Trim());
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Uygulama dosyası bulunamadı: {fullPath}");
        }

        if (!string.Equals(Path.GetExtension(fullPath), ".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Yalnızca çalıştırılabilir (.exe) uygulama dosyaları engellenebilir.", nameof(executablePath));
        }

        if (File.GetAttributes(fullPath).HasFlag(FileAttributes.ReparsePoint))
        {
            throw new InvalidOperationException("Sembolik bağlantı hedefine güvenlik duvarı kuralı eklenemez.");
        }

        string fileName = Path.GetFileName(fullPath);
        if (ProtectedExecutables.Contains(fileName))
        {
            throw new InvalidOperationException($"Kritik sistem veya Kalkan bileşeni engellenemez: {fileName}");
        }

        string id = ComputeRuleId(fullPath);
        string outRule = $"Kalkan-Block-Out-{id}";
        string inRule = $"Kalkan-Block-In-{id}";

        // Aynı kural varsa önce temizle, sonra hem Giden hem Gelen (iki yönlü) engelle.
        await RunNetshAsync(["advfirewall", "firewall", "delete", "rule", $"name={outRule}"], ignoreFailure: true, cancellationToken);
        await RunNetshAsync(["advfirewall", "firewall", "delete", "rule", $"name={inRule}"], ignoreFailure: true, cancellationToken);

        await RunNetshAsync(
            ["advfirewall", "firewall", "add", "rule", $"name={outRule}", "dir=out", "action=block", $"program={fullPath}", "enable=yes", "profile=any"],
            ignoreFailure: false,
            cancellationToken);
        await RunNetshAsync(
            ["advfirewall", "firewall", "add", "rule", $"name={inRule}", "dir=in", "action=block", $"program={fullPath}", "enable=yes", "profile=any"],
            ignoreFailure: false,
            cancellationToken);

        List<FirewallRuleItem> rules = LoadRules();
        rules.RemoveAll(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
        var item = new FirewallRuleItem(id, Path.GetFileNameWithoutExtension(fullPath), fullPath, "Gelen + Giden", DateTimeOffset.UtcNow);
        rules.Insert(0, item);
        SaveRules(rules);
        return item;
    }

    public async Task UnblockApplicationAsync(string ruleId, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ruleId);
        string id = ruleId.Trim();
        if (!IsValidRuleId(id))
        {
            throw new ArgumentException("Geçersiz güvenlik duvarı kural kimliği.", nameof(ruleId));
        }
        await RunNetshAsync(["advfirewall", "firewall", "delete", "rule", $"name=Kalkan-Block-Out-{id}"], ignoreFailure: true, cancellationToken);
        await RunNetshAsync(["advfirewall", "firewall", "delete", "rule", $"name=Kalkan-Block-In-{id}"], ignoreFailure: true, cancellationToken);

        List<FirewallRuleItem> rules = LoadRules();
        rules.RemoveAll(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
        SaveRules(rules);
    }

    internal static bool IsExternalAddress(uint networkOrderIp)
    {
        if (networkOrderIp == 0)
        {
            return false;
        }

        byte b0 = (byte)(networkOrderIp & 0xFF);
        byte b1 = (byte)((networkOrderIp >> 8) & 0xFF);
        if (b0 is 127 or 10 or 0)
        {
            return false;
        }

        if (b0 == 192 && b1 == 168)
        {
            return false;
        }

        if (b0 == 172 && b1 is >= 16 and <= 31)
        {
            return false;
        }

        if (b0 == 169 && b1 == 254)
        {
            return false;
        }

        // CGNAT (100.64.0.0/10) ve multicast/ayrılmış (224.0.0.0+)
        if ((b0 == 100 && b1 is >= 64 and <= 127) || b0 >= 224)
        {
            return false;
        }

        return true;
    }

    internal static bool IsValidRuleId(string ruleId)
        => ruleId.Length == 12 && ruleId.All(char.IsAsciiHexDigit);

    internal static bool IsProtectedExecutable(string path)
        => ProtectedExecutables.Contains(Path.GetFileName(path));

    private static string ComputeRuleId(string fullPath)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(fullPath.ToUpperInvariant()));
        return Convert.ToHexStringLower(hash)[..12];
    }

    private List<FirewallRuleItem> LoadRules()
    {
        if (!File.Exists(RulesFilePath))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<FirewallRuleItem>>(File.ReadAllText(RulesFilePath), JsonOptions) ?? [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }

    private void SaveRules(List<FirewallRuleItem> rules)
    {
        Directory.CreateDirectory(paths.Root);
        string temp = RulesFilePath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(rules, JsonOptions));
        File.Move(temp, RulesFilePath, overwrite: true);
    }

    private static (string Name, string Path) ResolveProcess(int pid)
    {
        if (pid <= 4)
        {
            return (pid == 0 ? "System Idle" : "System", string.Empty);
        }

        try
        {
            using Process proc = Process.GetProcessById(pid);
            string name = proc.ProcessName;
            string exePath = string.Empty;
            try
            {
                exePath = proc.MainModule?.FileName ?? string.Empty;
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
            {
                // Yükseltilmiş veya korumalı sistem süreci.
            }

            return (name, exePath);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            return (string.Create(CultureInfo.InvariantCulture, $"PID {pid}"), string.Empty);
        }
    }

    private static async Task RunNetshAsync(string[] arguments, bool ignoreFailure, CancellationToken cancellationToken)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string arg in arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        using Process process = Process.Start(psi)
            ?? throw new InvalidOperationException("netsh.exe başlatılamadı.");

        string stdout = await process.StandardOutput.ReadToEndAsync(cancellationToken);
        string stderr = await process.StandardError.ReadToEndAsync(cancellationToken);
        await process.WaitForExitAsync(cancellationToken);

        if (!ignoreFailure && process.ExitCode != 0)
        {
            string detail = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : stderr.Trim();
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(detail)
                ? "Güvenlik duvarı kuralı uygulanamadı. Yönetici olarak açmayı deneyin."
                : detail);
        }
    }

    private static string TcpStateLabel(int state) => state switch
    {
        1 => "Kapalı",
        2 => "Dinleniyor",
        3 => "Bağlanıyor",
        4 => "SYN Alındı",
        5 => "Bağlı",
        6 => "Kapanıyor",
        7 => "Kapanıyor",
        8 => "Kapatma Bekl.",
        9 => "Son Onay",
        10 => "Kapanıyor",
        11 => "Zaman Aşımı",
        _ => "Diğer",
    };

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        nint pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);
}