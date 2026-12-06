using System.Globalization;
using System.Security;
using Microsoft.Win32;

namespace Kalkan.UI.Services;

/// <summary>İzlenen gizlilik donanımı türü.</summary>
internal enum PrivacyDeviceKind
{
    Camera,
    Microphone,
}

/// <summary>Bir uygulamanın kamera veya mikrofon kullanım kaydı.</summary>
internal sealed record DeviceAccessItem(
    PrivacyDeviceKind Device,
    string AppName,
    string ExecutablePath,
    bool IsActiveNow,
    DateTimeOffset StartedAt,
    DateTimeOffset? StoppedAt,
    bool IsPackaged)
{
    public string DeviceText => Device == PrivacyDeviceKind.Camera ? "Kamera" : "Mikrofon";

    public string StatusText => IsActiveNow ? "ŞU AN AKTİF" : "Sonlandı";

    public string TimeText => StartedAt.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.GetCultureInfo("tr-TR"));

    internal string SessionKey => string.Create(
        CultureInfo.InvariantCulture,
        $"{Device}|{AppName}|{ExecutablePath}|{StartedAt.UtcTicks}");
}

/// <summary>Kamera ve mikrofon izin durumu ile aktif/son kullanımların anlık özeti.</summary>
internal sealed record PrivacyShieldSnapshot(
    bool CameraAllowed,
    bool MicrophoneAllowed,
    IReadOnlyList<DeviceAccessItem> ActiveUsages,
    IReadOnlyList<DeviceAccessItem> RecentUsages);

/// <summary>Gizlilik Kalkanı (Kamera &amp; Mikrofon) servis soyutlaması.</summary>
internal interface IPrivacyShieldService
{
    PrivacyShieldSnapshot GetSnapshot();

    void SetCameraAllowed(bool allowed);

    void SetMicrophoneAllowed(bool allowed);
}

/// <summary>
/// Windows <c>CapabilityAccessManager\ConsentStore</c> üzerinden kamera ve mikrofon erişimini
/// canlı izler ve tek tıkla kilitler (HKCU; sistem dosyalarına dokunmaz).
/// </summary>
internal sealed class WindowsPrivacyShieldService : IPrivacyShieldService
{
    private const string DefaultConsentStoreRoot = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
    private readonly string _consentStoreRoot;

    public WindowsPrivacyShieldService(string? consentStoreRoot = null)
    {
        _consentStoreRoot = string.IsNullOrWhiteSpace(consentStoreRoot)
            ? DefaultConsentStoreRoot
            : consentStoreRoot.Trim();
    }

    public PrivacyShieldSnapshot GetSnapshot()
    {
        bool cameraAllowed = ReadAllowed("webcam");
        bool micAllowed = ReadAllowed("microphone");

        var all = new List<DeviceAccessItem>();
        ReadUsages("webcam", PrivacyDeviceKind.Camera, all);
        ReadUsages("microphone", PrivacyDeviceKind.Microphone, all);

        List<DeviceAccessItem> active = [.. all
            .Where(u => u.IsActiveNow)
            .OrderByDescending(u => u.StartedAt)];

        List<DeviceAccessItem> recent = [.. all
            .OrderByDescending(u => u.IsActiveNow)
            .ThenByDescending(u => u.StartedAt)
            .Take(50)];

        return new PrivacyShieldSnapshot(cameraAllowed, micAllowed, active, recent);
    }

    public void SetCameraAllowed(bool allowed) => WriteAllowed("webcam", allowed);

    public void SetMicrophoneAllowed(bool allowed) => WriteAllowed("microphone", allowed);

    private bool ReadAllowed(string capability)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey($@"{_consentStoreRoot}\{capability}");
            string? val = key?.GetValue("Value") as string;
            return !string.Equals(val, "Deny", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            return true;
        }
    }

    private void WriteAllowed(string capability, bool allowed)
    {
        string value = allowed ? "Allow" : "Deny";
        using RegistryKey capKey = Registry.CurrentUser.CreateSubKey($@"{_consentStoreRoot}\{capability}", writable: true);
        capKey.SetValue("Value", value, RegistryValueKind.String);

        using RegistryKey? nonPackaged = capKey.OpenSubKey("NonPackaged", writable: true);
        if (nonPackaged is not null && nonPackaged.GetValue("Value") is not null)
        {
            nonPackaged.SetValue("Value", value, RegistryValueKind.String);
        }
    }

    private void ReadUsages(string capability, PrivacyDeviceKind device, List<DeviceAccessItem> target)
    {
        try
        {
            using RegistryKey? capKey = Registry.CurrentUser.OpenSubKey($@"{_consentStoreRoot}\{capability}");
            if (capKey is null)
            {
                return;
            }

            foreach (string subName in capKey.GetSubKeyNames())
            {
                if (string.Equals(subName, "NonPackaged", StringComparison.OrdinalIgnoreCase))
                {
                    using RegistryKey? nonPackaged = capKey.OpenSubKey("NonPackaged");
                    if (nonPackaged is null)
                    {
                        continue;
                    }

                    foreach (string appKeyName in nonPackaged.GetSubKeyNames())
                    {
                        using RegistryKey? appKey = nonPackaged.OpenSubKey(appKeyName);
                        if (appKey is not null && TryParseUsage(appKey, appKeyName, device, isPackaged: false) is { } item)
                        {
                            target.Add(item);
                        }
                    }
                }
                else
                {
                    using RegistryKey? appKey = capKey.OpenSubKey(subName);
                    if (appKey is not null && TryParseUsage(appKey, subName, device, isPackaged: true) is { } item)
                    {
                        target.Add(item);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            // Erişilemeyen kayıt defteri anahtarı sessizce atlanır.
        }
    }

    private static DeviceAccessItem? TryParseUsage(RegistryKey key, string rawName, PrivacyDeviceKind device, bool isPackaged)
    {
        long startRaw = ReadQword(key, "LastUsedTimeStart");
        if (startRaw <= 0)
        {
            return null;
        }

        long stopRaw = ReadQword(key, "LastUsedTimeStop");
        DateTimeOffset startedAt;
        try
        {
            startedAt = DateTimeOffset.FromFileTime(startRaw);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }

        DateTimeOffset? stoppedAt = null;
        if (stopRaw > 0)
        {
            try
            {
                stoppedAt = DateTimeOffset.FromFileTime(stopRaw);
            }
            catch (ArgumentOutOfRangeException)
            {
                stoppedAt = null;
            }
        }

        bool isActive = stopRaw == 0;
        string exePath = isPackaged ? string.Empty : rawName.Replace('#', '\\');
        string appName = isPackaged
            ? FormatPackagedName(rawName)
            : Path.GetFileNameWithoutExtension(exePath);

        if (string.IsNullOrWhiteSpace(appName))
        {
            appName = rawName;
        }

        return new DeviceAccessItem(device, appName, exePath, isActive, startedAt, stoppedAt, isPackaged);
    }

    private static long ReadQword(RegistryKey key, string valueName)
    {
        object? raw = key.GetValue(valueName);
        return raw switch
        {
            long l => l,
            int i => i,
            _ => 0,
        };
    }

    private static string FormatPackagedName(string pfn)
    {
        int underscore = pfn.IndexOf('_', StringComparison.Ordinal);
        return underscore > 0 ? pfn[..underscore] : pfn;
    }
}