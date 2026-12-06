using Kalkan.UI.ViewModels;

namespace Kalkan.UI;

/// <summary>Ana pencerenin bağlandığı görünüm modelleri.</summary>
internal sealed record UiViewModels(
    MainViewModel Main,
    ScanViewModel Scan,
    QuarantineViewModel Quarantine,
    SettingsViewModel Settings,
    WebProtectionViewModel? Web = null,
    FirewallViewModel? Firewall = null,
    RansomwareViewModel? Ransomware = null,
    PasswordVaultViewModel? Passwords = null,
    PrivacyShieldViewModel? Privacy = null,
    ParentalControlViewModel? Parental = null,
    VpnCenterViewModel? Vpn = null);