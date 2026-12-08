using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

namespace Kalkan.UI;

/// <summary>Kalkan ana penceresi.</summary>
public sealed partial class MainWindow : Window
{
    private const int DwmwaUseImmersiveDarkModeBefore20H1 = 19;
    private const int DwmwaUseImmersiveDarkMode = 20;

    private static readonly byte[] ShieldIconPng = Convert.FromBase64String(
        "iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAYAAADDPmHLAAAEP0lEQVR42u2dsW4UQRBEPacjIiKzSCG0ZCeETrk/sQQfQcBHgMSfHCmhEyyRkpMRERFAdHCcuLvd2e6e6q6qyJKdeOt1dc/szu7FhSRJkiRJkiRJEpUevXv1i/n/bzL9X/18/b4JAFU6DQxNxnOD0GQ6NwxNpnPD0GQ6NwxNxnOD0NhNv7692Tx8+rxlhaExmv742eWfn58/vdzs/44NhsZi+qHxxwDwBgENhsZo+hQAWGBorMbPAaAyCI3R9F4AKsLQGE23AKAKDC2j6RbGWwIQAYIXDI2p2r0ByJgKjdH0CACywNAQTY8wPhIA5BaxvgBSlOmjdH17s4mCIRUA1Y0/BcNoENYynTsVFg0Qc+cARNMjZwDPeaF3GFyr2rlbxFqmc7eIlS4xtwSAAJAEgIN+fP2mqztwVaAEkPwBYDtIiaolPigBlACSAJAEgCQAJAGgvQCmPQAlgLQcAO0F5N0DUAIY6v7qbkuZANJf8zNCIACMK//+6m6bCQQB4BT7WSAQAORzgTsAVfcCppq7tCV4PxSqBAiqbNQ0MAGAaS+g18gXXz6Ynz+wuO5KgKTmqwXIfAEg8wWAlnICAFMZqj8MgKx7AaOjP+K4uBKAsO+7AFBpLyCD+VbXWwlAWvllAPj+8o3MZwVgZ74FBIzmpwbg0PQlEFRf65cD4JjZlu2AofpDAbDaCzhn8lwIUKM/6pVxqwqV7/13FSvfBQDPvYC5ZlknBZL5ltd5VanyvWeFSpWfBoClg53VaqGi+eEA9AyCTz6+Hb5fEG1+5DuDU7QASwgkZwDODSi9y0ELCCpUv/WgnWoZGA1B1b7vDoBXCkRCMML86OpPlwBREDBUvjsAningCcEo80dU//AEQIMA1fy0y8CIx8SsIECOfc/rOHwGsLhLOGqJmL36QwCIelh0CQSs1Q+zCrB6VqAHgpHmI3w8coVCcSQEu78Z2TqmmB+RniUfCz9lMIL5SAo9zDHlQ5PRn5sb8eFIlOovmwASKACRs0DmZV/kMbvwBNC7hbGuD2QLqJoCCMs+CAAYWwFa9GsIlMYCwJQCqNWvBJDGAsCQAsjVrwSQxgNQOQXQqz9VAmSDAHHN/z/B7MpNuVG0k+UNI+ubQXOMR9gVTTkDoKZBlqqHBGBuNaBBMNd8lHsiqVcBKBBkrHy4GaBnFrCYC5bMAL3GI90RhUuA3osTnQYVzIdMgKVpMDcJehKgx3zU5yDgH87wbglzAKhS9akA8E6DqQBUqvqUq4Cei2k1F1Q1P1UCeLWEUwlQMfLTA2DdEo4BULnqU7aAyJbAYn7qBFiSBvtJcJgAWbd0qQFY0hJ2ADBVfYkWYNkSWM0vlQAWKwUm48slQIRJFY+1lT+nZ5EGlc8zln8qeKl51Q+zUjwW3msiw0lmuqPaU1oC0xF2uoMh58xle38B9csa9tNAL64QBJIkSZIkSZLEod9Y86jiHCw7zAAAAABJRU5ErkJggg==");

    private readonly UiViewModels _models;
    private bool _isLightTheme;
    private int _themeIndex;

    internal MainWindow(UiViewModels models, bool hideOnClose)
    {
        _models = models;
        HideOnClose = hideOnClose;
        InitializeComponent();
        Icon = CreateWindowIcon();
        SourceInitialized += (_, _) => ApplyTitleBarTheme();
        DataContext = models;
        NavDashboard.IsChecked = true;
        SelectSection("Dashboard");
    }

    /// <summary>Kapat düğmesi pencereyi tepsiye gizler mi (tepsi varsa).</summary>
    public bool HideOnClose { get; set; }

    /// <summary>Tara sekmesini öne getirir.</summary>
    public void ShowScanTab()
    {
        NavScan.IsChecked = true;
        SelectSection("Scan");
    }

    /// <summary>Web Kalkanı sekmesini öne getirir.</summary>
    public void ShowWebTab()
    {
        NavWeb.IsChecked = true;
        SelectSection("Web");
    }

    /// <summary>Güvenlik Duvarı sekmesini öne getirir.</summary>
    public void ShowFirewallTab()
    {
        NavFirewall.IsChecked = true;
        SelectSection("Firewall");
    }

    /// <summary>Aktif Fidye Kalkanı sekmesini öne getirir.</summary>
    public void ShowRansomwareTab()
    {
        NavRansomware.IsChecked = true;
        SelectSection("Ransomware");
    }

    /// <summary>Parola Kasası sekmesini öne getirir.</summary>
    public void ShowPasswordsTab()
    {
        NavPasswords.IsChecked = true;
        SelectSection("Passwords");
    }

    /// <summary>Gizlilik Kalkanı sekmesini öne getirir.</summary>
    /// <summary>Ebeveyn Denetimi sekmesini öne getirir.</summary>
    /// <summary>VPN / WARP Merkezi sekmesini öne getirir.</summary>
    public void ShowVpnTab()
    {
        NavVpn.IsChecked = true;
        SelectSection("Vpn");
    }
    public void ShowParentalTab()
    {
        NavParental.IsChecked = true;
        SelectSection("Parental");
    }
    public void ShowPrivacyTab()
    {
        NavPrivacy.IsChecked = true;
        SelectSection("Privacy");
    }

    /// <summary>Tarama sekmesine geçer ve yaygın kullanıcı klasörlerinde hızlı tarama başlatır.</summary>
    internal void StartQuickScan()
    {
        ShowScanTab();
        IReadOnlyList<string> paths = BuildQuickScanPaths();
        if (paths.Count > 0)
        {
            _ = _models.Scan.ScanAsync(paths);
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (HideOnClose && !App.IsExiting)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        base.OnClosing(e);
    }

    private void OnNavChecked(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton { Tag: string section })
        {
            SelectSection(section);
        }
    }

    private void SelectSection(string section)
    {
        if (DashboardView is null || ScanView is null || WebView is null || FirewallView is null || RansomwareView is null || PasswordsView is null || PrivacyView is null || ParentalView is null || VpnView is null || QuarantineView is null || SettingsView is null)
        {
            return;
        }

        DashboardView.Visibility = section == "Dashboard" ? Visibility.Visible : Visibility.Collapsed;
        ScanView.Visibility = section == "Scan" ? Visibility.Visible : Visibility.Collapsed;
        WebView.Visibility = section == "Web" ? Visibility.Visible : Visibility.Collapsed;
        FirewallView.Visibility = section == "Firewall" ? Visibility.Visible : Visibility.Collapsed;
        RansomwareView.Visibility = section == "Ransomware" ? Visibility.Visible : Visibility.Collapsed;
        PasswordsView.Visibility = section == "Passwords" ? Visibility.Visible : Visibility.Collapsed;
        PrivacyView.Visibility = section == "Privacy" ? Visibility.Visible : Visibility.Collapsed;
        ParentalView.Visibility = section == "Parental" ? Visibility.Visible : Visibility.Collapsed;
        VpnView.Visibility = section == "Vpn" ? Visibility.Visible : Visibility.Collapsed;
        QuarantineView.Visibility = section == "Quarantine" ? Visibility.Visible : Visibility.Collapsed;
        SettingsView.Visibility = section == "Settings" ? Visibility.Visible : Visibility.Collapsed;

        TopBarTitle.Text = section switch
        {
            "Scan" => "Tarama Merkezi",
            "Web" => "Web Kalkanı",
            "Firewall" => "İki Yönlü Güvenlik Duvarı",
            "Ransomware" => "Aktif Fidye Kalkanı",
            "Passwords" => "Parola Kasası & Dark Web",
            "Privacy" => "Gizlilik Kalkanı (Kamera & Mikrofon)",
            "Parental" => "Ebeveyn Denetimi",
            "Vpn" => "Gizli Ağ / VPN Merkezi (WARP & WireGuard)",
            "Quarantine" => "Karantina Kasası",
            "Settings" => "Kalkanlar & Ayarlar",
            _ => "Genel Bakış",
        };
    }

    private void OnToggleTheme(object sender, RoutedEventArgs e)
    {
        _themeIndex = (_themeIndex + 1) % 4;
        ApplyTheme(_themeIndex);
    }

    private void ApplyTheme(int themeIndex)
    {
        static System.Windows.Media.SolidColorBrush Solid(byte r, byte g, byte b, byte a = 255)
        {
            var br = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromArgb(a, r, g, b));
            br.Freeze();
            return br;
        }

        static System.Windows.Media.LinearGradientBrush Grad(
            System.Windows.Media.Color c1,
            System.Windows.Media.Color c2,
            System.Windows.Media.Color? c3 = null)
        {
            var br = new System.Windows.Media.LinearGradientBrush
            {
                StartPoint = new System.Windows.Point(0, 0),
                EndPoint = new System.Windows.Point(1, 1),
            };
            if (c3.HasValue)
            {
                br.GradientStops.Add(new System.Windows.Media.GradientStop(c1, 0));
                br.GradientStops.Add(new System.Windows.Media.GradientStop(c2, 0.52));
                br.GradientStops.Add(new System.Windows.Media.GradientStop(c3.Value, 1));
            }
            else
            {
                br.GradientStops.Add(new System.Windows.Media.GradientStop(c1, 0));
                br.GradientStops.Add(new System.Windows.Media.GradientStop(c2, 1));
            }

            br.Freeze();
            return br;
        }

        static System.Windows.Media.Effects.DropShadowEffect Glow(byte r, byte g, byte b, double blur, double opacity)
        {
            var fx = new System.Windows.Media.Effects.DropShadowEffect
            {
                Color = System.Windows.Media.Color.FromRgb(r, g, b),
                BlurRadius = blur,
                ShadowDepth = 0,
                Opacity = opacity,
            };
            fx.Freeze();
            return fx;
        }

        _isLightTheme = themeIndex == 3;

        switch (themeIndex)
        {
            case 1: // Siber Safir (SOC / Fintech Mavi)
                Resources["BgWindow"] = Solid(0x05, 0x09, 0x14);
                Resources["BgSidebar"] = Solid(0x08, 0x0F, 0x1E);
                Resources["BgCard"] = Solid(0x0D, 0x18, 0x2C);
                Resources["BgCardAlt"] = Solid(0x13, 0x22, 0x3D);
                Resources["BgInput"] = Solid(0x09, 0x11, 0x22);
                Resources["BorderSubtle"] = Solid(0x1E, 0x35, 0x5A);
                Resources["TextPrimary"] = Solid(0xF1, 0xF5, 0xF9);
                Resources["TextSecondary"] = Solid(0x94, 0xA3, 0xB8);
                Resources["TextMuted"] = Solid(0x64, 0x74, 0x8B);
                Resources["RowHover"] = Solid(0x16, 0x29, 0x4A);
                Resources["NavActiveBg"] = Solid(0x10, 0x2A, 0x4C);
                Resources["HeroBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x0C, 0x21, 0x42),
                    System.Windows.Media.Color.FromRgb(0x09, 0x15, 0x2B),
                    System.Windows.Media.Color.FromRgb(0x0A, 0x24, 0x3C));
                Resources["HeroBorder"] = Solid(0x28, 0x5E, 0x94);
                Resources["SidebarCardBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x0B, 0x20, 0x3B),
                    System.Windows.Media.Color.FromRgb(0x08, 0x13, 0x26));
                Resources["AmbientGlowBrush"] = Solid(0x38, 0xBD, 0xF8, 0x34);
                Resources["ThemeAccent"] = Solid(0x38, 0xBD, 0xF8);
                Resources["AccentEmerald"] = Solid(0x10, 0xE8, 0x9A);
                Resources["AccentEmeraldSoft"] = Solid(0x10, 0xE8, 0x9A, 0x1E);
                Resources["PrimaryButtonBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x02, 0x84, 0xC7),
                    System.Windows.Media.Color.FromRgb(0x0E, 0xA5, 0xE9),
                    System.Windows.Media.Color.FromRgb(0x38, 0xBD, 0xF8));
                Resources["PrimaryButtonEffect"] = Glow(0x38, 0xBD, 0xF8, 22, 0.45);
                Resources["IndicatorEffect"] = Glow(0x38, 0xBD, 0xF8, 10, 0.85);
                ThemeToggleButton.Content = "Siber Safir";
                break;

            case 2: // Gece Ametist (Modern Studio Mor)
                Resources["BgWindow"] = Solid(0x09, 0x06, 0x12);
                Resources["BgSidebar"] = Solid(0x0F, 0x0A, 0x1D);
                Resources["BgCard"] = Solid(0x16, 0x10, 0x29);
                Resources["BgCardAlt"] = Solid(0x1F, 0x17, 0x38);
                Resources["BgInput"] = Solid(0x10, 0x0B, 0x20);
                Resources["BorderSubtle"] = Solid(0x34, 0x25, 0x5C);
                Resources["TextPrimary"] = Solid(0xF5, 0xF3, 0xFF);
                Resources["TextSecondary"] = Solid(0xA7, 0x9B, 0xC4);
                Resources["TextMuted"] = Solid(0x76, 0x69, 0x96);
                Resources["RowHover"] = Solid(0x24, 0x1A, 0x42);
                Resources["NavActiveBg"] = Solid(0x26, 0x18, 0x4A);
                Resources["HeroBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x24, 0x14, 0x47),
                    System.Windows.Media.Color.FromRgb(0x13, 0x0D, 0x26),
                    System.Windows.Media.Color.FromRgb(0x1E, 0x13, 0x3D));
                Resources["HeroBorder"] = Solid(0x63, 0x3F, 0xA3);
                Resources["SidebarCardBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x1E, 0x12, 0x3B),
                    System.Windows.Media.Color.FromRgb(0x11, 0x0B, 0x24));
                Resources["AmbientGlowBrush"] = Solid(0xA8, 0x55, 0xF7, 0x34);
                Resources["ThemeAccent"] = Solid(0xC0, 0x84, 0xFC);
                Resources["AccentEmerald"] = Solid(0x10, 0xE8, 0x9A);
                Resources["AccentEmeraldSoft"] = Solid(0x10, 0xE8, 0x9A, 0x1E);
                Resources["PrimaryButtonBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x7C, 0x3A, 0xED),
                    System.Windows.Media.Color.FromRgb(0x93, 0x33, 0xEA),
                    System.Windows.Media.Color.FromRgb(0xC0, 0x84, 0xFC));
                Resources["PrimaryButtonEffect"] = Glow(0xA8, 0x55, 0xF7, 22, 0.45);
                Resources["IndicatorEffect"] = Glow(0xC0, 0x84, 0xFC, 10, 0.85);
                ThemeToggleButton.Content = "Gece Ametist";
                break;

            case 3: // Açık Tema (Yüksek Kontrastlı Buzul Beyazı)
                Resources["BgWindow"] = Solid(0xF3, 0xF6, 0xFA);
                Resources["BgSidebar"] = Solid(0xFF, 0xFF, 0xFF);
                Resources["BgCard"] = Solid(0xFF, 0xFF, 0xFF);
                Resources["BgCardAlt"] = Solid(0xF8, 0xFA, 0xFC);
                Resources["BgInput"] = Solid(0xF1, 0xF5, 0xF9);
                Resources["BorderSubtle"] = Solid(0xDC, 0xE3, 0xEE);
                Resources["TextPrimary"] = Solid(0x0F, 0x17, 0x2A);
                Resources["TextSecondary"] = Solid(0x47, 0x55, 0x69);
                Resources["TextMuted"] = Solid(0x64, 0x74, 0x8B);
                Resources["RowHover"] = Solid(0xEE, 0xF4, 0xFF);
                Resources["NavActiveBg"] = Solid(0xE6, 0xF7, 0xF0);
                Resources["HeroBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0xFF, 0xFF, 0xFF),
                    System.Windows.Media.Color.FromRgb(0xF4, 0xFD, 0xF8));
                Resources["HeroBorder"] = Solid(0xA7, 0xE0, 0xC7);
                Resources["SidebarCardBg"] = Solid(0xF0, 0xFD, 0xF4);
                Resources["AmbientGlowBrush"] = System.Windows.Media.Brushes.Transparent;
                Resources["ThemeAccent"] = Solid(0x05, 0x96, 0x69);
                Resources["AccentEmerald"] = Solid(0x05, 0x96, 0x69);
                Resources["AccentEmeraldSoft"] = Solid(0x05, 0x96, 0x69, 0x1C);
                Resources["PrimaryButtonBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x05, 0x96, 0x69),
                    System.Windows.Media.Color.FromRgb(0x10, 0xB9, 0x81),
                    System.Windows.Media.Color.FromRgb(0x0D, 0x94, 0x88));
                Resources["PrimaryButtonEffect"] = Glow(0x05, 0x96, 0x69, 14, 0.25);
                Resources["IndicatorEffect"] = Glow(0x05, 0x96, 0x69, 6, 0.35);
                ThemeToggleButton.Content = "Açık Tema";
                break;

            default: // 0: Obsidyen Neon (Zümrüt Siber)
                Resources["BgWindow"] = Solid(0x05, 0x0A, 0x0E);
                Resources["BgSidebar"] = Solid(0x07, 0x0E, 0x13);
                Resources["BgCard"] = Solid(0x0C, 0x17, 0x1E);
                Resources["BgCardAlt"] = Solid(0x10, 0x20, 0x29);
                Resources["BgInput"] = Solid(0x08, 0x11, 0x17);
                Resources["BorderSubtle"] = Solid(0x1A, 0x35, 0x3D);
                Resources["TextPrimary"] = Solid(0xF1, 0xF5, 0xF9);
                Resources["TextSecondary"] = Solid(0x94, 0xA3, 0xB8);
                Resources["TextMuted"] = Solid(0x64, 0x74, 0x8B);
                Resources["RowHover"] = Solid(0x12, 0x26, 0x30);
                Resources["NavActiveBg"] = Solid(0x10, 0x2C, 0x2A);
                Resources["HeroBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x0B, 0x23, 0x28),
                    System.Windows.Media.Color.FromRgb(0x07, 0x13, 0x19),
                    System.Windows.Media.Color.FromRgb(0x0A, 0x22, 0x20));
                Resources["HeroBorder"] = Solid(0x26, 0x68, 0x5E);
                Resources["SidebarCardBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x0A, 0x23, 0x21),
                    System.Windows.Media.Color.FromRgb(0x06, 0x12, 0x17));
                Resources["AmbientGlowBrush"] = Solid(0x10, 0xE8, 0x9A, 0x34);
                Resources["ThemeAccent"] = Solid(0x10, 0xE8, 0x9A);
                Resources["AccentEmerald"] = Solid(0x10, 0xE8, 0x9A);
                Resources["AccentEmeraldSoft"] = Solid(0x10, 0xE8, 0x9A, 0x1E);
                Resources["PrimaryButtonBg"] = Grad(
                    System.Windows.Media.Color.FromRgb(0x0A, 0xB6, 0x7A),
                    System.Windows.Media.Color.FromRgb(0x12, 0xDC, 0x8E),
                    System.Windows.Media.Color.FromRgb(0x25, 0xF5, 0xAA));
                Resources["PrimaryButtonEffect"] = Glow(0x10, 0xE8, 0x9A, 22, 0.48);
                Resources["IndicatorEffect"] = Glow(0x10, 0xE8, 0x9A, 10, 0.85);
                ThemeToggleButton.Content = "Obsidyen";
                break;
        }

        ApplyTitleBarTheme();
    }

    private void ApplyTitleBarTheme()
    {
        nint hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == 0)
        {
            return;
        }

        int useDark = _isLightTheme ? 0 : 1;
        _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref useDark, sizeof(int));
        _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkModeBefore20H1, ref useDark, sizeof(int));
    }

    private async void OnQuickScan(object sender, RoutedEventArgs e)
    {
        ShowScanTab();
        IReadOnlyList<string> paths = BuildQuickScanPaths();
        if (paths.Count > 0)
        {
            await _models.Scan.ScanAsync(paths);
        }
    }

    private async void OnScanFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Taranacak klasörü seçin" };
        if (dialog.ShowDialog(this) == true)
        {
            await _models.Scan.ScanAsync([dialog.FolderName]);
        }
    }

    private async void OnBlockFirewallApp(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "İnternet erişimi engellenecek uygulamayı (.exe) seçin",
            Filter = "Uygulamalar (*.exe)|*.exe|Tüm dosyalar (*.*)|*.*",
            CheckFileExists = true,
        };
        if (dialog.ShowDialog(this) == true && _models.Firewall is not null)
        {
            await _models.Firewall.BlockExecutableAsync(dialog.FileName);
        }
    }

    private void OnImportWireGuardConf(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "WireGuard yapılandırma (.conf) dosyasını seçin",
            Filter = "WireGuard Profilleri (*.conf)|*.conf|Tüm dosyalar (*.*)|*.*",
            CheckFileExists = true,
        };
        if (dialog.ShowDialog(this) == true && _models.Vpn is not null)
        {
            _models.Vpn.ImportConfFile(dialog.FileName);
        }
    }

    private async void OnSnapshotCustomFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Sürüm Kasası'na yedeklenecek klasörü seçin" };
        if (dialog.ShowDialog(this) == true && _models.Ransomware is not null)
        {
            await _models.Ransomware.TakeSnapshotAsync([dialog.FolderName]);
        }
    }

    private async void OnScanFile(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Taranacak dosyayı seçin", CheckFileExists = true };
        if (dialog.ShowDialog(this) == true)
        {
            await _models.Scan.ScanAsync([dialog.FileName]);
        }
    }

    private void OnPickExtensionFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Tarayıcı eklenti klasörünü seçin" };
        if (dialog.ShowDialog(this) == true)
        {
            _models.Settings.WebExtensionDirectory = dialog.FolderName;
        }
    }

    private void OnPickWebExtensionFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Kalkan tarayıcı eklenti klasörünü seçin" };
        if (dialog.ShowDialog(this) == true && _models.Web is not null)
        {
            _models.Web.ExtensionDirectory = dialog.FolderName;
            _models.Web.Refresh();
        }
    }

    private void OnOpenWebExtensionFolder(object sender, RoutedEventArgs e)
    {
        string? dir = _models.Web?.ExtensionDirectory;
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
        {
            MessageBox.Show(
                "Eklenti klasörü henüz oluşturulmadı. Önce 'Listeleri Güncelle ve Eklentiyi Yenile' veya 'Sadece Eklentiyi Üret' düğmesine basın.",
                "Kalkan",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        Process.Start(new ProcessStartInfo(dir) { UseShellExecute = true });
    }

    private void OnMasterPasswordChanged(object sender, RoutedEventArgs e)
    {
        if (sender is PasswordBox box && _models.Passwords is not null)
        {
            _models.Passwords.MasterPasswordInput = box.Password;
        }
    }

    private async void OnMasterPasswordKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && _models.Passwords is not null)
        {
            await _models.Passwords.UnlockOrCreateCommand.ExecuteAsync();
            if (_models.Passwords.IsUnlocked)
            {
                MasterPasswordBox.Clear();
            }
        }
    }

    private async void OnUnlockVaultClick(object sender, RoutedEventArgs e)
    {
        if (_models.Passwords is not null)
        {
            await _models.Passwords.UnlockOrCreateCommand.ExecuteAsync();
            if (_models.Passwords.IsUnlocked)
            {
                MasterPasswordBox.Clear();
            }
        }
    }

    private async void OnBreachCheckKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && _models.Passwords is not null)
        {
            await _models.Passwords.CheckManualBreachCommand.ExecuteAsync();
        }
    }

    private void OnCheckUrlKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            _models.Web?.CheckUrl();
        }
    }

    private void OnAllowDomainKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && _models.Web is not null)
        {
            _ = _models.Web.AddAllowedCommand.ExecuteAsync();
        }
    }

    private void OnDragOverScan(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private async void OnDropScan(object sender, DragEventArgs e)
    {
        if (e.Data.GetDataPresent(DataFormats.FileDrop) && e.Data.GetData(DataFormats.FileDrop) is string[] dropped && dropped.Length > 0)
        {
            ShowScanTab();
            await _models.Scan.ScanAsync(dropped);
        }
    }

    private static IReadOnlyList<string> BuildQuickScanPaths()
    {
        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.GetTempPath(),
        ];

        return [.. candidates.Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p)).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    private static SolidColorBrush CreateBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    private static BitmapFrame CreateWindowIcon()
    {
        using var stream = new MemoryStream(ShieldIconPng);
        BitmapFrame frame = BitmapFrame.Create(stream, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
        frame.Freeze();
        return frame;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(nint hwnd, int attribute, ref int value, int size);
}