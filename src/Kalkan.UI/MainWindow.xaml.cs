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
        _isLightTheme = !_isLightTheme;
        if (_isLightTheme)
        {
            Resources["BgWindow"] = CreateBrush(0xF3, 0xF6, 0xFA);
            Resources["BgSidebar"] = CreateBrush(0xFF, 0xFF, 0xFF);
            Resources["BgCard"] = CreateBrush(0xFF, 0xFF, 0xFF);
            Resources["BgCardAlt"] = CreateBrush(0xF8, 0xFA, 0xFC);
            Resources["BgInput"] = CreateBrush(0xF1, 0xF5, 0xF9);
            Resources["BorderSubtle"] = CreateBrush(0xDC, 0xE3, 0xEE);
            Resources["TextPrimary"] = CreateBrush(0x0F, 0x17, 0x2A);
            Resources["TextSecondary"] = CreateBrush(0x47, 0x55, 0x69);
            Resources["TextMuted"] = CreateBrush(0x64, 0x74, 0x8B);
            Resources["RowHover"] = CreateBrush(0xEE, 0xF4, 0xFF);
            Resources["NavActiveBg"] = CreateBrush(0xE6, 0xF0, 0xFF);
            ThemeToggleButton.Content = "Koyu Tema";
        }
        else
        {
            Resources["BgWindow"] = CreateBrush(0x0B, 0x0F, 0x19);
            Resources["BgSidebar"] = CreateBrush(0x0F, 0x16, 0x24);
            Resources["BgCard"] = CreateBrush(0x14, 0x1D, 0x2E);
            Resources["BgCardAlt"] = CreateBrush(0x1A, 0x25, 0x3A);
            Resources["BgInput"] = CreateBrush(0x0C, 0x13, 0x22);
            Resources["BorderSubtle"] = CreateBrush(0x24, 0x32, 0x4D);
            Resources["TextPrimary"] = CreateBrush(0xF1, 0xF5, 0xF9);
            Resources["TextSecondary"] = CreateBrush(0x94, 0xA3, 0xB8);
            Resources["TextMuted"] = CreateBrush(0x64, 0x74, 0x8B);
            Resources["RowHover"] = CreateBrush(0x1F, 0x2D, 0x47);
            Resources["NavActiveBg"] = CreateBrush(0x1B, 0x2A, 0x44);
            ThemeToggleButton.Content = "Açık Tema";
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