using System.ComponentModel;
using System.Windows;
using Microsoft.Win32;

namespace Kalkan.UI;

/// <summary>Kalkan ana penceresi.</summary>
public sealed partial class MainWindow : Window
{
    private readonly UiViewModels _models;

    internal MainWindow(UiViewModels models, bool hideOnClose)
    {
        _models = models;
        HideOnClose = hideOnClose;
        InitializeComponent();
        DataContext = models;
    }

    /// <summary>Kapat düğmesi pencereyi tepsiye gizler mi (tepsi varsa).</summary>
    public bool HideOnClose { get; set; }

    /// <summary>Tara sekmesini öne getirir.</summary>
    public void ShowScanTab() => Tabs.SelectedItem = ScanTab;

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

    private async void OnScanFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Taranacak klasörü seçin" };
        if (dialog.ShowDialog(this) == true)
        {
            await _models.Scan.ScanAsync([dialog.FolderName]);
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
}
