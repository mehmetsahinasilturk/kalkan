using System.Collections.ObjectModel;
using System.Globalization;
using Kalkan.UI.Services;
using Kalkan.Updater.Web;

namespace Kalkan.UI.ViewModels;

/// <summary>Web Kalkanı sekmesi: canlı liste sayaçları, tek tıkla güncelleme/eklenti üretimi, URL denetleyici ve izin listesi.</summary>
internal sealed class WebProtectionViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private readonly IWebProtectionService _service;
    private string _defaultExtensionDirectory = string.Empty;
    private string _extensionDirectory = string.Empty;
    private string _malwareCountText = "0";
    private string _phishingCountText = "0";
    private string _adsCountText = "0";
    private string _allowedCountText = "0";
    private string _lastUpdatedText = "Henüz yok";
    private bool _extensionReady;
    private string _extensionStatusText = "Eklenti Üretilmedi";
    private string _checkInput = string.Empty;
    private string _checkResultLevel = "Idle";
    private string _checkResultTitle = "Denetim hazır";
    private string _checkResultDetail = "Bir web adresi veya alan adı yazıp 'Denetle' düğmesine basın. Hiçbir adres dışarı gönderilmez.";
    private string _newAllowedDomain = string.Empty;
    private string? _selectedAllowedDomain;
    private bool _isBusy;
    private string _message = string.Empty;

    public WebProtectionViewModel(IWebProtectionService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        RefreshCommand = new AsyncCommand(() =>
        {
            Refresh();
            return Task.CompletedTask;
        }, () => !IsBusy);
        UpdateAndBuildCommand = new AsyncCommand(UpdateAndBuildAsync, () => !IsBusy);
        BuildExtensionCommand = new AsyncCommand(BuildExtensionAsync, () => !IsBusy);
        CheckUrlCommand = new AsyncCommand(() =>
        {
            CheckUrl();
            return Task.CompletedTask;
        });
        CheckTestDomainCommand = new AsyncCommand(() =>
        {
            CheckInput = WebFilter.TestDomain;
            CheckUrl();
            return Task.CompletedTask;
        });
        AddAllowedCommand = new AsyncCommand(() =>
        {
            AddAllowed();
            return Task.CompletedTask;
        });
        RemoveAllowedCommand = new AsyncCommand(() =>
        {
            RemoveAllowed();
            return Task.CompletedTask;
        }, () => !string.IsNullOrWhiteSpace(SelectedAllowedDomain));
    }

    public ObservableCollection<string> AllowedDomains { get; } = [];

    public AsyncCommand RefreshCommand { get; }

    public AsyncCommand UpdateAndBuildCommand { get; }

    public AsyncCommand BuildExtensionCommand { get; }

    public AsyncCommand CheckUrlCommand { get; }

    public AsyncCommand CheckTestDomainCommand { get; }

    public AsyncCommand AddAllowedCommand { get; }

    public AsyncCommand RemoveAllowedCommand { get; }

    public string ExtensionDirectory
    {
        get => _extensionDirectory;
        set => Set(ref _extensionDirectory, value);
    }

    public string MalwareCountText
    {
        get => _malwareCountText;
        private set => Set(ref _malwareCountText, value);
    }

    public string PhishingCountText
    {
        get => _phishingCountText;
        private set => Set(ref _phishingCountText, value);
    }

    public string AdsCountText
    {
        get => _adsCountText;
        private set => Set(ref _adsCountText, value);
    }

    public string AllowedCountText
    {
        get => _allowedCountText;
        private set => Set(ref _allowedCountText, value);
    }

    public string LastUpdatedText
    {
        get => _lastUpdatedText;
        private set => Set(ref _lastUpdatedText, value);
    }

    public bool ExtensionReady
    {
        get => _extensionReady;
        private set => Set(ref _extensionReady, value);
    }

    public string ExtensionStatusText
    {
        get => _extensionStatusText;
        private set => Set(ref _extensionStatusText, value);
    }

    public string CheckInput
    {
        get => _checkInput;
        set => Set(ref _checkInput, value);
    }

    /// <summary>Görsel sonuç düzeyi: Idle, Safe, Warning, Blocked.</summary>
    public string CheckResultLevel
    {
        get => _checkResultLevel;
        private set => Set(ref _checkResultLevel, value);
    }

    public string CheckResultTitle
    {
        get => _checkResultTitle;
        private set => Set(ref _checkResultTitle, value);
    }

    public string CheckResultDetail
    {
        get => _checkResultDetail;
        private set => Set(ref _checkResultDetail, value);
    }

    public string NewAllowedDomain
    {
        get => _newAllowedDomain;
        set => Set(ref _newAllowedDomain, value);
    }

    public string? SelectedAllowedDomain
    {
        get => _selectedAllowedDomain;
        set
        {
            if (Set(ref _selectedAllowedDomain, value))
            {
                RemoveAllowedCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                RefreshCommand.RaiseCanExecuteChanged();
                UpdateAndBuildCommand.RaiseCanExecuteChanged();
                BuildExtensionCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>Diskteki listeleri ve eklenti durumunu yeniler.</summary>
    public void Refresh()
    {
        try
        {
            WebProtectionStats stats = _service.GetStats(ExtensionDirectory);
            ApplyStats(stats);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Message = "Web listeleri okunamadı: " + ex.Message;
        }
    }

    /// <summary>Verilen URL veya alan adını yerel Kalkan listelerinde denetler.</summary>
    public void CheckUrl()
    {
        if (string.IsNullOrWhiteSpace(CheckInput))
        {
            CheckResultLevel = "Idle";
            CheckResultTitle = "Denetim hazır";
            CheckResultDetail = "Bir web adresi veya alan adı yazıp 'Denetle' düğmesine basın.";
            return;
        }

        string? host = WebFilter.TryGetHost(CheckInput);
        if (host is null)
        {
            CheckResultLevel = "Warning";
            CheckResultTitle = "Geçersiz adres biçimi";
            CheckResultDetail = "Lütfen geçerli bir alan adı (ör. ornek.com) veya http/https adresi girin.";
            return;
        }

        try
        {
            WebVerdict verdict = _service.CheckUrl(CheckInput);
            if (verdict.Blocked)
            {
                string category = CategoryLabel(verdict.Category);
                CheckResultLevel = verdict.Category == WebCategory.Ads ? "Warning" : "Blocked";
                CheckResultTitle = $"ENGELLENİR — {category}";
                CheckResultDetail = $"Eşleşen kural: {verdict.Domain}. Chrome/Edge eklentisi bu adrese erişimi engeller.";
            }
            else if (IsPunycode(host))
            {
                CheckResultLevel = "Warning";
                CheckResultTitle = "Dikkat — Uluslararası (Punycode) Alan Adı";
                CheckResultDetail = $"'{host}' listelerde yok, ancak xn-- kodlaması içeriyor. Benzer harfli taklit sitelere karşı adresi kontrol edin.";
            }
            else
            {
                CheckResultLevel = "Safe";
                CheckResultTitle = "Temiz — İzin Verilir";
                CheckResultDetail = $"'{host}' zararlı, kimlik avı veya reklam listelerinde bulunmadı.";
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            CheckResultLevel = "Warning";
            CheckResultTitle = "Denetim yapılamadı";
            CheckResultDetail = ex.Message;
        }
    }

    private async Task UpdateAndBuildAsync()
    {
        IsBusy = true;
        Message = "Zararlı, kimlik avı ve reklam listeleri HTTPS üzerinden güncelleniyor...";
        try
        {
            IReadOnlyList<WebUpdateResult> results = await _service.UpdateListsAsync(CancellationToken.None);
            int updatedCount = results.Count(r => r.Updated);
            string target = ResolveExtensionDirectory();
            WebProtectionStats stats = await Task.Run(() => _service.BuildExtension(target));
            ApplyStats(stats);

            if (updatedCount == results.Count && results.Count > 0)
            {
                Message = string.Create(
                    Turkish,
                    $"{updatedCount}/{results.Count} kaynak güncellendi ve tarayıcı eklentisi yenilendi. Tarayıcıda eklentiyi 'Yeniden yükle' ile tazeleyebilirsiniz.");
            }
            else
            {
                string errors = string.Join(" | ", results.Where(r => !r.Updated).Select(r => $"{r.Source}: {r.Error}"));
                Message = string.Create(Turkish, $"{updatedCount}/{results.Count} kaynak güncellendi. Eklenti yerel listelerle yenilendi. ({errors})");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            Message = "Güncelleme başarısız: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task BuildExtensionAsync()
    {
        IsBusy = true;
        Message = "Chrome/Edge eklenti dosyaları üretiliyor...";
        try
        {
            string target = ResolveExtensionDirectory();
            WebProtectionStats stats = await Task.Run(() => _service.BuildExtension(target));
            ApplyStats(stats);
            Message = $"Eklenti üretildi: {target}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            Message = "Eklenti üretilemedi: " + ex.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void AddAllowed()
    {
        try
        {
            IReadOnlyList<string> updated = _service.AddAllowedDomain(NewAllowedDomain);
            SyncAllowedDomains(updated);
            NewAllowedDomain = string.Empty;
            Refresh();
            Message = "Alan adı izin listesine (allow.txt) eklendi. Eklentiye yansıtmak için 'Sadece Eklentiyi Üret' düğmesine basın.";
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            Message = ex.Message;
        }
    }

    private void RemoveAllowed()
    {
        if (string.IsNullOrWhiteSpace(SelectedAllowedDomain))
        {
            return;
        }

        try
        {
            IReadOnlyList<string> updated = _service.RemoveAllowedDomain(SelectedAllowedDomain);
            SyncAllowedDomains(updated);
            SelectedAllowedDomain = null;
            Refresh();
            Message = "Alan adı izin listesinden kaldırıldı. Eklentiye yansıtmak için 'Sadece Eklentiyi Üret' düğmesine basın.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Message = ex.Message;
        }
    }

    private string ResolveExtensionDirectory()
    {
        if (!string.IsNullOrWhiteSpace(ExtensionDirectory))
        {
            return ExtensionDirectory.Trim();
        }

        if (string.IsNullOrWhiteSpace(_defaultExtensionDirectory))
        {
            Refresh();
        }

        return _defaultExtensionDirectory;
    }

    private void ApplyStats(WebProtectionStats stats)
    {
        _defaultExtensionDirectory = stats.DefaultExtensionDirectory;
        if (string.IsNullOrWhiteSpace(ExtensionDirectory))
        {
            ExtensionDirectory = stats.DefaultExtensionDirectory;
        }

        MalwareCountText = stats.MalwareCount.ToString("N0", Turkish);
        PhishingCountText = stats.PhishingCount.ToString("N0", Turkish);
        AdsCountText = stats.AdsCount.ToString("N0", Turkish);
        AllowedCountText = stats.AllowedDomains.Count.ToString("N0", Turkish);
        LastUpdatedText = stats.LastUpdated is { } dt
            ? dt.ToLocalTime().ToString("dd.MM.yyyy HH:mm", Turkish)
            : "Henüz yok";
        ExtensionReady = stats.ExtensionReady;
        ExtensionStatusText = stats.ExtensionReady ? "Eklenti Hazır" : "Eklenti Üretilmedi";
        SyncAllowedDomains(stats.AllowedDomains);
    }

    private void SyncAllowedDomains(IReadOnlyList<string> domains)
    {
        if (AllowedDomains.Count == domains.Count && AllowedDomains.SequenceEqual(domains, StringComparer.Ordinal))
        {
            return;
        }

        AllowedDomains.Clear();
        foreach (string domain in domains)
        {
            AllowedDomains.Add(domain);
        }
    }

    private static bool IsPunycode(string host)
        => host.Split('.').Any(label => label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase));

    private static string CategoryLabel(WebCategory? category) => category switch
    {
        WebCategory.Malware => "Zararlı yazılım",
        WebCategory.Phishing => "Kimlik avı (Phishing)",
        WebCategory.Ads => "Reklam / izleyici",
        _ => "Engelli",
    };
}