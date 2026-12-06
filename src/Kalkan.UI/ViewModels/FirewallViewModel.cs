using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>İki yönlü güvenlik duvarı ve canlı ağ bağlantıları sekmesi.</summary>
internal sealed class FirewallViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private readonly IFirewallService _service;
    private readonly bool _isAdministrator;
    private IReadOnlyList<NetworkConnectionItem> _allConnections = [];
    private NetworkConnectionItem? _selectedConnection;
    private FirewallRuleItem? _selectedRule;
    private string _searchFilter = string.Empty;
    private bool _externalOnly = true;
    private string _activeConnectionsText = "0";
    private string _externalConnectionsText = "0";
    private string _blockedRulesCountText = "0";
    private string _message = string.Empty;

    public FirewallViewModel(IFirewallService service, bool isAdministrator)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _isAdministrator = isAdministrator;
        RefreshCommand = new AsyncCommand(() =>
        {
            Refresh();
            return Task.CompletedTask;
        });
        BlockSelectedConnectionCommand = new AsyncCommand(
            BlockSelectedConnectionAsync,
            () => SelectedConnection is not null && !string.IsNullOrWhiteSpace(SelectedConnection.ExecutablePath));
        UnblockSelectedRuleCommand = new AsyncCommand(
            UnblockSelectedRuleAsync,
            () => SelectedRule is not null);
    }

    public ObservableCollection<NetworkConnectionItem> Connections { get; } = [];

    public ObservableCollection<FirewallRuleItem> BlockedRules { get; } = [];

    public AsyncCommand RefreshCommand { get; }

    public AsyncCommand BlockSelectedConnectionCommand { get; }

    public AsyncCommand UnblockSelectedRuleCommand { get; }

    public NetworkConnectionItem? SelectedConnection
    {
        get => _selectedConnection;
        set
        {
            if (Set(ref _selectedConnection, value))
            {
                BlockSelectedConnectionCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public FirewallRuleItem? SelectedRule
    {
        get => _selectedRule;
        set
        {
            if (Set(ref _selectedRule, value))
            {
                UnblockSelectedRuleCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string SearchFilter
    {
        get => _searchFilter;
        set
        {
            if (Set(ref _searchFilter, value))
            {
                ApplyFilter();
            }
        }
    }

    public bool ExternalOnly
    {
        get => _externalOnly;
        set
        {
            if (Set(ref _externalOnly, value))
            {
                ApplyFilter();
            }
        }
    }

    public string ActiveConnectionsText
    {
        get => _activeConnectionsText;
        private set => Set(ref _activeConnectionsText, value);
    }

    public string ExternalConnectionsText
    {
        get => _externalConnectionsText;
        private set => Set(ref _externalConnectionsText, value);
    }

    public string BlockedRulesCountText
    {
        get => _blockedRulesCountText;
        private set => Set(ref _blockedRulesCountText, value);
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>Canlı TCP bağlantılarını ve engellenmiş uygulama kurallarını yeniler.</summary>
    public void Refresh()
    {
        try
        {
            _allConnections = _service.GetActiveConnections();
            IReadOnlyList<FirewallRuleItem> rules = _service.GetBlockedRules();

            ActiveConnectionsText = _allConnections.Count.ToString("N0", Turkish);
            ExternalConnectionsText = _allConnections.Count(c => c.IsExternal).ToString("N0", Turkish);
            BlockedRulesCountText = rules.Count.ToString("N0", Turkish);

            BlockedRules.Clear();
            foreach (FirewallRuleItem rule in rules)
            {
                BlockedRules.Add(rule);
            }

            ApplyFilter();
            if (string.IsNullOrEmpty(Message))
            {
                Message = _isAdministrator
                    ? "Güvenlik duvarı hazır. Bir uygulamanın gelen ve giden internetini tek tıkla kesebilirsiniz."
                    : "Bağlantılar izleniyor. Yeni kural eklemek veya kaldırmak için üstten 'Yönetici olarak aç' gerekir.";
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or InvalidOperationException)
        {
            Message = "Ağ durumu okunamadı: " + ex.Message;
        }
    }

    /// <summary>Verilen yürütülebilir dosyanın gelen ve giden ağ erişimini keser.</summary>
    public async Task BlockExecutableAsync(string executablePath)
    {
        if (!_isAdministrator)
        {
            Message = "Güvenlik duvarı kuralı eklemek için 'Yönetici olarak aç' gerekir.";
            return;
        }

        try
        {
            FirewallRuleItem rule = await _service.BlockApplicationAsync(executablePath, CancellationToken.None);
            Message = $"İki yönlü engellendi (Gelen + Giden): {rule.AppName}";
            Refresh();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or InvalidOperationException or ArgumentException)
        {
            Message = "Engelleme başarısız: " + ex.Message;
        }
    }

    private async Task BlockSelectedConnectionAsync()
    {
        if (SelectedConnection is not { } conn || string.IsNullOrWhiteSpace(conn.ExecutablePath))
        {
            Message = "Bu sürecin dosya yolu okunamadı (sistem süreci veya yetki gerekiyor).";
            return;
        }

        await BlockExecutableAsync(conn.ExecutablePath);
    }

    private async Task UnblockSelectedRuleAsync()
    {
        if (SelectedRule is not { } rule)
        {
            return;
        }

        if (!_isAdministrator)
        {
            Message = "Güvenlik duvarı kuralını kaldırmak için 'Yönetici olarak aç' gerekir.";
            return;
        }

        try
        {
            await _service.UnblockApplicationAsync(rule.Id, CancellationToken.None);
            Message = $"Engel kaldırıldı: {rule.AppName}";
            Refresh();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or InvalidOperationException)
        {
            Message = "Engel kaldırılamadı: " + ex.Message;
        }
    }

    private void ApplyFilter()
    {
        string query = SearchFilter.Trim();
        IEnumerable<NetworkConnectionItem> filtered = _allConnections;
        if (ExternalOnly)
        {
            filtered = filtered.Where(c => c.IsExternal);
        }

        if (query.Length > 0)
        {
            filtered = filtered.Where(c =>
                c.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)
                || c.RemoteEndpoint.Contains(query, StringComparison.OrdinalIgnoreCase)
                || c.ExecutablePath.Contains(query, StringComparison.OrdinalIgnoreCase));
        }

        Connections.Clear();
        foreach (NetworkConnectionItem item in filtered.Take(250))
        {
            Connections.Add(item);
        }
    }
}