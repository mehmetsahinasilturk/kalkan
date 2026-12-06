using System.Collections.ObjectModel;
using System.Globalization;
using System.Net.Http;
using System.Security.Cryptography;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Şifreli Parola Yöneticisi ve Ücretsiz Dark Web Sızıntı Denetimi sekmesi.</summary>
internal sealed class PasswordVaultViewModel : ObservableObject
{
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo("tr-TR");
    private static readonly TimeSpan ClipboardTtl = TimeSpan.FromSeconds(30);

    private readonly IPasswordVaultService _service;
    private readonly Func<string, bool> _confirmDelete;
    private readonly Action<string, TimeSpan> _copyToClipboard;
    private IReadOnlyList<PasswordEntryItem> _allEntries = [];
    private PasswordEntryItem? _selectedEntry;
    private string _masterPasswordInput = string.Empty;
    private string _searchFilter = string.Empty;
    private string _editId = string.Empty;
    private string _editTitle = string.Empty;
    private string _editUsername = string.Empty;
    private string _editPassword = string.Empty;
    private string _editWebsite = string.Empty;
    private string _editNotes = string.Empty;
    private string _breachCheckInput = string.Empty;
    private string _breachResultLevel = "Idle";
    private string _breachResultText = "Parolanızın kendisi asla internete gönderilmez (k-Anonymity SHA-1 ilk 5 karakter).";
    private string _entryCountText = "0";
    private string _riskyCountText = "0";
    private string _vaultStatusText = "KİLİTLİ";
    private bool _isBusy;
    private string _message = string.Empty;

    public PasswordVaultViewModel(
        IPasswordVaultService service,
        Func<string, bool> confirmDelete,
        Action<string, TimeSpan>? copyToClipboard = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _confirmDelete = confirmDelete ?? throw new ArgumentNullException(nameof(confirmDelete));
        _copyToClipboard = copyToClipboard ?? ((_, _) => { });

        UnlockOrCreateCommand = new AsyncCommand(() =>
        {
            UnlockOrCreate();
            return Task.CompletedTask;
        }, () => !IsBusy);

        LockVaultCommand = new AsyncCommand(() =>
        {
            LockVault();
            return Task.CompletedTask;
        }, () => IsUnlocked);

        NewEntryCommand = new AsyncCommand(() =>
        {
            ClearEditor();
            return Task.CompletedTask;
        }, () => IsUnlocked);

        GeneratePasswordCommand = new AsyncCommand(() =>
        {
            EditPassword = _service.GenerateStrongPassword(20);
            Message = "20 karakterli güçlü parola üretildi.";
            return Task.CompletedTask;
        }, () => IsUnlocked);

        SaveEntryCommand = new AsyncCommand(() =>
        {
            SaveEntry();
            return Task.CompletedTask;
        }, () => IsUnlocked);

        DeleteEntryCommand = new AsyncCommand(() =>
        {
            DeleteSelectedEntry();
            return Task.CompletedTask;
        }, () => IsUnlocked && SelectedEntry is not null);

        CopyPasswordCommand = new AsyncCommand(() =>
        {
            CopySelectedPassword();
            return Task.CompletedTask;
        }, () => IsUnlocked && SelectedEntry is not null);

        CheckSelectedEntryBreachCommand = new AsyncCommand(
            CheckSelectedEntryBreachAsync,
            () => !IsBusy && IsUnlocked && SelectedEntry is not null);

        CheckManualBreachCommand = new AsyncCommand(
            CheckManualBreachAsync,
            () => !IsBusy);

        RefreshState();
    }

    public ObservableCollection<PasswordEntryItem> Entries { get; } = [];

    public AsyncCommand UnlockOrCreateCommand { get; }

    public AsyncCommand LockVaultCommand { get; }

    public AsyncCommand NewEntryCommand { get; }

    public AsyncCommand GeneratePasswordCommand { get; }

    public AsyncCommand SaveEntryCommand { get; }

    public AsyncCommand DeleteEntryCommand { get; }

    public AsyncCommand CopyPasswordCommand { get; }

    public AsyncCommand CheckSelectedEntryBreachCommand { get; }

    public AsyncCommand CheckManualBreachCommand { get; }

    public bool VaultExists => _service.VaultExists;

    public bool IsUnlocked => _service.IsUnlocked;

    public string UnlockButtonText => VaultExists ? "Kasanın Kilidini Aç" : "Yeni Kasa Oluştur";

    public string MasterPasswordInput
    {
        get => _masterPasswordInput;
        set => Set(ref _masterPasswordInput, value);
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

    public PasswordEntryItem? SelectedEntry
    {
        get => _selectedEntry;
        set
        {
            if (Set(ref _selectedEntry, value))
            {
                if (value is not null)
                {
                    _editId = value.Id;
                    EditTitle = value.Title;
                    EditUsername = value.Username;
                    EditPassword = value.Password;
                    EditWebsite = value.Website;
                    EditNotes = value.Notes;
                }

                DeleteEntryCommand.RaiseCanExecuteChanged();
                CopyPasswordCommand.RaiseCanExecuteChanged();
                CheckSelectedEntryBreachCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string EditTitle
    {
        get => _editTitle;
        set => Set(ref _editTitle, value);
    }

    public string EditUsername
    {
        get => _editUsername;
        set => Set(ref _editUsername, value);
    }

    public string EditPassword
    {
        get => _editPassword;
        set => Set(ref _editPassword, value);
    }

    public string EditWebsite
    {
        get => _editWebsite;
        set => Set(ref _editWebsite, value);
    }

    public string EditNotes
    {
        get => _editNotes;
        set => Set(ref _editNotes, value);
    }

    public string BreachCheckInput
    {
        get => _breachCheckInput;
        set => Set(ref _breachCheckInput, value);
    }

    public string BreachResultLevel
    {
        get => _breachResultLevel;
        private set => Set(ref _breachResultLevel, value);
    }

    public string BreachResultText
    {
        get => _breachResultText;
        private set => Set(ref _breachResultText, value);
    }

    public string EntryCountText
    {
        get => _entryCountText;
        private set => Set(ref _entryCountText, value);
    }

    public string RiskyCountText
    {
        get => _riskyCountText;
        private set => Set(ref _riskyCountText, value);
    }

    public string VaultStatusText
    {
        get => _vaultStatusText;
        private set => Set(ref _vaultStatusText, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (Set(ref _isBusy, value))
            {
                UnlockOrCreateCommand.RaiseCanExecuteChanged();
                CheckSelectedEntryBreachCommand.RaiseCanExecuteChanged();
                CheckManualBreachCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    private void UnlockOrCreate()
    {
        string pw = MasterPasswordInput;
        try
        {
            if (!_service.VaultExists)
            {
                _service.CreateVault(pw);
                MasterPasswordInput = string.Empty;
                RefreshState();
                Message = "AES-256-GCM şifreli parola kasası oluşturuldu ve açıldı. Ana parolanızı unutmayın.";
                return;
            }

            if (_service.Unlock(pw))
            {
                MasterPasswordInput = string.Empty;
                RefreshState();
                Message = "Kasa kilidi açıldı.";
            }
            else
            {
                Message = "Ana parola hatalı.";
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or InvalidDataException or IOException or UnauthorizedAccessException or CryptographicException)
        {
            Message = ex.Message;
        }
    }

    private void LockVault()
    {
        _service.Lock();
        ClearEditor();
        SelectedEntry = null;
        _allEntries = [];
        Entries.Clear();
        RefreshState();
        Message = "Parola kasası kilitlendi ve anahtar bellekten temizlendi.";
    }

    private void SaveEntry()
    {
        try
        {
            int? existingBreach = SelectedEntry is not null && string.Equals(SelectedEntry.Id, _editId, StringComparison.OrdinalIgnoreCase)
                && string.Equals(SelectedEntry.Password, EditPassword, StringComparison.Ordinal)
                ? SelectedEntry.BreachCount
                : null;

            PasswordEntryItem saved = _service.SaveEntry(new PasswordEntryItem(
                _editId,
                EditTitle,
                EditUsername,
                EditPassword,
                EditWebsite,
                EditNotes,
                DateTimeOffset.UtcNow,
                existingBreach));

            RefreshState();
            SelectedEntry = Entries.FirstOrDefault(e => e.Id == saved.Id);
            Message = $"Kayıt AES-256-GCM ile şifrelenerek kaydedildi: {saved.Title}";
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            Message = ex.Message;
        }
    }

    private void DeleteSelectedEntry()
    {
        if (SelectedEntry is not { } item)
        {
            return;
        }

        if (!_confirmDelete($"'{item.Title}' parola kaydı kalıcı olarak silinecek. Devam edilsin mi?"))
        {
            return;
        }

        _service.DeleteEntry(item.Id);
        ClearEditor();
        SelectedEntry = null;
        RefreshState();
        Message = $"Kayıt silindi: {item.Title}";
    }

    private void CopySelectedPassword()
    {
        if (SelectedEntry is not { } item)
        {
            return;
        }

        _copyToClipboard(item.Password, ClipboardTtl);
        Message = $"'{item.Title}' parolası panoya kopyalandı (30 sn sonra otomatik temizlenecek).";
    }

    private async Task CheckSelectedEntryBreachAsync()
    {
        if (SelectedEntry is not { } item)
        {
            return;
        }

        IsBusy = true;
        try
        {
            BreachCheckResult result = await _service.CheckPasswordBreachAsync(item.Password, CancellationToken.None);
            PasswordEntryItem updated = _service.SaveEntry(item with { BreachCount = result.Count });
            RefreshState();
            SelectedEntry = Entries.FirstOrDefault(e => e.Id == updated.Id);
            BreachResultLevel = result.IsPwned ? "Danger" : "Safe";
            BreachResultText = $"{item.Title}: {result.Summary}";
            Message = BreachResultText;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException or ArgumentException)
        {
            BreachResultLevel = "Warning";
            BreachResultText = "Sızıntı denetimi yapılamadı: " + ex.Message;
            Message = BreachResultText;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task CheckManualBreachAsync()
    {
        if (string.IsNullOrEmpty(BreachCheckInput))
        {
            BreachResultLevel = "Warning";
            BreachResultText = "Denetlenecek parolayı yazın.";
            return;
        }

        IsBusy = true;
        try
        {
            BreachCheckResult result = await _service.CheckPasswordBreachAsync(BreachCheckInput, CancellationToken.None);
            BreachCheckInput = string.Empty;
            BreachResultLevel = result.IsPwned ? "Danger" : "Safe";
            BreachResultText = result.Summary;
            Message = result.Summary;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or ArgumentException)
        {
            BreachResultLevel = "Warning";
            BreachResultText = "Sızıntı denetimi yapılamadı: " + ex.Message;
            Message = BreachResultText;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ClearEditor()
    {
        _editId = string.Empty;
        EditTitle = string.Empty;
        EditUsername = string.Empty;
        EditPassword = string.Empty;
        EditWebsite = string.Empty;
        EditNotes = string.Empty;
    }

    private void RefreshState()
    {
        NotifyPropertyChanged(nameof(VaultExists));
        NotifyPropertyChanged(nameof(IsUnlocked));
        NotifyPropertyChanged(nameof(UnlockButtonText));

        VaultStatusText = IsUnlocked ? "AÇIK (AES-256)" : VaultExists ? "KİLİTLİ" : "YENİ KASA";

        if (IsUnlocked)
        {
            _allEntries = _service.GetEntries();
            EntryCountText = _allEntries.Count.ToString("N0", Turkish);
            RiskyCountText = _allEntries.Count(e => e.BreachCount > 0).ToString("N0", Turkish);
            ApplyFilter();
        }
        else
        {
            _allEntries = [];
            Entries.Clear();
            EntryCountText = "-";
            RiskyCountText = "-";
        }

        LockVaultCommand.RaiseCanExecuteChanged();
        NewEntryCommand.RaiseCanExecuteChanged();
        GeneratePasswordCommand.RaiseCanExecuteChanged();
        SaveEntryCommand.RaiseCanExecuteChanged();
        DeleteEntryCommand.RaiseCanExecuteChanged();
        CopyPasswordCommand.RaiseCanExecuteChanged();
        CheckSelectedEntryBreachCommand.RaiseCanExecuteChanged();
    }

    private void ApplyFilter()
    {
        string q = SearchFilter.Trim();
        IEnumerable<PasswordEntryItem> filtered = string.IsNullOrEmpty(q)
            ? _allEntries
            : _allEntries.Where(e =>
                e.Title.Contains(q, StringComparison.OrdinalIgnoreCase)
                || e.Username.Contains(q, StringComparison.OrdinalIgnoreCase)
                || e.Website.Contains(q, StringComparison.OrdinalIgnoreCase));

        Entries.Clear();
        foreach (PasswordEntryItem item in filtered)
        {
            Entries.Add(item);
        }
    }
}