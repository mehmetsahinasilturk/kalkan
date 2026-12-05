using System.Collections.ObjectModel;
using Kalkan.Storage.Quarantine;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Karantina sekmesi: listele, geri yükle, kalıcı sil (silme için onay ister).</summary>
internal sealed class QuarantineViewModel : ObservableObject
{
    private readonly IQuarantineService _service;
    private readonly Func<string, bool> _confirm;
    private QuarantineItem? _selected;
    private string _message = string.Empty;

    /// <param name="service">Karantina servisi.</param>
    /// <param name="confirm">Kalıcı silme gibi geri alınamaz işlemlerde kullanıcıya sorulan onay (metin → evet/hayır).</param>
    public QuarantineViewModel(IQuarantineService service, Func<string, bool> confirm)
    {
        _service = service;
        _confirm = confirm;
        RefreshCommand = new AsyncCommand(() =>
        {
            Refresh();
            return Task.CompletedTask;
        });
        RestoreCommand = new AsyncCommand(RestoreAsync, () => Selected is not null);
        DeleteCommand = new AsyncCommand(() =>
        {
            Delete();
            return Task.CompletedTask;
        }, () => Selected is not null);
    }

    public ObservableCollection<QuarantineItem> Items { get; } = [];

    public AsyncCommand RefreshCommand { get; }

    public AsyncCommand RestoreCommand { get; }

    public AsyncCommand DeleteCommand { get; }

    public QuarantineItem? Selected
    {
        get => _selected;
        set
        {
            if (Set(ref _selected, value))
            {
                RestoreCommand.RaiseCanExecuteChanged();
                DeleteCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string Message
    {
        get => _message;
        private set => Set(ref _message, value);
    }

    /// <summary>Listeyi kasadan yeniler.</summary>
    public void Refresh()
    {
        try
        {
            IReadOnlyList<QuarantineItem> items = _service.List();
            Items.Clear();
            foreach (QuarantineItem item in items)
            {
                Items.Add(item);
            }

            Message = items.Count == 0 ? "Karantina boş." : $"{items.Count} öğe karantinada.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Message = "Karantina okunamadı: " + ex.Message;
        }
    }

    private async Task RestoreAsync()
    {
        if (Selected is not { } item)
        {
            return;
        }

        try
        {
            string path = await _service.RestoreAsync(item.Id, CancellationToken.None);
            Message = $"Geri yüklendi: {path}";
        }
        catch (Exception ex) when (ex is QuarantineException or IOException or UnauthorizedAccessException)
        {
            Message = ex.Message;
        }

        Refresh();
    }

    private void Delete()
    {
        if (Selected is not { } item)
        {
            return;
        }

        // Kalıcı silme asla onaysız yapılmaz.
        if (!_confirm($"{item.OriginalPath} ({item.ThreatName}) kalıcı olarak silinecek. Bu işlem geri alınamaz. Devam edilsin mi?"))
        {
            Message = "Silme iptal edildi.";
            return;
        }

        try
        {
            _service.Delete(item.Id);
            Message = "Kalıcı olarak silindi.";
        }
        catch (Exception ex) when (ex is QuarantineException or IOException or UnauthorizedAccessException)
        {
            Message = ex.Message;
        }

        Refresh();
    }
}
