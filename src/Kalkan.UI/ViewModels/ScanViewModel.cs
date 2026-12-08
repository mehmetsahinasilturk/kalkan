using System.Collections.ObjectModel;
using Kalkan.Core.Detection;
using Kalkan.Core.Scanning;
using Kalkan.Runtime;
using Kalkan.Storage.Quarantine;
using Kalkan.UI.Services;

namespace Kalkan.UI.ViewModels;

/// <summary>Taramada bulunan tek bir dosya.</summary>
internal sealed class ThreatRow(FileScanResult result) : ObservableObject
{
    private string _status = string.Empty;

    public FileScanResult Result { get; } = result;

    public string Path => Result.Path;

    public string ThreatName => Result.ThreatName ?? "Bilinmiyor";

    public string VerdictText => Result.Verdict == Verdict.Malicious ? "Zararlı" : "Şüpheli";

    /// <summary>Karantinaya alınabilir mi (politika izin veriyorsa).</summary>
    public bool CanQuarantine => QuarantinePolicy.SkipReason(Result) is null;

    public string Status
    {
        get => _status;
        set => Set(ref _status, value);
    }
}

/// <summary>Tara sekmesi: yol seç, tara, bulguları karantinaya al.</summary>
internal sealed class ScanViewModel : ObservableObject
{
    private readonly IScanRunner _runner;
    private readonly IQuarantineService _quarantine;
    private CancellationTokenSource? _cts;
    private bool _isRunning;
    private string _progressText = "Hazır.";
    private string _resultText = string.Empty;

    public ScanViewModel(IScanRunner runner, IQuarantineService quarantine)
    {
        _runner = runner;
        _quarantine = quarantine;
        CancelCommand = new AsyncCommand(() =>
        {
            _cts?.Cancel();
            return Task.CompletedTask;
        }, () => IsRunning);
        QuarantineAllCommand = new AsyncCommand(QuarantineAllAsync, () => !IsRunning && Threats.Any(t => t.CanQuarantine && t.Status.Length == 0));
    }

    public ObservableCollection<ThreatRow> Threats { get; } = [];

    public AsyncCommand CancelCommand { get; }

    public AsyncCommand QuarantineAllCommand { get; }

    public bool IsRunning
    {
        get => _isRunning;
        private set
        {
            if (Set(ref _isRunning, value))
            {
                CancelCommand.RaiseCanExecuteChanged();
                QuarantineAllCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ProgressText
    {
        get => _progressText;
        private set => Set(ref _progressText, value);
    }

    public string ResultText
    {
        get => _resultText;
        private set => Set(ref _resultText, value);
    }

    /// <summary>Verilen yolları tarar. Bir tarama sürerken ikinci istek yok sayılır.</summary>
    public async Task ScanAsync(IReadOnlyList<string> paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        if (IsRunning || paths.Count == 0)
        {
            return;
        }

        Threats.Clear();
        ResultText = string.Empty;
        IsRunning = true;
        using var cts = new CancellationTokenSource();
        _cts = cts;
        try
        {
            ProgressText = "Motorlar hazırlanıyor...";
            var progress = new Progress<ScanProgress>(p =>
                ProgressText = $"{p.FilesScanned:N0} dosya tarandı, {p.ThreatsFound:N0} tehdit. {p.CurrentPath}");
            ScanSummary summary = await _runner.RunAsync(paths, progress, cts.Token);
            foreach (FileScanResult threat in summary.Threats)
            {
                Threats.Add(new ThreatRow(threat));
            }

            ProgressText = summary.WasCancelled
                ? "Tarama iptal edildi."
                : summary.HasIncompleteCoverage
                    ? "Tarama eksik kapsamla tamamlandı."
                    : "Tarama bitti.";
            string coverageNote = summary.HasIncompleteCoverage
                ? $" | UYARI: {summary.PartialScans:N0} kısmi, {summary.FailedScans:N0} başarısız, {summary.EngineErrors:N0} motor hatası."
                : string.Empty;
            ResultText = $"{summary.FilesScanned:N0} dosya tarandı, {summary.FilesSkipped:N0} atlandı, {summary.Threats.Count:N0} tehdit, süre {summary.Duration:mm\\:ss}.{coverageNote}";
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            ProgressText = "Tarama başarısız.";
            ResultText = ex.Message;
        }
        finally
        {
            _cts = null;
            IsRunning = false;
        }
    }

    private async Task QuarantineAllAsync()
    {
        foreach (ThreatRow row in Threats.Where(t => t.CanQuarantine && t.Status.Length == 0).ToList())
        {
            try
            {
                QuarantineItem item = await _quarantine.QuarantineAsync(row.Result, CancellationToken.None);
                row.Status = $"karantinada ({item.ShortId})";
            }
            catch (Exception ex) when (ex is QuarantineException or IOException or UnauthorizedAccessException)
            {
                row.Status = "başarısız: " + ex.Message;
            }
        }

        QuarantineAllCommand.RaiseCanExecuteChanged();
    }
}
