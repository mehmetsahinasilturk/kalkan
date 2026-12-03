using Kalkan.Core.Scanning;

namespace Kalkan.Cli.Output;

/// <summary>
/// Tarama sırasında tek satırlık, kendini yenileyen ilerleme göstergesi.
/// </summary>
/// <remarks>
/// Tarayıcı her dosyadan sonra <see cref="Report"/> çağırır; bu yalnızca son durumu saklar (çok ucuz).
/// Ekran ise saniyede 4 kez yenilenir. Böylece 100.000 dosyalık taramada konsol darboğaz olmaz.
/// </remarks>
internal sealed class LiveProgressPrinter : IProgress<ScanProgress>, IAsyncDisposable
{
    private static readonly TimeSpan s_refreshInterval = TimeSpan.FromMilliseconds(250);

    private readonly TextWriter _out;
    private readonly int _width;
    private readonly PeriodicTimer _timer = new(s_refreshInterval);
    private readonly Task _loop;
    private ScanProgress? _latest;
    private int _lastLineLength;

    public LiveProgressPrinter(TextWriter output)
    {
        _out = output;
        _width = GetConsoleWidth();
        _loop = RunAsync();
    }

    public void Report(ScanProgress value) => Volatile.Write(ref _latest, value);

    public async ValueTask DisposeAsync()
    {
        _timer.Dispose();
        await _loop;

        // İlerleme satırını temizle; ardından gelen rapor temiz bir satırdan başlasın.
        if (_lastLineLength > 0)
        {
            await _out.WriteAsync("\r" + new string(' ', _lastLineLength) + "\r");
        }
    }

    private async Task RunAsync()
    {
        while (await _timer.WaitForNextTickAsync())
        {
            Render();
        }
    }

    private void Render()
    {
        ScanProgress? progress = Volatile.Read(ref _latest);
        if (progress is null)
        {
            return;
        }

        string prefix =
            $"Taranan: {DisplayFormat.Number(progress.FilesScanned)} | " +
            $"Atlanan: {DisplayFormat.Number(progress.FilesSkipped)} | " +
            $"Tehdit: {DisplayFormat.Number(progress.ThreatsFound)} | " +
            $"{DisplayFormat.Duration(progress.Elapsed)} | ";

        int room = _width - prefix.Length - 1;
        string line = prefix + (room > 10 && progress.CurrentPath is not null
            ? DisplayFormat.ShortenPath(progress.CurrentPath, room)
            : string.Empty);

        if (line.Length >= _width)
        {
            line = line[..(_width - 1)];
        }

        _out.Write("\r" + line.PadRight(_lastLineLength));
        _lastLineLength = line.Length;
    }

    private static int GetConsoleWidth()
    {
        try
        {
            return Math.Max(Console.WindowWidth, 40);
        }
        catch (IOException)
        {
            return 120;
        }
    }
}
