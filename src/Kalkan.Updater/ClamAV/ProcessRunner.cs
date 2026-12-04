using System.Diagnostics;
using System.Text;

namespace Kalkan.Updater.ClamAV;

/// <summary>Bir dış sürecin sonucu.</summary>
public sealed record ProcessResult(int ExitCode, string Output, bool TimedOut);

/// <summary>Dış süreç çalıştırıcı (testlerde sahtesi kullanılır).</summary>
public interface IProcessRunner
{
    /// <summary>Süreci çalıştırır, çıktısını toplar ve zaman aşımında sonlandırır.</summary>
    Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken);
}

/// <summary>Gerçek süreç çalıştırıcı. Kabuk kullanılmaz; argümanlar ayrı ayrı verilir (komut enjeksiyonu olmaz).</summary>
public sealed class ProcessRunner : IProcessRunner
{
    private const int MaxOutputChars = 64 * 1024;

    /// <inheritdoc/>
    public async Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var info = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (string argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }

        using var process = new Process { StartInfo = info };
        var output = new StringBuilder();
        void Append(object? sender, DataReceivedEventArgs e)
        {
            if (e.Data is null)
            {
                return;
            }

            lock (output)
            {
                if (output.Length < MaxOutputChars)
                {
                    output.AppendLine(e.Data);
                }
            }
        }

        process.OutputDataReceived += Append;
        process.ErrorDataReceived += Append;
        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);
        try
        {
            await process.WaitForExitAsync(timeoutCts.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            await process.WaitForExitAsync(CancellationToken.None);
            cancellationToken.ThrowIfCancellationRequested();
            lock (output)
            {
                return new ProcessResult(-1, output.ToString(), TimedOut: true);
            }
        }

        lock (output)
        {
            return new ProcessResult(process.ExitCode, output.ToString(), TimedOut: false);
        }
    }
}
