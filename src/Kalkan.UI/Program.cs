using System.Windows;
using Kalkan.UI.Services;

namespace Kalkan.UI;

/// <summary>Kalkan arayüzünün giriş noktası.</summary>
internal static class Program
{
    private const string InstanceName = @"Local\Kalkan.UI.Instance";
    private const string ShowEventName = @"Local\Kalkan.UI.Show";

    [STAThread]
    private static int Main(string[] args)
    {
        bool waitForPrevious = args.Any(a => string.Equals(a, "--relaunch", StringComparison.OrdinalIgnoreCase));
        if (waitForPrevious)
        {
            args = [.. args.Where(a => !string.Equals(a, "--relaunch", StringComparison.OrdinalIgnoreCase))];
        }
        UiArguments parsed = UiArguments.Parse(args);
        if (parsed.Error is not null)
        {
            MessageBox.Show(parsed.Error, "Kalkan", MessageBoxButton.OK, MessageBoxImage.Warning);
            return 2;
        }

        string executable = Environment.ProcessPath ?? throw new InvalidOperationException("Çalışan dosyanın yolu bulunamadı.");
        var registry = new RegistryIntegration();
        switch (parsed.Mode)
        {
            case UiMode.RegisterShell:
                registry.RegisterShell(executable);
                return 0;
            case UiMode.UnregisterShell:
                registry.UnregisterShell();
                return 0;
            case UiMode.EnableAutostart:
                registry.EnableAutostart(executable);
                return 0;
            case UiMode.DisableAutostart:
                registry.DisableAutostart();
                return 0;
        }

        // Tepsi örneği tektir; sağ tık taramaları her seferinde ayrı süreçte çalışır.
        bool singleInstance = parsed.Mode is UiMode.Open or UiMode.Tray;
        using var mutex = new Mutex(initiallyOwned: singleInstance, InstanceName, out bool createdNew);
        using var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);
        if (singleInstance && !createdNew && waitForPrevious)
        {
            try
            {
                createdNew = mutex.WaitOne(TimeSpan.FromSeconds(5));
            }
            catch (AbandonedMutexException)
            {
                createdNew = true;
            }
        }

        if (singleInstance && !createdNew)
        {
            if (parsed.Mode == UiMode.Open)
            {
                showEvent.Set();
            }

            return 0;
        }

        var app = new App { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        app.DispatcherUnhandledException += (_, e) =>
        {
            MessageBox.Show("Beklenmeyen hata: " + e.Exception.Message, "Kalkan", MessageBoxButton.OK, MessageBoxImage.Error);
            e.Handled = true;
        };

        using var controller = new AppController(app, parsed.Mode, parsed.Paths, executable);
        if (singleInstance)
        {
            // İkinci "Kalkan'ı aç" isteği çalışan örneğin penceresini öne getirir.
            var waiter = new Thread(() =>
            {
                while (!App.IsExiting)
                {
                    if (showEvent.WaitOne(500))
                    {
                        app.Dispatcher.Invoke(controller.ShowWindow);
                    }
                }
            })
            { IsBackground = true, Name = "Kalkan.UI.ShowWaiter" };
            waiter.Start();
        }
        else
        {
            // Tek seferlik tarama penceresi kapanınca süreç biter.
            app.MainWindow = null;
            app.ShutdownMode = ShutdownMode.OnLastWindowClose;
        }

        return app.Run();
    }
}
