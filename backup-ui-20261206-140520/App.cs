using System.Windows;

namespace Kalkan.UI;

/// <summary>WPF uygulama nesnesi (XAML'siz; başlangıç <see cref="Program"/> içindedir).</summary>
internal sealed class App : Application
{
    /// <summary>Uygulama gerçekten kapanıyor mu (pencere kapatma tepsiye gizlemesin).</summary>
    public static bool IsExiting { get; set; }
}
