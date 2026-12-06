namespace Kalkan.UI;

/// <summary>Arayüzün çalışma kipi.</summary>
internal enum UiMode
{
    /// <summary>Ana pencereyi aç (varsayılan).</summary>
    Open,

    /// <summary>Yalnızca sistem tepsisinde başla (oturum açılışında).</summary>
    Tray,

    /// <summary>Verilen yolları tara (sağ tık menüsü).</summary>
    Scan,

    /// <summary>Sağ tık menüsünü kaydet.</summary>
    RegisterShell,

    /// <summary>Sağ tık menüsünü kaldır.</summary>
    UnregisterShell,

    /// <summary>Oturum açılışında başlatmayı aç.</summary>
    EnableAutostart,

    /// <summary>Oturum açılışında başlatmayı kapat.</summary>
    DisableAutostart,
}

/// <summary>Komut satırı bağımsız değişkenlerinin çözümlenmiş hali.</summary>
/// <param name="Mode">Çalışma kipi.</param>
/// <param name="Paths">Taranacak yollar (yalnızca <see cref="UiMode.Scan"/>).</param>
/// <param name="Error">Bağımsız değişkenler geçersizse nedeni.</param>
internal sealed record UiArguments(UiMode Mode, IReadOnlyList<string> Paths, string? Error = null)
{
    /// <summary>Bağımsız değişkenleri çözümler.</summary>
    public static UiArguments Parse(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Count == 0)
        {
            return new UiArguments(UiMode.Open, []);
        }

        string first = args[0].ToLowerInvariant();
        return first switch
        {
            "--tray" => new UiArguments(UiMode.Tray, []),
            "--register-shell" => new UiArguments(UiMode.RegisterShell, []),
            "--unregister-shell" => new UiArguments(UiMode.UnregisterShell, []),
            "--enable-autostart" => new UiArguments(UiMode.EnableAutostart, []),
            "--disable-autostart" => new UiArguments(UiMode.DisableAutostart, []),
            "--scan" => args.Count > 1
                ? new UiArguments(UiMode.Scan, [.. args.Skip(1)])
                : new UiArguments(UiMode.Open, [], "--scan için en az bir yol verilmelidir."),
            _ => new UiArguments(UiMode.Open, [], $"Bilinmeyen bağımsız değişken: {args[0]}"),
        };
    }
}
