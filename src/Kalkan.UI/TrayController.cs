using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace Kalkan.UI;

/// <summary>Sistem tepsisi kalkanının renk durumu.</summary>
internal enum TrayState
{
    Protected,
    Paused,
    Unavailable,
    Threat,
}

/// <summary>Sistem tepsisi simgesi, menüsü ve balon bildirimleri.</summary>
internal sealed class TrayController : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly Icon _protectedIcon;
    private readonly Icon _pausedIcon;
    private readonly Icon _alertIcon;
    private TrayState _currentState = TrayState.Protected;

    public TrayController(Action open, Action quickScan, Action pause, Action resume, Action exit)
    {
        _protectedIcon = CreateShieldIcon(Color.FromArgb(0x10, 0xB9, 0x81), Color.FromArgb(0x05, 0x96, 0x69));
        _pausedIcon = CreateShieldIcon(Color.FromArgb(0xF5, 0x9E, 0x0B), Color.FromArgb(0xD9, 0x77, 0x06));
        _alertIcon = CreateShieldIcon(Color.FromArgb(0xEF, 0x44, 0x44), Color.FromArgb(0xDC, 0x26, 0x26));

        var menu = new ContextMenuStrip();
        menu.Items.Add("Kalkan'ı aç", null, (_, _) => open());
        menu.Items.Add("Hızlı tarama başlat", null, (_, _) => quickScan());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Korumayı 15 dk duraklat", null, (_, _) => pause());
        menu.Items.Add("Korumayı sürdür", null, (_, _) => resume());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Çıkış", null, (_, _) => exit());

        _icon = new NotifyIcon
        {
            Icon = _protectedIcon,
            Text = "Kalkan",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _icon.DoubleClick += (_, _) => open();
    }

    /// <summary>Tepsi simgesinin durum rengini ve ipucu metnini günceller.</summary>
    public void SetState(TrayState state, string tooltip)
    {
        if (_currentState != state)
        {
            _currentState = state;
            _icon.Icon = state switch
            {
                TrayState.Protected => _protectedIcon,
                TrayState.Paused => _pausedIcon,
                _ => _alertIcon,
            };
        }

        SetTooltip(tooltip);
    }

    /// <summary>Tepsi ipucu metnini günceller (en çok 63 karakter).</summary>
    public void SetTooltip(string text) => _icon.Text = text.Length <= 63 ? text : text[..63];

    /// <summary>Windows bildirimi gösterir (Windows 11'de toast olarak görünür).</summary>
    public void Notify(string title, string message, bool isThreat)
        => _icon.ShowBalloonTip(5000, title, message, isThreat ? ToolTipIcon.Warning : ToolTipIcon.Info);

    /// <inheritdoc/>
    public void Dispose()
    {
        _icon.Visible = false;
        _icon.ContextMenuStrip?.Dispose();
        _icon.Dispose();
        _protectedIcon.Dispose();
        _pausedIcon.Dispose();
        _alertIcon.Dispose();
    }

    /// <summary>Çalışma anında çizilen kalkan simgesi (ayrı bir .ico dosyası gerekmez).</summary>
    private static Icon CreateShieldIcon(Color topColor, Color bottomColor)
    {
        using var bitmap = new Bitmap(32, 32);
        using (Graphics g = Graphics.FromImage(bitmap))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            Point[] shield = [new(16, 2), new(29, 7), new(27, 19), new(16, 30), new(5, 19), new(3, 7)];
            using var fill = new LinearGradientBrush(new Rectangle(0, 0, 32, 32), topColor, bottomColor, LinearGradientMode.Vertical);
            using var border = new Pen(Color.White, 2);
            g.FillPolygon(fill, shield);
            g.DrawPolygon(border, shield);
        }

        IntPtr handle = bitmap.GetHicon();
        try
        {
            using Icon temp = Icon.FromHandle(handle);
            return (Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(handle);
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr handle);
}