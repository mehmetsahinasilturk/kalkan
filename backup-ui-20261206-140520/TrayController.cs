using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace Kalkan.UI;

/// <summary>Sistem tepsisi simgesi, menüsü ve balon bildirimleri.</summary>
internal sealed class TrayController : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly Icon _shieldIcon;

    public TrayController(Action open, Action pause, Action resume, Action exit)
    {
        _shieldIcon = CreateShieldIcon();
        var menu = new ContextMenuStrip();
        menu.Items.Add("Kalkan'ı aç", null, (_, _) => open());
        menu.Items.Add("Korumayı 15 dk duraklat", null, (_, _) => pause());
        menu.Items.Add("Korumayı sürdür", null, (_, _) => resume());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Çıkış", null, (_, _) => exit());

        _icon = new NotifyIcon
        {
            Icon = _shieldIcon,
            Text = "Kalkan",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _icon.DoubleClick += (_, _) => open();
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
        _shieldIcon.Dispose();
    }

    /// <summary>Çalışma anında çizilen kalkan simgesi (ayrı bir .ico dosyası gerekmez).</summary>
    private static Icon CreateShieldIcon()
    {
        using var bitmap = new Bitmap(32, 32);
        using (Graphics g = Graphics.FromImage(bitmap))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            Point[] shield = [new(16, 2), new(29, 7), new(27, 19), new(16, 30), new(5, 19), new(3, 7)];
            using var fill = new SolidBrush(Color.FromArgb(0x1F, 0x6F, 0xEB));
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
