using System.Windows;
using System.Windows.Media;

internal static class WpfTestHost
{
    private static readonly object Gate = new();
    private static bool _loaded;

    public static void EnsureResourcesLoaded()
    {
        lock (Gate)
        {
            if (_loaded)
            {
                return;
            }

            Application app = Application.Current ?? new Application();
            SetBrushIfMissing(app.Resources, "BgWindow", 0x0B, 0x0F, 0x19);
            SetBrushIfMissing(app.Resources, "BgSidebar", 0x0F, 0x16, 0x24);
            SetBrushIfMissing(app.Resources, "BgCard", 0x14, 0x1D, 0x2E);
            SetBrushIfMissing(app.Resources, "BgCardAlt", 0x1A, 0x25, 0x3A);
            SetBrushIfMissing(app.Resources, "BgInput", 0x0C, 0x13, 0x22);
            SetBrushIfMissing(app.Resources, "BorderSubtle", 0x24, 0x32, 0x4D);
            SetBrushIfMissing(app.Resources, "TextPrimary", 0xF1, 0xF5, 0xF9);
            SetBrushIfMissing(app.Resources, "TextSecondary", 0x94, 0xA3, 0xB8);
            SetBrushIfMissing(app.Resources, "TextMuted", 0x64, 0x74, 0x8B);
            SetBrushIfMissing(app.Resources, "RowHover", 0x1F, 0x2D, 0x47);
            SetBrushIfMissing(app.Resources, "NavActiveBg", 0x1B, 0x2A, 0x44);
            SetBrushIfMissing(app.Resources, "AccentBlue", 0x3B, 0x82, 0xF6);
            SetBrushIfMissing(app.Resources, "AccentEmerald", 0x10, 0xB9, 0x81);
            SetBrushIfMissing(app.Resources, "AccentAmber", 0xF5, 0x9E, 0x0B);
            SetBrushIfMissing(app.Resources, "AccentCrimson", 0xEF, 0x44, 0x44);

            _loaded = true;
        }
    }

    private static void SetBrushIfMissing(ResourceDictionary dict, string key, byte r, byte g, byte b)
    {
        if (dict.Contains(key))
        {
            return;
        }

        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        dict[key] = brush;
    }
}