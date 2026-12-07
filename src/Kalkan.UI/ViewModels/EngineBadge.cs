namespace Kalkan.UI.ViewModels;

/// <summary>Ana ekranda canlı sağlık rengiyle gösterilen tek bir tarama motoru rozeti.</summary>
/// <param name="Text">Servis tarafından bildirilen motor açıklaması.</param>
/// <param name="IsPending">Motor geçici olarak bağlantı/hazırlık bekliyorsa <c>true</c>.</param>
/// <param name="ToolTip">Rozetin üzerine gelindiğinde gösterilen durum açıklaması.</param>
public sealed record EngineBadge(string Text, bool IsPending, string ToolTip)
{
    /// <summary>Motor açıklamasından durum bilgisini çıkararak rozet oluşturur.</summary>
    public static EngineBadge FromDescription(string description)
    {
        ArgumentNullException.ThrowIfNull(description);
        bool pending = description.Contains("bağlantı bekleniyor", StringComparison.OrdinalIgnoreCase);
        string toolTip = pending
            ? "ClamAV (clamd) bağlantısı bekleniyor; diğer motorlar korumaya devam ediyor ve servis arka planda otomatik yeniden bağlanıyor."
            : $"{description} — Etkin ve sağlıklı.";
        return new EngineBadge(description, pending, toolTip);
    }
}