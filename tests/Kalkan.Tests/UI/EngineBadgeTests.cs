using Kalkan.UI.ViewModels;

namespace Kalkan.Tests.UI;

/// <summary>Motor rozeti durum eşleme testleri.</summary>
public sealed class EngineBadgeTests
{
    [Theory]
    [InlineData("Hash (12.345 imza)")]
    [InlineData("Sezgisel (PE)")]
    [InlineData("YARA (42 kural)")]
    [InlineData("ClamAV (ClamAV 1.5.5/27000)")]
    public void Healthy_engine_descriptions_are_not_marked_pending(string description)
    {
        EngineBadge badge = EngineBadge.FromDescription(description);

        badge.Text.ShouldBe(description);
        badge.IsPending.ShouldBeFalse();
        badge.ToolTip.ShouldContain("Etkin");
    }

    [Fact]
    public void Pending_clamav_description_is_marked_pending_with_reconnect_tooltip()
    {
        EngineBadge badge = EngineBadge.FromDescription("ClamAV (bağlantı bekleniyor)");

        badge.Text.ShouldBe("ClamAV (bağlantı bekleniyor)");
        badge.IsPending.ShouldBeTrue();
        badge.ToolTip.ShouldContain("yeniden bağlanıyor");
    }
}