using Kalkan.Core.Detection;
using Kalkan.Core.Scanning;
using Kalkan.Core.Trust;

namespace Kalkan.Runtime;

/// <summary>
/// Hangi bulguların karantinaya alınabileceğine karar verir (CLI ve servis aynı kuralı kullanır).
/// Yalnızca kesin <c>Malicious</c> kararı taşınır; şüpheli ve Microsoft imzalı dosyalar yalnızca raporlanır.
/// </summary>
internal static class QuarantinePolicy
{
    /// <summary>Dosya karantinaya alınmayacaksa nedeni; alınabilirse <c>null</c>.</summary>
    public static string? SkipReason(FileScanResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result.Verdict != Verdict.Malicious)
        {
            return "şüpheli; otomatik taşınmaz";
        }

        return result.Trust?.Level == TrustLevel.MicrosoftSigned ? "Microsoft imzalı; otomatik taşınmaz" : null;
    }
}
