namespace Kalkan.Cli.Infrastructure;

/// <summary>
/// Komut satırı çıkış kodları. Betiklerde ve zamanlanmış görevlerde sonucu anlamak için sabittir.
/// </summary>
internal static class ExitCodes
{
    /// <summary>Tarama tamamlandı, tehdit yok.</summary>
    public const int Clean = 0;

    /// <summary>En az bir tehdit (zararlı veya şüpheli) bulundu.</summary>
    public const int ThreatsFound = 1;

    /// <summary>Geçersiz argüman veya tarama yapılamadı.</summary>
    public const int Error = 2;

    /// <summary>Tarama kullanıcı tarafından iptal edildi (Ctrl+C) ve tehdit bulunmadı.</summary>
    public const int Cancelled = 3;
}
