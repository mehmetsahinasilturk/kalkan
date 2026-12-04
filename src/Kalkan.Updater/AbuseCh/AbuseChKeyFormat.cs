namespace Kalkan.Updater.AbuseCh;

/// <summary>abuse.ch Auth-Key biçim kuralı (platformdan bağımsız).</summary>
public static class AbuseChKeyFormat
{
    /// <summary>20-128 karakter; yalnızca harf, rakam, tire ve alt çizgi.</summary>
    /// <remarks>Anahtar URL yoluna girdiği için bu kısıt yol enjeksiyonunu da önler.</remarks>
    public static bool IsValid(string? key)
        => key is { Length: >= 20 and <= 128 } && key.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}
