using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace Kalkan.Updater.AbuseCh;

/// <summary>
/// abuse.ch Auth-Key'ini saklar. Önce <c>KALKAN_ABUSECH_AUTH_KEY</c> ortam değişkenine, sonra DPAPI ile
/// şifrelenmiş dosyaya bakar.
/// </summary>
/// <remarks>
/// Anahtar ücretsizdir ve kullanıcı tarafından https://auth.abuse.ch adresinden alınır. Dosya Windows DPAPI
/// (CurrentUser) ile şifrelenir: yalnızca aynı Windows kullanıcısı çözebilir. Anahtar günlüğe ve hata
/// mesajlarına yazılmaz. 5. Aşamada servis kendi deposunu kullanacak.
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class AbuseChKeyStore
{
    /// <summary>Anahtarı veren ortam değişkeni.</summary>
    public const string EnvironmentVariable = "KALKAN_ABUSECH_AUTH_KEY";

    private static readonly byte[] s_entropy = "Kalkan.AbuseCh.AuthKey.v1"u8.ToArray();
    private readonly string _filePath;
    private readonly Func<string, string?> _getEnvironment;

    /// <summary>Bir depo oluşturur.</summary>
    /// <param name="filePath">Şifreli anahtar dosyası.</param>
    /// <param name="getEnvironment">Ortam değişkeni okuyucu (testler için).</param>
    public AbuseChKeyStore(string filePath, Func<string, string?>? getEnvironment = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        _filePath = Path.GetFullPath(filePath);
        _getEnvironment = getEnvironment ?? Environment.GetEnvironmentVariable;
    }

    /// <summary>Anahtar biçimini doğrular: 20-128 karakter, yalnızca harf, rakam, tire ve alt çizgi.</summary>
    /// <remarks>Anahtar URL yoluna girdiği için bu kısıt yol enjeksiyonunu da önler.</remarks>
    public static bool IsValidFormat(string? key)
        => AbuseChKeyFormat.IsValid(key);

    /// <summary>Anahtarın kaynağı ("ortam değişkeni", "kayıtlı" veya <c>null</c>).</summary>
    public string? Describe()
        => IsValidFormat(_getEnvironment(EnvironmentVariable)?.Trim()) ? "ortam değişkeni" : File.Exists(_filePath) ? "kayıtlı (DPAPI)" : null;

    /// <summary>Anahtarı döndürür; yoksa <c>null</c>.</summary>
    public string? Get()
    {
        string? fromEnvironment = _getEnvironment(EnvironmentVariable)?.Trim();
        if (IsValidFormat(fromEnvironment))
        {
            return fromEnvironment;
        }

        if (!File.Exists(_filePath))
        {
            return null;
        }

        try
        {
            byte[] plain = ProtectedData.Unprotect(File.ReadAllBytes(_filePath), s_entropy, DataProtectionScope.CurrentUser);
            string key = Encoding.UTF8.GetString(plain);
            CryptographicOperations.ZeroMemory(plain);
            return IsValidFormat(key) ? key : null;
        }
        catch (CryptographicException)
        {
            // Başka bir kullanıcıya/makineye ait dosya: yok sayılır.
            return null;
        }
    }

    /// <summary>Anahtarı şifreleyip kaydeder.</summary>
    /// <exception cref="ArgumentException">Biçim geçersizse.</exception>
    public void Set(string key)
    {
        key = key?.Trim() ?? string.Empty;
        if (!IsValidFormat(key))
        {
            throw new ArgumentException("Auth-Key biçimi geçersiz (20-128 karakter; harf, rakam, '-' veya '_').");
        }

        Directory.CreateDirectory(Path.GetDirectoryName(_filePath)!);
        byte[] plain = Encoding.UTF8.GetBytes(key);
        byte[] protectedBytes = ProtectedData.Protect(plain, s_entropy, DataProtectionScope.CurrentUser);
        CryptographicOperations.ZeroMemory(plain);
        File.WriteAllBytes(_filePath, protectedBytes);
    }

    /// <summary>Kayıtlı anahtarı siler.</summary>
    public bool Remove()
    {
        if (!File.Exists(_filePath))
        {
            return false;
        }

        File.Delete(_filePath);
        return true;
    }
}
