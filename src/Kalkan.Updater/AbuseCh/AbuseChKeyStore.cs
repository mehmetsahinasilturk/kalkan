using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace Kalkan.Updater.AbuseCh;

/// <summary>
/// abuse.ch Auth-Key'ini saklar. Önce <c>KALKAN_ABUSECH_AUTH_KEY</c> ortam değişkenine, sonra DPAPI ile
/// şifrelenmiş dosyaya bakar.
/// </summary>
/// <remarks>
/// Anahtar ücretsizdir ve kullanıcı tarafından https://auth.abuse.ch adresinden alınır. Kullanıcı deposunda
/// <see cref="DataProtectionScope.CurrentUser"/>, ACL ile korunan servis deposunda (<c>%ProgramData%\Kalkan</c>)
/// <see cref="DataProtectionScope.LocalMachine"/> kullanılır. Anahtar günlüğe ve hata mesajlarına yazılmaz.
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class AbuseChKeyStore
{
    /// <summary>Anahtarı veren ortam değişkeni.</summary>
    public const string EnvironmentVariable = "KALKAN_ABUSECH_AUTH_KEY";

    private static readonly byte[] s_entropy = "Kalkan.AbuseCh.AuthKey.v1"u8.ToArray();
    private readonly string _filePath;
    private readonly Func<string, string?> _getEnvironment;
    private readonly DataProtectionScope _scope;

    /// <summary>Bir depo oluşturur.</summary>
    /// <param name="filePath">Şifreli anahtar dosyası.</param>
    /// <param name="getEnvironment">Ortam değişkeni okuyucu (testler için).</param>
    /// <param name="scope">DPAPI koruma kapsamı (varsayılan geçerli kullanıcı; servis için LocalMachine).</param>
    public AbuseChKeyStore(
        string filePath,
        Func<string, string?>? getEnvironment = null,
        DataProtectionScope scope = DataProtectionScope.CurrentUser)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        _filePath = Path.GetFullPath(filePath);
        _getEnvironment = getEnvironment ?? Environment.GetEnvironmentVariable;
        _scope = scope;
    }

    /// <summary>Anahtar biçimini doğrular: 20-128 karakter, yalnızca harf, rakam, tire ve alt çizgi.</summary>
    public static bool IsValidFormat(string? key)
        => AbuseChKeyFormat.IsValid(key);

    /// <summary>Anahtarın kaynağı ("ortam değişkeni", "kayıtlı (DPAPI)" veya <c>null</c>).</summary>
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

        byte[] encrypted = File.ReadAllBytes(_filePath);
        DataProtectionScope alternate = _scope == DataProtectionScope.CurrentUser
            ? DataProtectionScope.LocalMachine
            : DataProtectionScope.CurrentUser;
        return TryUnprotect(encrypted, _scope) ?? TryUnprotect(encrypted, alternate);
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
        byte[] protectedBytes = ProtectedData.Protect(plain, s_entropy, _scope);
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

    private static string? TryUnprotect(byte[] encrypted, DataProtectionScope scope)
    {
        try
        {
            byte[] plain = ProtectedData.Unprotect(encrypted, s_entropy, scope);
            string key = Encoding.UTF8.GetString(plain);
            CryptographicOperations.ZeroMemory(plain);
            return IsValidFormat(key) ? key : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}