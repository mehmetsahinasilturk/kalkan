using System.Globalization;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kalkan.Runtime;

namespace Kalkan.UI.Services;

/// <summary>Şifreli kasadaki tek bir parola kaydı.</summary>
internal sealed record PasswordEntryItem(
    string Id,
    string Title,
    string Username,
    string Password,
    string Website,
    string Notes,
    DateTimeOffset UpdatedAt,
    int? BreachCount = null)
{
    public string UpdatedAtText => UpdatedAt.ToLocalTime().ToString("dd.MM.yyyy HH:mm", CultureInfo.GetCultureInfo("tr-TR"));

    public string BreachStatusText => BreachCount switch
    {
        null => "Denetlenmedi",
        0 => "Temiz (0 sızıntı)",
        > 0 => string.Create(CultureInfo.GetCultureInfo("tr-TR"), $"RİSKLİ ({BreachCount:N0} sızıntı)"),
        _ => "Denetlenmedi",
    };
}

/// <summary>HaveIBeenPwned k-Anonymity sızıntı denetimi sonucu.</summary>
internal sealed record BreachCheckResult(bool IsPwned, int Count, string Summary);

/// <summary>Yerel şifreli parola kasası ve ücretsiz Dark Web sızıntı denetimi soyutlaması.</summary>
internal interface IPasswordVaultService : IDisposable
{
    bool VaultExists { get; }

    bool IsUnlocked { get; }

    void CreateVault(string masterPassword);

    bool Unlock(string masterPassword);

    void Lock();

    IReadOnlyList<PasswordEntryItem> GetEntries();

    PasswordEntryItem SaveEntry(PasswordEntryItem entry);

    void DeleteEntry(string id);

    string GenerateStrongPassword(int length = 20);

    Task<BreachCheckResult> CheckPasswordBreachAsync(string password, CancellationToken cancellationToken);
}

/// <summary>
/// AES-256-GCM + PBKDF2-SHA256 (600.000 tur) tabanlı yerel parola kasası ve
/// HaveIBeenPwned <c>k-Anonymity</c> ücretsiz sızıntı denetleyicisi.
/// </summary>
internal sealed class LocalPasswordVaultService : IPasswordVaultService
{
    private const int VaultFormatVersion = 1;
    private const int Pbkdf2Iterations = 600_000;
    private const int SaltBytes = 16;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const int KeyBytes = 32;
    private const int MinMasterPasswordLength = 8;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };
    private static readonly byte[] MagicHeader = "KALKANV1"u8.ToArray();

    private readonly string _vaultPath;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private byte[]? _key;
    private byte[]? _salt;
    private List<PasswordEntryItem> _entries = [];

    public LocalPasswordVaultService(AppPaths paths, HttpMessageHandler? httpHandler = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _vaultPath = Path.Combine(paths.Root, "vault", "passwords.kalkan");
        _http = httpHandler is null ? new HttpClient() : new HttpClient(httpHandler, disposeHandler: false);
        _ownsHttp = true;
        _http.Timeout = TimeSpan.FromSeconds(15);
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("Kalkan-Security/0.4");
        _http.DefaultRequestHeaders.TryAddWithoutValidation("Add-Padding", "true");
    }

    public bool VaultExists => File.Exists(_vaultPath);

    public bool IsUnlocked => _key is not null;

    public void CreateVault(string masterPassword)
    {
        ValidateMasterPassword(masterPassword);
        if (VaultExists)
        {
            throw new InvalidOperationException("Parola kasası zaten mevcut. Mevcut ana parolanızla açın.");
        }

        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] key = DeriveKey(masterPassword, salt);
        ClearSession();
        _salt = salt;
        _key = key;
        _entries = [];
        PersistLocked();
    }

    public bool Unlock(string masterPassword)
    {
        if (string.IsNullOrEmpty(masterPassword) || !VaultExists)
        {
            return false;
        }

        byte[] raw = File.ReadAllBytes(_vaultPath);
        int headerLen = MagicHeader.Length + 1 + SaltBytes + NonceBytes + TagBytes;
        if (raw.Length < headerLen || !raw.AsSpan(0, MagicHeader.Length).SequenceEqual(MagicHeader))
        {
            throw new InvalidDataException("Parola kasası dosya biçimi geçersiz veya bozuk.");
        }

        int offset = MagicHeader.Length;
        byte version = raw[offset++];
        if (version != VaultFormatVersion)
        {
            throw new InvalidDataException($"Desteklenmeyen kasa sürümü: {version}");
        }

        byte[] salt = raw.AsSpan(offset, SaltBytes).ToArray();
        offset += SaltBytes;
        byte[] nonce = raw.AsSpan(offset, NonceBytes).ToArray();
        offset += NonceBytes;
        byte[] tag = raw.AsSpan(offset, TagBytes).ToArray();
        offset += TagBytes;
        byte[] ciphertext = raw.AsSpan(offset).ToArray();

        byte[] key = DeriveKey(masterPassword, salt);
        byte[] plaintext = new byte[ciphertext.Length];
        try
        {
            using var aes = new AesGcm(key, TagBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext);
            List<PasswordEntryItem> loaded = JsonSerializer.Deserialize<List<PasswordEntryItem>>(plaintext, JsonOptions) ?? [];

            ClearSession();
            _salt = salt;
            _key = key;
            _entries = loaded;
            return true;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(key);
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public void Lock() => ClearSession();

    public IReadOnlyList<PasswordEntryItem> GetEntries()
    {
        EnsureUnlocked();
        return [.. _entries.OrderBy(e => e.Title, StringComparer.OrdinalIgnoreCase)];
    }

    public PasswordEntryItem SaveEntry(PasswordEntryItem entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        EnsureUnlocked();
        if (string.IsNullOrWhiteSpace(entry.Title))
        {
            throw new ArgumentException("Kayıt başlığı boş olamaz.", nameof(entry));
        }

        if (string.IsNullOrEmpty(entry.Password))
        {
            throw new ArgumentException("Parola alanı boş olamaz.", nameof(entry));
        }

        string id = string.IsNullOrWhiteSpace(entry.Id) ? Guid.NewGuid().ToString("N")[..12] : entry.Id.Trim();
        PasswordEntryItem normalized = entry with
        {
            Id = id,
            Title = entry.Title.Trim(),
            Username = entry.Username?.Trim() ?? string.Empty,
            Website = entry.Website?.Trim() ?? string.Empty,
            Notes = entry.Notes?.Trim() ?? string.Empty,
            UpdatedAt = DateTimeOffset.UtcNow,
        };

        int existingIndex = _entries.FindIndex(e => string.Equals(e.Id, id, StringComparison.OrdinalIgnoreCase));
        if (existingIndex >= 0)
        {
            _entries[existingIndex] = normalized;
        }
        else
        {
            _entries.Add(normalized);
        }

        PersistLocked();
        return normalized;
    }

    public void DeleteEntry(string id)
    {
        EnsureUnlocked();
        if (string.IsNullOrWhiteSpace(id))
        {
            return;
        }

        int removed = _entries.RemoveAll(e => string.Equals(e.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
        if (removed > 0)
        {
            PersistLocked();
        }
    }

    public string GenerateStrongPassword(int length = 20)
    {
        const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        const string lower = "abcdefghijkmnopqrstuvwxyz";
        const string digits = "23456789";
        const string symbols = "!@#$%^&*()-_=+[]?";
        const string all = upper + lower + digits + symbols;

        int targetLen = Math.Clamp(length, 12, 64);
        char[] chars = new char[targetLen];
        chars[0] = upper[RandomNumberGenerator.GetInt32(upper.Length)];
        chars[1] = lower[RandomNumberGenerator.GetInt32(lower.Length)];
        chars[2] = digits[RandomNumberGenerator.GetInt32(digits.Length)];
        chars[3] = symbols[RandomNumberGenerator.GetInt32(symbols.Length)];

        for (int i = 4; i < targetLen; i++)
        {
            chars[i] = all[RandomNumberGenerator.GetInt32(all.Length)];
        }

        // Fisher-Yates karıştırma (kriptografik rastgele)
        for (int i = targetLen - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }

    public async Task<BreachCheckResult> CheckPasswordBreachAsync(string password, CancellationToken cancellationToken)
    {
        if (string.IsNullOrEmpty(password))
        {
            throw new ArgumentException("Denetlenecek parola boş olamaz.", nameof(password));
        }

        // HaveIBeenPwned k-Anonymity: yalnızca SHA-1 özetinin ilk 5 karakteri gönderilir; parola asla dışarı çıkmaz.
#pragma warning disable CA5350
        byte[] sha1Bytes = SHA1.HashData(Encoding.UTF8.GetBytes(password));
#pragma warning restore CA5350
        string fullHash = Convert.ToHexString(sha1Bytes);
        string prefix = fullHash[..5];
        string suffix = fullHash[5..];

        var uri = new Uri($"https://api.pwnedpasswords.com/range/{prefix}");
        using HttpResponseMessage response = await _http.GetAsync(uri, cancellationToken);
        response.EnsureSuccessStatusCode();
        string body = await response.Content.ReadAsStringAsync(cancellationToken);

        int count = ParsePwnedCount(body, suffix);
        return count > 0
            ? new BreachCheckResult(
                true,
                count,
                string.Create(CultureInfo.GetCultureInfo("tr-TR"), $"DİKKAT: Bu parola bilinen veri sızıntılarında {count:N0} kez görülmüş! Hemen değiştirin."))
            : new BreachCheckResult(false, 0, "Temiz: Bu parola bilinen veri sızıntılarında (HIBP) bulunmadı.");
    }

    public void Dispose()
    {
        ClearSession();
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }

    internal static int ParsePwnedCount(string rangeResponse, string hashSuffix)
    {
        if (string.IsNullOrWhiteSpace(rangeResponse) || string.IsNullOrWhiteSpace(hashSuffix))
        {
            return 0;
        }

        foreach (string rawLine in rangeResponse.Split('\n'))
        {
            string line = rawLine.Trim();
            int sep = line.IndexOf(':', StringComparison.Ordinal);
            if (sep <= 0)
            {
                continue;
            }

            if (line.AsSpan(0, sep).Equals(hashSuffix.AsSpan(), StringComparison.OrdinalIgnoreCase)
                && int.TryParse(line.AsSpan(sep + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out int count))
            {
                return Math.Max(0, count);
            }
        }

        return 0;
    }

    private void PersistLocked()
    {
        EnsureUnlocked();
        string? dir = Path.GetDirectoryName(_vaultPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(_entries, JsonOptions);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[TagBytes];

        try
        {
            using var aes = new AesGcm(_key!, TagBytes);
            aes.Encrypt(nonce, plaintext, ciphertext, tag);

            int totalLen = MagicHeader.Length + 1 + SaltBytes + NonceBytes + TagBytes + ciphertext.Length;
            byte[] output = new byte[totalLen];
            int offset = 0;
            MagicHeader.CopyTo(output, offset);
            offset += MagicHeader.Length;
            output[offset++] = VaultFormatVersion;
            _salt!.CopyTo(output, offset);
            offset += SaltBytes;
            nonce.CopyTo(output, offset);
            offset += NonceBytes;
            tag.CopyTo(output, offset);
            offset += TagBytes;
            ciphertext.CopyTo(output, offset);

            string tempPath = _vaultPath + ".tmp";
            File.WriteAllBytes(tempPath, output);
            File.Move(tempPath, _vaultPath, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void EnsureUnlocked()
    {
        if (_key is null || _salt is null)
        {
            throw new InvalidOperationException("Parola kasası kilitli. Önce ana parolanızla kilidi açın.");
        }
    }

    private void ClearSession()
    {
        if (_key is not null)
        {
            CryptographicOperations.ZeroMemory(_key);
            _key = null;
        }

        _salt = null;
        _entries.Clear();
    }

    private static byte[] DeriveKey(string masterPassword, byte[] salt)
    {
        byte[] pwBytes = Encoding.UTF8.GetBytes(masterPassword);
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(pwBytes, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, KeyBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pwBytes);
        }
    }

    private static void ValidateMasterPassword(string masterPassword)
    {
        if (string.IsNullOrWhiteSpace(masterPassword) || masterPassword.Length < MinMasterPasswordLength)
        {
            throw new ArgumentException($"Ana parola en az {MinMasterPasswordLength} karakter olmalıdır.", nameof(masterPassword));
        }
    }
}