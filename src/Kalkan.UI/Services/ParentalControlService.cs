using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kalkan.Runtime;

namespace Kalkan.UI.Services;

/// <summary>Ebeveyn denetimi yapılandırması (PIN özeti tuzlu PBKDF2 ile saklanır).</summary>
internal sealed class ParentalControlConfig
{
    public bool Enabled { get; set; }

    public string? PinHashBase64 { get; set; }

    public string? PinSaltBase64 { get; set; }

    public bool BlockAdultSites { get; set; } = true;

    public bool BlockGamblingSites { get; set; } = true;

    public bool BlockSocialOrGaming { get; set; }

    public int DailyLimitHours { get; set; } = 4;

    public string AllowedStartTime { get; set; } = "08:00";

    public string AllowedEndTime { get; set; } = "21:30";

    public List<string> BlockedDomains { get; set; } = [];

    public List<string> AllowedDomains { get; set; } = [];
}

/// <summary>Bir alan adının ebeveyn denetimi erişim kararı.</summary>
internal sealed record DomainAccessDecision(bool IsBlocked, string Reason);

/// <summary>Saat penceresi ve günlük kullanım limiti değerlendirmesi.</summary>
internal sealed record ScheduleAccessDecision(bool IsWithinAllowedWindow, string StatusText, string Reason);

/// <summary>Ebeveyn denetimi servis soyutlaması.</summary>
internal interface IParentalControlService
{
    bool HasPin { get; }

    ParentalControlConfig LoadConfig();

    void SaveConfig(ParentalControlConfig config);

    void SetPin(string pin);

    bool VerifyPin(string pin);

    DomainAccessDecision CheckDomain(string domainOrUrl);

    ScheduleAccessDecision EvaluateSchedule(TimeOnly currentTime, double usedHoursToday);
}

/// <summary>
/// PIN korumalı ebeveyn denetimi: kategori ve özel alan adı engelleme ile
/// günlük kullanım süresi / saat penceresi denetleyicisi.
/// </summary>
internal sealed class LocalParentalControlService : IParentalControlService
{
    private const int Pbkdf2Iterations = 250_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private static readonly string[] AdultKeywords =
    [
        "xxx", "porn", "nsfw", "xvideos", "pornhub", "xnxx", "redtube", "onlyfans",
    ];

    private static readonly string[] GamblingKeywords =
    [
        "bet365", "casino", "poker", "slot", "bahis", "iddaa", "rulet", "jackpot",
    ];

    private static readonly string[] SocialGamingKeywords =
    [
        "tiktok", "roblox", "twitch", "discord", "steam",
    ];

    private readonly string _configPath;
    private readonly Lock _gate = new();
    private ParentalControlConfig _config;

    public LocalParentalControlService(AppPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _configPath = Path.Combine(paths.Root, "parental-control.json");
        _config = ReadFromDisk();
    }

    public bool HasPin
    {
        get
        {
            lock (_gate)
            {
                return !string.IsNullOrWhiteSpace(_config.PinHashBase64)
                    && !string.IsNullOrWhiteSpace(_config.PinSaltBase64);
            }
        }
    }

    public ParentalControlConfig LoadConfig()
    {
        lock (_gate)
        {
            return CloneConfig(_config);
        }
    }

    public void SaveConfig(ParentalControlConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        lock (_gate)
        {
            ParentalControlConfig copy = CloneConfig(config);
            copy.DailyLimitHours = Math.Clamp(copy.DailyLimitHours, 1, 24);
            copy.AllowedStartTime = NormalizeTimeOrDefault(copy.AllowedStartTime, "08:00");
            copy.AllowedEndTime = NormalizeTimeOrDefault(copy.AllowedEndTime, "21:30");
            copy.BlockedDomains = NormalizeDomainList(copy.BlockedDomains);
            copy.AllowedDomains = NormalizeDomainList(copy.AllowedDomains);
            copy.PinHashBase64 = _config.PinHashBase64;
            copy.PinSaltBase64 = _config.PinSaltBase64;

            _config = copy;
            WriteToDisk(_config);
        }
    }

    public void SetPin(string pin)
    {
        string clean = pin?.Trim() ?? string.Empty;
        if (clean.Length < 4 || clean.Length > 16 || !clean.All(char.IsAsciiDigit))
        {
            throw new ArgumentException("PIN kodu 4 ile 16 hane arasında yalnızca rakamlardan oluşmalıdır.", nameof(pin));
        }

        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] hash = DerivePinHash(clean, salt);
        lock (_gate)
        {
            _config.PinSaltBase64 = Convert.ToBase64String(salt);
            _config.PinHashBase64 = Convert.ToBase64String(hash);
            WriteToDisk(_config);
        }
    }

    public bool VerifyPin(string pin)
    {
        string clean = pin?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(clean))
        {
            return false;
        }

        string? hashB64;
        string? saltB64;
        lock (_gate)
        {
            hashB64 = _config.PinHashBase64;
            saltB64 = _config.PinSaltBase64;
        }

        if (string.IsNullOrWhiteSpace(hashB64) || string.IsNullOrWhiteSpace(saltB64))
        {
            return false;
        }

        try
        {
            byte[] salt = Convert.FromBase64String(saltB64);
            byte[] expected = Convert.FromBase64String(hashB64);
            byte[] actual = DerivePinHash(clean, salt);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public DomainAccessDecision CheckDomain(string domainOrUrl)
    {
        string host = ExtractHost(domainOrUrl);
        if (string.IsNullOrWhiteSpace(host))
        {
            return new DomainAccessDecision(false, "Geçerli bir alan adı veya URL girin.");
        }

        ParentalControlConfig cfg = LoadConfig();
        if (!cfg.Enabled)
        {
            return new DomainAccessDecision(false, "Ebeveyn denetimi kapalı; erişim serbest.");
        }

        if (cfg.AllowedDomains.Any(d => IsDomainMatch(host, d)))
        {
            return new DomainAccessDecision(false, $"İzinli listede (beyaz liste): {host}");
        }

        if (cfg.BlockedDomains.Any(d => IsDomainMatch(host, d)))
        {
            return new DomainAccessDecision(true, $"Özel engelli listede: {host}");
        }

        if (cfg.BlockAdultSites && AdultKeywords.Any(k => host.Contains(k, StringComparison.OrdinalIgnoreCase)))
        {
            return new DomainAccessDecision(true, $"Yetişkin içerik kategorisi engelledi: {host}");
        }

        if (cfg.BlockGamblingSites && GamblingKeywords.Any(k => host.Contains(k, StringComparison.OrdinalIgnoreCase)))
        {
            return new DomainAccessDecision(true, $"Bahis / şans oyunları kategorisi engelledi: {host}");
        }

        if (cfg.BlockSocialOrGaming && SocialGamingKeywords.Any(k => host.Contains(k, StringComparison.OrdinalIgnoreCase)))
        {
            return new DomainAccessDecision(true, $"Sosyal / oyun kategorisi engelledi: {host}");
        }

        return new DomainAccessDecision(false, $"Erişime izin verildi: {host}");
    }

    public ScheduleAccessDecision EvaluateSchedule(TimeOnly currentTime, double usedHoursToday)
    {
        ParentalControlConfig cfg = LoadConfig();
        if (!cfg.Enabled)
        {
            return new ScheduleAccessDecision(true, "SERBEST", "Ebeveyn denetimi kapalı.");
        }

        if (usedHoursToday >= cfg.DailyLimitHours)
        {
            return new ScheduleAccessDecision(
                false,
                "SÜRE DOLDU",
                string.Create(CultureInfo.GetCultureInfo("tr-TR"), $"Günlük kullanım sınırı ({cfg.DailyLimitHours} saat) doldu."));
        }

        TimeOnly start = TimeOnly.ParseExact(NormalizeTimeOrDefault(cfg.AllowedStartTime, "08:00"), "HH:mm", CultureInfo.InvariantCulture);
        TimeOnly end = TimeOnly.ParseExact(NormalizeTimeOrDefault(cfg.AllowedEndTime, "21:30"), "HH:mm", CultureInfo.InvariantCulture);

        bool inWindow = start <= end
            ? currentTime >= start && currentTime <= end
            : currentTime >= start || currentTime <= end;

        if (!inWindow)
        {
            return new ScheduleAccessDecision(
                false,
                "SAAT DIŞI",
                $"İzin verilen saat aralığı {start:HH:mm} - {end:HH:mm} arasındadır.");
        }

        return new ScheduleAccessDecision(
            true,
            "UYGUN",
            string.Create(CultureInfo.GetCultureInfo("tr-TR"), $"İzinli saat aralığında ({start:HH:mm}-{end:HH:mm}), kalan süre: {Math.Max(0, cfg.DailyLimitHours - usedHoursToday):F1} sa."));
    }

    internal static string ExtractHost(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        string trimmed = input.Trim();
        if (!trimmed.Contains("://", StringComparison.Ordinal))
        {
            trimmed = "https://" + trimmed;
        }

        if (Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host.Trim('.').ToLowerInvariant();
        }

        return trimmed.Split('/', 2)[0].Trim('.').ToLowerInvariant();
    }

    internal static bool IsDomainMatch(string host, string rule)
    {
        string cleanRule = rule.Trim().Trim('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(cleanRule))
        {
            return false;
        }

        return string.Equals(host, cleanRule, StringComparison.OrdinalIgnoreCase)
            || host.EndsWith("." + cleanRule, StringComparison.OrdinalIgnoreCase);
    }

    private static byte[] DerivePinHash(string pin, byte[] salt)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(pin);
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(bytes, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, HashBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static string NormalizeTimeOrDefault(string? value, string fallback)
        => !string.IsNullOrWhiteSpace(value)
           && TimeOnly.TryParseExact(value.Trim(), ["HH:mm", "H:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out TimeOnly parsed)
            ? parsed.ToString("HH:mm", CultureInfo.InvariantCulture)
            : fallback;

    private static List<string> NormalizeDomainList(IEnumerable<string>? items)
    {
        if (items is null)
        {
            return [];
        }

        return [.. items
            .Select(ExtractHost)
            .Where(h => !string.IsNullOrWhiteSpace(h))
            .Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    private static ParentalControlConfig CloneConfig(ParentalControlConfig src) => new()
    {
        Enabled = src.Enabled,
        PinHashBase64 = src.PinHashBase64,
        PinSaltBase64 = src.PinSaltBase64,
        BlockAdultSites = src.BlockAdultSites,
        BlockGamblingSites = src.BlockGamblingSites,
        BlockSocialOrGaming = src.BlockSocialOrGaming,
        DailyLimitHours = src.DailyLimitHours,
        AllowedStartTime = src.AllowedStartTime,
        AllowedEndTime = src.AllowedEndTime,
        BlockedDomains = [.. src.BlockedDomains],
        AllowedDomains = [.. src.AllowedDomains],
    };

    private ParentalControlConfig ReadFromDisk()
    {
        if (!File.Exists(_configPath))
        {
            return new ParentalControlConfig();
        }

        try
        {
            return JsonSerializer.Deserialize<ParentalControlConfig>(File.ReadAllText(_configPath), JsonOptions)
                ?? new ParentalControlConfig();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new ParentalControlConfig();
        }
    }

    private void WriteToDisk(ParentalControlConfig cfg)
    {
        string? dir = Path.GetDirectoryName(_configPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string temp = _configPath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(cfg, JsonOptions));
        File.Move(temp, _configPath, overwrite: true);
    }
}