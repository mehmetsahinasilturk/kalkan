using System.Net;
using System.Net.Sockets;

namespace Kalkan.Engines.ClamAV;

/// <summary>clamd bağlantı ayarları.</summary>
/// <remarks>
/// <b>Gizlilik kuralı:</b> INSTREAM komutu dosya içeriğini sokete gönderir. Bu yüzden yalnızca yerel
/// bilgisayardaki (loopback) bir clamd'ye bağlanılır; uzak adres verilirse ayar reddedilir. Kullanıcı
/// dosyaları hiçbir koşulda ağ üzerinden başka bir makineye gönderilmez.
/// </remarks>
public sealed record ClamdOptions
{
    /// <summary>clamd'nin varsayılan TCP portu.</summary>
    public const int DefaultPort = 3310;

    /// <summary>Varsayılan adres.</summary>
    public static readonly IPAddress DefaultAddress = IPAddress.Loopback;

    /// <summary>clamd adresi (yalnızca loopback).</summary>
    public IPAddress Address { get; init; } = DefaultAddress;

    /// <summary>clamd TCP portu.</summary>
    public int Port { get; init; } = DefaultPort;

    /// <summary>Bağlantı kurma zaman aşımı.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>Tek bir komutun (ör. bir dosyanın taranması) toplam zaman aşımı.</summary>
    public TimeSpan CommandTimeout { get; init; } = TimeSpan.FromSeconds(55);

    /// <summary>INSTREAM parça boyutu.</summary>
    public int ChunkSize { get; init; } = 64 * 1024;

    /// <summary>
    /// Gönderilecek en büyük içerik. clamd'nin <c>StreamMaxLength</c> ayarını aşmamalıdır (clamd varsayılanı 100 MB).
    /// Daha büyük dosyalar ClamAV ile taranmaz ve raporda "kapsam dışı" görünür.
    /// </summary>
    public long MaxStreamBytes { get; init; } = 100L * 1024 * 1024;

    /// <summary>"127.0.0.1:3310", "localhost:3310", "[::1]:3310" veya yalnızca port biçimindeki metni ayrıştırır.</summary>
    /// <exception cref="ArgumentException">Biçim hatalıysa veya adres loopback değilse.</exception>
    public static ClamdOptions Parse(string endpoint)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        string text = endpoint.Trim();

        if (int.TryParse(text, out int onlyPort))
        {
            return new ClamdOptions { Port = ValidatePort(onlyPort) }.Validate();
        }

        string hostPart = text;
        int port = DefaultPort;
        int separator = text.LastIndexOf(':');
        bool bracketedIpv6 = text.StartsWith('[');
        if (separator > 0 && (bracketedIpv6 ? text[separator - 1] == ']' : text.IndexOf(':') == separator))
        {
            hostPart = text[..separator];
            if (!int.TryParse(text[(separator + 1)..], out port))
            {
                throw new ArgumentException($"Geçersiz clamd portu: {endpoint}", nameof(endpoint));
            }
        }

        hostPart = hostPart.Trim('[', ']');
        IPAddress address = string.Equals(hostPart, "localhost", StringComparison.OrdinalIgnoreCase)
            ? IPAddress.Loopback
            : IPAddress.TryParse(hostPart, out IPAddress? parsed)
                ? parsed
                : throw new ArgumentException($"clamd adresi bir IP veya 'localhost' olmalı: {endpoint}", nameof(endpoint));

        return new ClamdOptions { Address = address, Port = ValidatePort(port) }.Validate();
    }

    /// <summary>Ayarları doğrular.</summary>
    /// <exception cref="ArgumentException">Adres loopback değilse veya değerler geçersizse.</exception>
    public ClamdOptions Validate()
    {
        if (!IPAddress.IsLoopback(Address))
        {
            throw new ArgumentException(
                $"Gizlilik kuralı: dosya içeriği yalnızca bu bilgisayardaki clamd'ye gönderilebilir (127.0.0.1 / ::1). Verilen: {Address}");
        }

        ValidatePort(Port);
        if (ChunkSize is < 1024 or > 16 * 1024 * 1024)
        {
            throw new ArgumentException("ChunkSize 1 KB ile 16 MB arasında olmalı.");
        }

        if (MaxStreamBytes <= 0 || ConnectTimeout <= TimeSpan.Zero || CommandTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentException("Zaman aşımları ve MaxStreamBytes pozitif olmalı.");
        }

        return this;
    }

    /// <summary>Uç nokta (bağlantı için).</summary>
    internal IPEndPoint EndPoint => new(Address, Port);

    /// <summary>Uygun adres ailesi.</summary>
    internal AddressFamily AddressFamily => Address.AddressFamily;

    /// <inheritdoc/>
    public override string ToString() => EndPoint.ToString();

    private static int ValidatePort(int port)
        => port is >= 1 and <= 65535 ? port : throw new ArgumentException($"Geçersiz port: {port}");
}
