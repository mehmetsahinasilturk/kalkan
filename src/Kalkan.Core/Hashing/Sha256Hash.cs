using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;

namespace Kalkan.Core.Hashing;

/// <summary>
/// 32 baytlık SHA-256 özetini dört adet 64 bit tamsayı olarak tutan değer tipi.
/// </summary>
/// <remarks>
/// Neden string değil? Hash veritabanında milyonlarca kayıt tutulacak. Hex string kayıt başına
/// ~150 bayt yer kaplarken bu yapı 32 bayttır, eşitlik karşılaştırması da dört tamsayı karşılaştırmasıdır.
/// </remarks>
public readonly record struct Sha256Hash(ulong Part0, ulong Part1, ulong Part2, ulong Part3)
{
    /// <summary>SHA-256 özetinin bayt uzunluğu.</summary>
    public const int ByteLength = 32;

    /// <summary>Hex gösterimin karakter uzunluğu.</summary>
    public const int HexLength = ByteLength * 2;

    /// <summary>Ham 32 bayttan bir özet oluşturur.</summary>
    /// <exception cref="ArgumentException">Girdi 32 bayt değilse.</exception>
    public static Sha256Hash FromBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != ByteLength)
        {
            throw new ArgumentException($"SHA-256 özeti {ByteLength} bayt olmalıdır, {bytes.Length} bayt verildi.", nameof(bytes));
        }

        return new Sha256Hash(
            BinaryPrimitives.ReadUInt64BigEndian(bytes),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[16..]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[24..]));
    }

    /// <summary>64 karakterlik hex metni ayrıştırmayı dener. Baştaki/sondaki boşluklar yok sayılır, büyük/küçük harf duyarsızdır.</summary>
    public static bool TryParse([NotNullWhen(true)] string? text, out Sha256Hash hash)
        => TryParse(text.AsSpan(), out hash);

    /// <inheritdoc cref="TryParse(string?, out Sha256Hash)"/>
    public static bool TryParse(ReadOnlySpan<char> text, out Sha256Hash hash)
    {
        hash = default;
        text = text.Trim();
        if (text.Length != HexLength)
        {
            return false;
        }

        Span<byte> buffer = stackalloc byte[ByteLength];
        OperationStatus status = Convert.FromHexString(text, buffer, out _, out int written);
        if (status != OperationStatus.Done || written != ByteLength)
        {
            return false;
        }

        hash = FromBytes(buffer);
        return true;
    }

    /// <summary>Hex metni ayrıştırır.</summary>
    /// <exception cref="FormatException">Metin geçerli bir SHA-256 hex özeti değilse.</exception>
    public static Sha256Hash Parse(string text)
        => TryParse(text, out Sha256Hash hash)
            ? hash
            : throw new FormatException($"Geçersiz SHA-256 değeri: '{text}'.");

    /// <summary>Özeti verilen 32 baytlık alana yazar.</summary>
    public void WriteTo(Span<byte> destination)
    {
        if (destination.Length < ByteLength)
        {
            throw new ArgumentException("Hedef alan 32 bayttan küçük.", nameof(destination));
        }

        BinaryPrimitives.WriteUInt64BigEndian(destination, Part0);
        BinaryPrimitives.WriteUInt64BigEndian(destination[8..], Part1);
        BinaryPrimitives.WriteUInt64BigEndian(destination[16..], Part2);
        BinaryPrimitives.WriteUInt64BigEndian(destination[24..], Part3);
    }

    /// <summary>Özeti yeni bir bayt dizisi olarak döndürür.</summary>
    public byte[] ToByteArray()
    {
        byte[] bytes = new byte[ByteLength];
        WriteTo(bytes);
        return bytes;
    }

    /// <summary>Küçük harfli 64 karakterlik hex gösterim (VirusTotal/MalwareBazaar ile aynı biçim).</summary>
    public override string ToString()
    {
        Span<byte> bytes = stackalloc byte[ByteLength];
        WriteTo(bytes);
        return Convert.ToHexStringLower(bytes);
    }
}
