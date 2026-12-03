using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Kalkan.Storage.Quarantine;

/// <summary>
/// AES-256-CTR akış şifrelemesi (NIST SP 800-38A). Şifreleme ve çözme aynı işlemdir.
/// </summary>
/// <remarks>
/// <para>
/// .NET'te hazır CTR kipi olmadığı için sayaç blokları AES-ECB ile şifrelenip anahtar akışı üretilir.
/// CTR seçildi çünkü dosya boyutundan bağımsız sabit bellekle akış halinde çalışır; AES-GCM tüm
/// içeriği bellekte ister.
/// </para>
/// <para>
/// Amaç gizlilik değil <b>etkisizleştirmedir</b>: karantinadaki dosya çalıştırılamaz, açılamaz ve diğer
/// antivirüsler (Defender) tarafından tekrar tekrar tespit edilmez. Bütünlük, geri yüklemede özgün SHA-256
/// ile doğrulanır. Anahtar her öğe için rastgele üretilir ve karantina dizininde saklanır.
/// </para>
/// </remarks>
internal sealed class AesCtrTransform : IDisposable
{
    /// <summary>Anahtar uzunluğu (AES-256).</summary>
    public const int KeySize = 32;

    /// <summary>Başlangıç sayacı uzunluğu.</summary>
    public const int IvSize = 16;

    private const int BlockSize = 16;
    private const int BlocksPerBatch = 256;

    private readonly Aes _aes;
    private readonly byte[] _counterBlocks = new byte[BlockSize * BlocksPerBatch];
    private readonly byte[] _keystream = new byte[BlockSize * BlocksPerBatch];
    private ulong _counterHigh;
    private ulong _counterLow;
    private int _keystreamOffset;

    /// <summary>Verilen anahtar ve başlangıç sayacıyla bir dönüşüm oluşturur.</summary>
    public AesCtrTransform(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException($"Anahtar {KeySize} bayt olmalı.", nameof(key));
        }

        if (iv.Length != IvSize)
        {
            throw new ArgumentException($"Başlangıç sayacı {IvSize} bayt olmalı.", nameof(iv));
        }

        _aes = Aes.Create();
        _aes.Key = key.ToArray();
        _counterHigh = BinaryPrimitives.ReadUInt64BigEndian(iv);
        _counterLow = BinaryPrimitives.ReadUInt64BigEndian(iv[8..]);
        _keystreamOffset = _keystream.Length; // İlk çağrıda anahtar akışı üretilir.
    }

    /// <summary>Veriyi yerinde şifreler veya çözer.</summary>
    public void Transform(Span<byte> data)
    {
        while (!data.IsEmpty)
        {
            if (_keystreamOffset == _keystream.Length)
            {
                RefillKeystream();
            }

            int count = Math.Min(data.Length, _keystream.Length - _keystreamOffset);
            Xor(data[..count], _keystream.AsSpan(_keystreamOffset, count));
            _keystreamOffset += count;
            data = data[count..];
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_keystream);
        _aes.Dispose();
    }

    private void RefillKeystream()
    {
        Span<byte> counters = _counterBlocks;
        for (int i = 0; i < BlocksPerBatch; i++)
        {
            Span<byte> block = counters.Slice(i * BlockSize, BlockSize);
            BinaryPrimitives.WriteUInt64BigEndian(block, _counterHigh);
            BinaryPrimitives.WriteUInt64BigEndian(block[8..], _counterLow);

            // 128 bitlik büyük-sonlu (big-endian) sayaç artışı.
            _counterLow++;
            if (_counterLow == 0)
            {
                _counterHigh++;
            }
        }

        _aes.EncryptEcb(counters, _keystream, PaddingMode.None);
        _keystreamOffset = 0;
    }

    private static void Xor(Span<byte> data, ReadOnlySpan<byte> keystream)
    {
        int i = 0;
        if (Vector.IsHardwareAccelerated)
        {
            int width = Vector<byte>.Count;
            for (; i <= data.Length - width; i += width)
            {
                var result = new Vector<byte>(data[i..]) ^ new Vector<byte>(keystream[i..]);
                result.CopyTo(data[i..]);
            }
        }

        for (; i < data.Length; i++)
        {
            data[i] ^= keystream[i];
        }
    }
}
