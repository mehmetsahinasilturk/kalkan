using Kalkan.Storage.Quarantine;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Storage;

public sealed class AesCtrTransformTests
{
    // NIST SP 800-38A, F.5.5 CTR-AES256.Encrypt
    private const string Key = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
    private const string InitialCounter = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    private const string Plaintext =
        "6bc1bee22e409f96e93d7e117393172a" + "ae2d8a571e03ac9c9eb76fac45af8e51" +
        "30c81c46a35ce411e5fbc1191a0a52ef" + "f69f2445df4f9b17ad2b417be66c3710";
    private const string Ciphertext =
        "601ec313775789a5b7a7f504bbf3d228" + "f443e3ca4d62b59aca84e990cacaf5c5" +
        "2b0930daa23de94ce87017ba2d84988d" + "dfc9c58db67aada613c2dd08457941a6";

    [Fact]
    public void Matches_nist_test_vector()
    {
        byte[] data = Convert.FromHexString(Plaintext);
        using var transform = new AesCtrTransform(Convert.FromHexString(Key), Convert.FromHexString(InitialCounter));

        transform.Transform(data);

        Convert.ToHexStringLower(data).ShouldBe(Ciphertext);
    }

    [Fact]
    public void Chunk_boundaries_do_not_change_the_output()
    {
        byte[] key = TestSamples.RandomBytes(32, seed: 1);
        byte[] iv = TestSamples.RandomBytes(16, seed: 2);
        byte[] original = TestSamples.RandomBytes(10_000, seed: 3);

        byte[] whole = (byte[])original.Clone();
        using (var t = new AesCtrTransform(key, iv))
        {
            t.Transform(whole);
        }

        byte[] pieces = (byte[])original.Clone();
        using (var t = new AesCtrTransform(key, iv))
        {
            // Blok (16) ve toplu üretim (4096) sınırlarına denk gelmeyen parçalar.
            int offset = 0;
            foreach (int size in new[] { 1, 15, 17, 4095, 3, 4097, 1772 })
            {
                t.Transform(pieces.AsSpan(offset, size));
                offset += size;
            }

            offset.ShouldBe(original.Length);
        }

        pieces.ShouldBe(whole);
    }

    [Fact]
    public void Encrypt_then_decrypt_roundtrips()
    {
        byte[] key = TestSamples.RandomBytes(32, seed: 4);
        byte[] iv = TestSamples.RandomBytes(16, seed: 5);
        byte[] original = TestSamples.RandomBytes(5000, seed: 6);
        byte[] data = (byte[])original.Clone();

        using (var t = new AesCtrTransform(key, iv))
        {
            t.Transform(data);
        }

        data.ShouldNotBe(original);

        using (var t = new AesCtrTransform(key, iv))
        {
            t.Transform(data);
        }

        data.ShouldBe(original);
    }

    [Fact]
    public void Counter_carries_across_64_bit_boundary()
    {
        // Düşük 64 bit taşınca yüksek 64 bit artmalı (128 bit sayaç).
        byte[] key = TestSamples.RandomBytes(32, seed: 7);
        byte[] iv = Convert.FromHexString("0000000000000001ffffffffffffffff");
        byte[] twoBlocks = new byte[32];
        using (var t = new AesCtrTransform(key, iv))
        {
            t.Transform(twoBlocks);
        }

        byte[] secondBlockAlone = new byte[16];
        using (var t = new AesCtrTransform(key, Convert.FromHexString("00000000000000020000000000000000")))
        {
            t.Transform(secondBlockAlone);
        }

        twoBlocks.AsSpan(16).ToArray().ShouldBe(secondBlockAlone);
    }

    [Fact]
    public void Rejects_wrong_key_or_iv_sizes()
    {
        Should.Throw<ArgumentException>(() => new AesCtrTransform(new byte[16], new byte[16]));
        Should.Throw<ArgumentException>(() => new AesCtrTransform(new byte[32], new byte[8]));
    }
}
