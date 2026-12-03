using System.Security.Cryptography;
using Kalkan.Core.Hashing;

namespace Kalkan.Tests.Core;

public sealed class Sha256HashTests
{
    private const string AbcHash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    [Fact]
    public void Parse_then_ToString_round_trips_as_lowercase_hex()
    {
        Sha256Hash.Parse(AbcHash).ToString().ShouldBe(AbcHash);
    }

    [Fact]
    public void Parse_is_case_insensitive_and_trims_whitespace()
    {
        Sha256Hash.Parse("  " + AbcHash.ToUpperInvariant() + "\t").ShouldBe(Sha256Hash.Parse(AbcHash));
    }

    [Theory]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a")]
    [InlineData("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad0")]
    [InlineData("zz7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")]
    public void TryParse_rejects_invalid_input(string input)
    {
        Sha256Hash.TryParse(input, out _).ShouldBeFalse();
    }

    [Fact]
    public void TryParse_rejects_null()
    {
        Sha256Hash.TryParse((string?)null, out _).ShouldBeFalse();
    }

    [Fact]
    public void FromBytes_matches_framework_sha256_and_round_trips_bytes()
    {
        byte[] digest = SHA256.HashData("abc"u8);
        Sha256Hash hash = Sha256Hash.FromBytes(digest);

        hash.ToString().ShouldBe(AbcHash);
        hash.ToByteArray().ShouldBe(digest);
    }

    [Fact]
    public void FromBytes_rejects_wrong_length()
    {
        Should.Throw<ArgumentException>(() => Sha256Hash.FromBytes(new byte[31]));
    }

    [Fact]
    public void Equal_hashes_work_as_dictionary_keys()
    {
        var map = new Dictionary<Sha256Hash, string> { [Sha256Hash.Parse(AbcHash)] = "abc" };
        map.ShouldContainKey(Sha256Hash.Parse(AbcHash.ToUpperInvariant()));
    }
}
