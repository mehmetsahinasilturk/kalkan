using Kalkan.Core.Detection;
using Kalkan.Core.Hashing;
using Kalkan.Engines.Hash;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Engines;

public sealed class HashDatabaseBuilderTests
{
    private const string H1 = "1111111111111111111111111111111111111111111111111111111111111111";
    private const string H2 = "2222222222222222222222222222222222222222222222222222222222222222";
    private const string H3 = "3333333333333333333333333333333333333333333333333333333333333333";

    [Fact]
    public void Parses_all_supported_line_formats()
    {
        var builder = new HashDatabaseBuilder();

        HashImportResult result = builder.ImportLines(
        [
            H1,
            $"{H2};Win.Trojan.Test",
            $"{H3};Win.Ransom.Test;Critical",
        ], "test");

        result.ShouldBe(new HashImportResult(3, 0, 0, []), new HashImportResultComparer());
        FrozenHashDatabase db = builder.Build();

        db.TryLookup(Sha256Hash.Parse(H1), out HashSignature? s1).ShouldBeTrue();
        s1.ThreatName.ShouldBe(HashDatabaseBuilder.DefaultThreatName);
        s1.Severity.ShouldBe(Severity.High);

        db.TryLookup(Sha256Hash.Parse(H2), out HashSignature? s2).ShouldBeTrue();
        s2.ThreatName.ShouldBe("Win.Trojan.Test");

        db.TryLookup(Sha256Hash.Parse(H3), out HashSignature? s3).ShouldBeTrue();
        s3.Severity.ShouldBe(Severity.Critical);
        s3.Source.ShouldBe("test");
    }

    [Fact]
    public void Skips_comments_and_blank_lines_counts_invalid_and_duplicates()
    {
        var builder = new HashDatabaseBuilder();

        HashImportResult result = builder.ImportLines(
        [
            "# MalwareBazaar dışa aktarımı",
            "",
            "   ",
            H1,
            H1.ToUpperInvariant(),               // tekrar
            "bu bir hash değil",                  // geçersiz
            $"{H2};kötü isim!",                   // geçersiz ad
            $"{H3};Ad;CokKotu",                   // geçersiz seviye
            $"{H3};Ad;High;fazla",                // fazla alan
        ], "test");

        result.Added.ShouldBe(1);
        result.Duplicates.ShouldBe(1);
        result.Invalid.ShouldBe(4);
        result.InvalidSamples[0].ShouldStartWith("satır 6:");
    }

    [Fact]
    public void Built_in_signatures_cannot_be_overridden_by_user_lists()
    {
        var builder = new HashDatabaseBuilder().AddBuiltIns();

        HashImportResult result = builder.ImportLines([$"{BuiltInSignatures.EicarSha256};Sahte.Ad;Critical"], "user:x.txt");

        result.Duplicates.ShouldBe(1);
        builder.Build().TryLookup(BuiltInSignatures.EicarSha256, out HashSignature? signature).ShouldBeTrue();
        signature.ThreatName.ShouldBe(BuiltInSignatures.EicarThreatName);
    }

    [Fact]
    public void Imports_from_file_with_user_source_label()
    {
        using var temp = new TempDirectory();
        string list = temp.WriteFile("benim-listem.txt", $"# yorum\r\n{H1};Kendi.Tespit\r\n");

        var builder = new HashDatabaseBuilder();
        builder.ImportFile(list).Added.ShouldBe(1);

        builder.Build().CountBySource().ShouldContainKeyAndValue("user:benim-listem.txt", 1);
    }

    private sealed class HashImportResultComparer : IEqualityComparer<HashImportResult>
    {
        public bool Equals(HashImportResult? x, HashImportResult? y)
            => x is not null && y is not null
               && x.Added == y.Added && x.Duplicates == y.Duplicates && x.Invalid == y.Invalid
               && x.InvalidSamples.SequenceEqual(y.InvalidSamples);

        public int GetHashCode(HashImportResult obj) => HashCode.Combine(obj.Added, obj.Duplicates, obj.Invalid);
    }
}
