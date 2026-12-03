using Kalkan.Core.IO;

namespace Kalkan.Tests.Core;

public sealed class ExclusionListTests
{
    [Fact]
    public void Path_exclusion_respects_directory_boundary()
    {
        var list = new ExclusionList();
        list.AddPath(@"C:\Oyun");

        list.IsExcluded(@"C:\Oyun").ShouldBeTrue();
        list.IsExcluded(@"C:\Oyun\bin\a.exe").ShouldBeTrue();
        list.IsExcluded(@"C:\Oyunlar\a.exe").ShouldBeFalse();
    }

    [Fact]
    public void Path_exclusion_is_case_insensitive_and_ignores_trailing_separator()
    {
        var list = new ExclusionList();
        list.AddPath(@"c:\program files\Steam\");

        list.IsExcluded(@"C:\Program Files\steam\game.exe").ShouldBeTrue();
    }

    [Fact]
    public void Drive_root_exclusion_covers_whole_drive()
    {
        var list = new ExclusionList();
        list.AddPath(@"D:\");

        list.IsExcluded(@"D:\a\b.exe").ShouldBeTrue();
        list.IsExcluded(@"E:\a\b.exe").ShouldBeFalse();
    }

    [Theory]
    [InlineData("iso")]
    [InlineData(".iso")]
    [InlineData("*.iso")]
    [InlineData(".ISO")]
    public void Extension_exclusion_accepts_common_spellings(string extension)
    {
        var list = new ExclusionList();
        list.AddExtension(extension);

        list.IsExcluded(@"C:\indir\ubuntu.iso").ShouldBeTrue();
        list.IsExcluded(@"C:\indir\ubuntu.iso.exe").ShouldBeFalse();
    }

    [Theory]
    [InlineData("*")]
    [InlineData(".")]
    [InlineData("a*b")]
    [InlineData("a|b")]
    public void Invalid_extensions_are_rejected(string extension)
    {
        var list = new ExclusionList();
        Should.Throw<ArgumentException>(() => list.AddExtension(extension));
    }
}
