using Kalkan.Core.IO;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Core;

public sealed class FileEnumeratorTests
{
    private static string[] List(FileEnumerator enumerator, string[] roots, List<EnumerationIssue>? issues = null)
        => [.. enumerator.Enumerate(roots, issues is null ? null : issues.Add, TestContext.Current.CancellationToken)];

    [Fact]
    public void Enumerates_nested_files_including_hidden_ones()
    {
        using var temp = new TempDirectory();
        string a = temp.WriteFile("a.txt", "a");
        string b = temp.WriteFile(@"sub\deep\b.txt", "b");
        string hidden = temp.WriteFile(@"sub\gizli.exe", "h");
        File.SetAttributes(hidden, FileAttributes.Hidden | FileAttributes.System);

        string[] files = List(new FileEnumerator(new ExclusionList()), [temp.Path]);

        files.ShouldBe([a, b, hidden], ignoreOrder: true);
    }

    [Fact]
    public void Single_file_root_is_returned_as_is()
    {
        using var temp = new TempDirectory();
        string file = temp.WriteFile("tek.bin", "x");

        List(new FileEnumerator(new ExclusionList()), [file]).ShouldBe([file]);
    }

    [Fact]
    public void Missing_root_is_reported_and_other_roots_still_enumerated()
    {
        using var temp = new TempDirectory();
        string file = temp.WriteFile("var.txt", "x");
        var issues = new List<EnumerationIssue>();

        string[] files = List(new FileEnumerator(new ExclusionList()), [Path.Combine(temp.Path, "yok"), temp.Path], issues);

        files.ShouldBe([file]);
        issues.ShouldHaveSingleItem().Kind.ShouldBe(EnumerationIssueKind.RootNotFound);
    }

    [Fact]
    public void Excluded_directories_and_extensions_are_skipped()
    {
        using var temp = new TempDirectory();
        string kept = temp.WriteFile(@"keep\a.exe", "a");
        temp.WriteFile(@"skip\b.exe", "b");
        temp.WriteFile(@"keep\c.iso", "c");

        var exclusions = new ExclusionList();
        exclusions.AddPath(Path.Combine(temp.Path, "skip"));
        exclusions.AddExtension(".iso");

        List(new FileEnumerator(exclusions), [temp.Path]).ShouldBe([kept]);
    }

    [Fact]
    public void Junctions_are_not_followed_by_default_and_are_reported()
    {
        using var temp = new TempDirectory();
        string target = temp.CreateDirectory("hedef");
        string inside = temp.WriteFile(@"hedef\x.txt", "x");
        string link = Path.Combine(temp.Path, "baglanti");
        TestSamples.CreateJunction(link, target);
        var issues = new List<EnumerationIssue>();

        string[] files = List(new FileEnumerator(new ExclusionList()), [temp.Path], issues);

        files.ShouldBe([inside]); // Bağlantı üzerinden ikinci kez listelenmedi.
        issues.ShouldHaveSingleItem().Kind.ShouldBe(EnumerationIssueKind.DirectoryLinkSkipped);
    }

    [Fact]
    public void Following_links_does_not_loop_forever_on_cyclic_junction()
    {
        using var temp = new TempDirectory();
        string file = temp.WriteFile(@"kok\a.txt", "a");
        string root = Path.Combine(temp.Path, "kok");
        TestSamples.CreateJunction(Path.Combine(root, "dongu"), root); // kok\dongu -> kok
        var issues = new List<EnumerationIssue>();

        string[] files = List(new FileEnumerator(new ExclusionList(), followDirectoryLinks: true), [root], issues);

        files.ShouldBe([file]);
        issues.ShouldContain(i => i.Kind == EnumerationIssueKind.LinkLoopSkipped);
    }

    [Fact]
    public void Honors_cancellation()
    {
        using var temp = new TempDirectory();
        temp.WriteFile("a.txt", "a");
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Should.Throw<OperationCanceledException>(() => new FileEnumerator(new ExclusionList()).Enumerate([temp.Path], cancellationToken: cts.Token).ToList());
    }
}
