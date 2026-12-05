using System.Security.Cryptography;
using System.Text.Json;
using Kalkan.Cli;
using Kalkan.Cli.Commands;
using Kalkan.Cli.Infrastructure;
using Kalkan.Runtime;
using Kalkan.Core.Hashing;
using Kalkan.Engines.Hash;
using Kalkan.Tests.TestSupport;

namespace Kalkan.Tests.Cli;

/// <summary>
/// Komut satırı uygulamasının süreç içi uçtan uca testleri. Kullanıcının gerçek
/// %LOCALAPPDATA%\Kalkan klasörüne dokunmamak için her test kendi veri klasörünü kullanır.
/// </summary>
public sealed class CliTests : IDisposable
{
    private readonly TempDirectory _home = new();
    private readonly TempDirectory _work = new();
    private readonly StringWriter _out = new();
    private readonly StringWriter _err = new();

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        _home.Dispose();
        _work.Dispose();
        _out.Dispose();
        _err.Dispose();
    }

    private Task<int> RunAsync(params string[] args)
        => RunWithAsync(new CliContext { Out = _out, Error = _err, Paths = new AppPaths(_home.Path), IsInteractive = false }, args);

    private static Task<int> RunWithAsync(CliContext context, params string[] args)
        => KalkanCli.RunAsync(args, context, TestContext.Current.CancellationToken);

    [Fact]
    public async Task Update_imports_malwarebazaar_hashes_that_scan_then_detects()
    {
        const string key = "cli-test-anahtar-0123456789";
        byte[] sample = TestSamples.RandomBytes(1500, seed: 21);
        _work.WriteFile(@"hedef\ornek.bin", sample);
        string hash = Sha256Hash.FromBytes(SHA256.HashData(sample)).ToString();
        string csv = $"# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\",\"sha1_hash\",\"reporter\",\"file_name\",\"file_type_guess\",\"mime_type\",\"signature\"\n\"2026-12-01\",\"{hash}\",\"m\",\"s\",\"r\",\"f\",\"exe\",\"x\",\"TestAile\"\n";
        var handler = new FakeHttpHandler().OnText(Kalkan.Updater.AbuseCh.MalwareBazaarSource.ExportUrl(key).ToString(), csv);
        var context = new CliContext
        {
            Out = _out,
            Error = _err,
            Paths = new AppPaths(_home.Path),
            UpdateHttpHandler = handler,
            GetEnvironmentVariable = name => name == Kalkan.Updater.AbuseCh.AbuseChKeyStore.EnvironmentVariable ? key : null,
        };

        (await RunWithAsync(context, "update", "--source", "malwarebazaar")).ShouldBe(ExitCodes.Clean, _out.ToString() + _err);
        _out.ToString().ShouldContain("GÜNCELLENDİ");
        (await RunWithAsync(context, "update", "status")).ShouldBe(ExitCodes.Clean);
        _out.ToString().ShouldContain("ortam değişkeni");

        (await RunAsync("scan", Path.Combine(_work.Path, "hedef"), "--no-clamav")).ShouldBe(ExitCodes.ThreatsFound);
        _out.ToString().ShouldContain("MalwareBazaar.TestAile");
        handler.Requests.ShouldAllBe(u => u.Scheme == "https");
    }

    [Fact]
    public async Task Set_key_reads_from_input_not_arguments()
    {
        var context = new CliContext
        {
            Out = _out,
            Error = _err,
            In = new StringReader("girdi-anahtari-0123456789abcd\n"),
            Paths = new AppPaths(_home.Path),
            GetEnvironmentVariable = _ => null,
        };

        (await RunWithAsync(context, "update", "set-key")).ShouldBe(ExitCodes.Clean, _err.ToString());
        (await RunWithAsync(context, "update", "status")).ShouldBe(ExitCodes.Clean);
        _out.ToString().ShouldContain("kayıtlı (DPAPI)");
        (await RunWithAsync(context, "update", "remove-key")).ShouldBe(ExitCodes.Clean);
    }

    [Fact]
    public async Task Scan_of_clean_folder_exits_0()
    {
        _work.WriteFile("a.txt", "merhaba");

        int exit = await RunAsync("scan", _work.Path);

        exit.ShouldBe(ExitCodes.Clean, _err.ToString());
        _out.ToString().ShouldContain("TEMİZ");
        Directory.EnumerateFiles(Path.Combine(_home.Path, "logs")).ShouldNotBeEmpty();
    }

    [Fact]
    public async Task Testfile_then_scan_reports_threat_and_exits_1()
    {
        (await RunAsync("testfile", _work.Path)).ShouldBe(ExitCodes.Clean);

        int exit = await RunAsync("scan", _work.Path);

        exit.ShouldBe(ExitCodes.ThreatsFound);
        string output = _out.ToString();
        output.ShouldContain("TEHDİT BULUNDU (1)");
        output.ShouldContain(BuiltInSignatures.HarmlessTestThreatName);
        output.ShouldContain(TestFileCommand.DefaultFileName);
    }

    [Fact]
    public async Task Testfile_refuses_to_overwrite_without_force()
    {
        (await RunAsync("testfile", _work.Path)).ShouldBe(ExitCodes.Clean);
        (await RunAsync("testfile", _work.Path)).ShouldBe(ExitCodes.Error);
        (await RunAsync("testfile", _work.Path, "--force")).ShouldBe(ExitCodes.Clean);
    }

    [Fact]
    public async Task Json_output_is_machine_readable()
    {
        _work.WriteFile("t.txt", BuiltInSignatures.HarmlessTestBytes);
        _work.WriteFile("temiz.txt", "x");

        int exit = await RunAsync("scan", _work.Path, "--json");

        exit.ShouldBe(ExitCodes.ThreatsFound);
        using JsonDocument json = JsonDocument.Parse(_out.ToString());
        JsonElement root = json.RootElement;
        root.GetProperty("schemaVersion").GetInt32().ShouldBe(1);
        root.GetProperty("filesScanned").GetInt64().ShouldBe(2);
        JsonElement threat = root.GetProperty("threats").EnumerateArray().ShouldHaveSingleItem();
        threat.GetProperty("threatName").GetString().ShouldBe(BuiltInSignatures.HarmlessTestThreatName);
        threat.GetProperty("sha256").GetString().ShouldBe(BuiltInSignatures.HarmlessTestSha256.ToString());
        threat.GetProperty("engine").GetString().ShouldBe("Hash");
    }

    [Fact]
    public async Task User_hash_list_import_enables_detection_of_custom_sample()
    {
        // "Zararlı" yerine geçen rastgele, zararsız bir dosya: hash'i listeye eklenince tespit edilmeli.
        byte[] sample = TestSamples.RandomBytes(2048, seed: 7);
        _work.WriteFile(@"hedef\ornek.exe", sample);
        string hash = Sha256Hash.FromBytes(SHA256.HashData(sample)).ToString();
        string list = _work.WriteFile("liste.txt", $"# test listesi\n{hash};Kalkan.Test.CustomList;High\n");

        (await RunAsync("db", "import", list)).ShouldBe(ExitCodes.Clean, _err.ToString());
        (await RunAsync("db", "info")).ShouldBe(ExitCodes.Clean);
        _out.ToString().ShouldContain("user:liste.txt");

        int exit = await RunAsync("scan", Path.Combine(_work.Path, "hedef"));

        exit.ShouldBe(ExitCodes.ThreatsFound);
        _out.ToString().ShouldContain("Kalkan.Test.CustomList");
    }

    [Fact]
    public async Task Db_import_rejects_file_without_valid_hashes()
    {
        string list = _work.WriteFile("bozuk.txt", "bu bir hash değil\n");

        (await RunAsync("db", "import", list)).ShouldBe(ExitCodes.Error);
        (await RunAsync("db", "info")).ShouldBe(ExitCodes.Clean);
        _out.ToString().ShouldNotContain("user:");
    }

    [Fact]
    public async Task Scan_with_quarantine_moves_file_and_restore_brings_it_back()
    {
        string file = _work.WriteFile("t.txt", BuiltInSignatures.HarmlessTestBytes);

        (await RunAsync("scan", _work.Path, "--quarantine", "--no-clamav")).ShouldBe(ExitCodes.ThreatsFound);
        File.Exists(file).ShouldBeFalse();
        _out.ToString().ShouldContain("Karantinaya alındı");

        (await RunAsync("quarantine", "delete", "0000")).ShouldBe(ExitCodes.Error);
        (await RunAsync("quarantine", "list")).ShouldBe(ExitCodes.Clean);
        string id = _out.ToString().Split('\n').Select(l => l.Trim()).Last(l => l.Contains("Kalkan.Test.HarmlessSignature", StringComparison.Ordinal)).Split(' ')[0];

        // Onay olmadan (etkileşimsiz) geri yükleme yapılmaz.
        (await RunAsync("quarantine", "restore", id)).ShouldBe(ExitCodes.Error);
        File.Exists(file).ShouldBeFalse();

        (await RunAsync("quarantine", "restore", id, "--yes")).ShouldBe(ExitCodes.Clean, _err.ToString());
        File.ReadAllBytes(file).ShouldBe(BuiltInSignatures.HarmlessTestBytes);

        (await RunAsync("history")).ShouldBe(ExitCodes.Clean);
    }

    [Fact]
    public async Task Remote_clamd_address_is_rejected_for_privacy()
    {
        _work.WriteFile("a.txt", "x");

        (await RunAsync("scan", _work.Path, "--clamd", "10.1.2.3:3310")).ShouldBe(ExitCodes.Error);
        _err.ToString().ShouldContain("Gizlilik");
    }

    [Fact]
    public async Task Db_info_lists_builtin_signatures()
    {
        (await RunAsync("db", "info")).ShouldBe(ExitCodes.Clean);
        _out.ToString().ShouldContain(BuiltInSignatures.Source);
    }

    [Fact]
    public async Task Hash_command_prints_sha256sum_format()
    {
        string file = _work.WriteFile("abc.txt", "abc");

        (await RunAsync("hash", file)).ShouldBe(ExitCodes.Clean);

        _out.ToString().Trim().ShouldBe($"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  {file}");
    }

    [Theory]
    [InlineData("scan", "C:\\kesinlikle\\olmayan\\yol-91x")]
    [InlineData("scan", ".", "--threads", "0")]
    [InlineData("scan", ".", "--max-size", "-5")]
    [InlineData("scan", ".", "--exclude-ext", "*")]
    [InlineData("scan", ".", "--hashdb", "C:\\yok\\liste.txt")]
    public async Task Invalid_arguments_exit_with_error_code(params string[] args)
    {
        (await RunAsync(args)).ShouldBe(ExitCodes.Error);
        _err.ToString().ShouldContain("Hata");
    }
}
