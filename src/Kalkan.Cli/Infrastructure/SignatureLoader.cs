using Kalkan.Engines.Hash;

namespace Kalkan.Cli.Infrastructure;

/// <summary>Bir hash listesi dosyasının yükleme sonucu.</summary>
internal sealed record SignatureFileLoad(string FilePath, HashImportResult? Result, string? Error);

/// <summary>Hash veritabanının yükleme sonucu.</summary>
internal sealed record SignatureLoadResult(FrozenHashDatabase Database, IReadOnlyList<SignatureFileLoad> Files);

/// <summary>
/// Hash veritabanını yerleşik imzalar + imza klasöründeki listeler + komut satırında verilen listelerden oluşturur.
/// </summary>
internal static class SignatureLoader
{
    /// <summary>İmza klasöründe aranan liste dosyası deseni.</summary>
    public const string ListFilePattern = "*.txt";

    public static SignatureLoadResult Load(AppPaths paths, IEnumerable<string> extraFiles)
    {
        var builder = new HashDatabaseBuilder().AddBuiltIns();
        var loads = new List<SignatureFileLoad>();

        IEnumerable<string> storedFiles = Directory.Exists(paths.SignaturesDirectory)
            ? Directory.EnumerateFiles(paths.SignaturesDirectory, ListFilePattern).Order(StringComparer.OrdinalIgnoreCase)
            : [];

        foreach (string file in storedFiles.Concat(extraFiles))
        {
            try
            {
                loads.Add(new SignatureFileLoad(file, builder.ImportFile(file), null));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                loads.Add(new SignatureFileLoad(file, null, ex.Message));
            }
        }

        return new SignatureLoadResult(builder.Build(), loads);
    }
}
