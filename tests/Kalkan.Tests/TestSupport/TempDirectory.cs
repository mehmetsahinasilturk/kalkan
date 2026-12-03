namespace Kalkan.Tests.TestSupport;

/// <summary>Her test için benzersiz, test sonunda silinen geçici klasör.</summary>
internal sealed class TempDirectory : IDisposable
{
    public TempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "kalkan-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    /// <summary>Göreli yolda (ara klasörlerle birlikte) bir dosya oluşturur ve tam yolunu döndürür.</summary>
    public string WriteFile(string relativePath, byte[] content)
    {
        string fullPath = System.IO.Path.Combine(Path, relativePath);
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(fullPath)!);
        File.WriteAllBytes(fullPath, content);
        return fullPath;
    }

    public string WriteFile(string relativePath, string content)
        => WriteFile(relativePath, System.Text.Encoding.UTF8.GetBytes(content));

    public string CreateDirectory(string relativePath)
        => Directory.CreateDirectory(System.IO.Path.Combine(Path, relativePath)).FullName;

    public void Dispose()
    {
        // .NET, özyinelemeli silmede junction'ların hedefine girmez; yalnızca bağlantıyı kaldırır.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (Directory.Exists(Path))
                {
                    foreach (string file in Directory.EnumerateFiles(Path, "*", SearchOption.AllDirectories))
                    {
                        File.SetAttributes(file, FileAttributes.Normal);
                    }

                    Directory.Delete(Path, recursive: true);
                }

                return;
            }
            catch (IOException)
            {
                Thread.Sleep(100);
            }
            catch (UnauthorizedAccessException)
            {
                Thread.Sleep(100);
            }
        }
    }
}
