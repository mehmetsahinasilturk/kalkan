using System.Diagnostics;
using System.Text;

namespace Kalkan.Tests.TestSupport;

/// <summary>Testlerde kullanılan örnek içerikler. Gerçek zararlı yazılım KULLANILMAZ.</summary>
internal static class TestSamples
{
    /// <summary>
    /// EICAR standart test dizgesinin parçaları. Dizge kaynak kodda ve derlenmiş DLL'de bütün halinde
    /// bulunmaz; çalışma anında birleştirilir. Böylece Windows Defender test DLL'ini karantinaya almaz.
    /// EICAR tamamen zararsızdır; yalnızca antivirüslerin "tespit etmesi gereken" bir kalıptır.
    /// </summary>
    private static readonly string[] s_eicarParts =
    [
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-",
        "TEST-FILE!$H+H*",
    ];

    /// <summary>68 baytlık standart EICAR içeriği (yalnızca bellekte kullanılır).</summary>
    public static byte[] EicarBytes() => Encoding.ASCII.GetBytes(string.Concat(s_eicarParts));

    /// <summary>Rastgele (temiz) içerik.</summary>
    public static byte[] RandomBytes(int length, int seed = 42)
    {
        byte[] buffer = new byte[length];
        new Random(seed).NextBytes(buffer);
        return buffer;
    }

    /// <summary>Windows'ta <c>mklink /J</c> ile junction oluşturur (yönetici yetkisi gerekmez).</summary>
    public static void CreateJunction(string linkPath, string targetPath)
    {
        using var process = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{linkPath}\" \"{targetPath}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        process.WaitForExit();
        if (process.ExitCode != 0 || !Directory.Exists(linkPath))
        {
            throw new InvalidOperationException("Junction oluşturulamadı: " + process.StandardError.ReadToEnd());
        }
    }
}
