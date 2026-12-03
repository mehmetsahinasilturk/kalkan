using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Kalkan.Core.Hashing;
using Kalkan.Core.Scanning;

namespace Kalkan.Tests.TestSupport;

/// <summary>Motor testleri için tarama hedefleri ve ortam koşulları.</summary>
internal static class TestTargets
{
    /// <summary>
    /// CI bu değişkeni "1" yapar: yerel kitaplık (yara_x_capi.dll) eksikse YARA testleri atlanmaz, BAŞARISIZ olur.
    /// Böylece CI'da testlerin sessizce atlanması önlenir.
    /// </summary>
    public const string RequireNativeVariable = "KALKAN_REQUIRE_NATIVE";

    /// <summary>Gerçek clamd'nin adresi (ör. 127.0.0.1:3310). Tanımlı değilse gerçek ClamAV testleri atlanır.</summary>
    public const string ClamdVariable = "KALKAN_CLAMD";

    private static readonly Lazy<bool> s_yaraAvailable = new(() =>
        NativeLibrary.TryLoad("yara_x_capi", typeof(TestTargets).Assembly, null, out nint handle) && handle != 0);

    /// <summary>Bellekteki içerikten hedef oluşturur.</summary>
    public static ScanTarget FromBytes(byte[] content, string name = "bellek")
        => new(name, null, content.Length, Sha256Hash.FromBytes(SHA256.HashData(content)), () => new MemoryStream(content, writable: false));

    /// <summary>Disk dosyasından hedef oluşturur.</summary>
    public static ScanTarget FromFile(string path)
    {
        byte[] content = File.ReadAllBytes(path);
        return new ScanTarget(path, path, content.Length, Sha256Hash.FromBytes(SHA256.HashData(content)), () => File.OpenRead(path));
    }

    /// <summary>YARA-X yerel kitaplığı yüklenebiliyor mu. Yüklenemiyorsa ve CI zorunlu kıldıysa test başarısız olur.</summary>
    public static void RequireYara()
    {
        if (s_yaraAvailable.Value)
        {
            return;
        }

        Assert.False(
            Environment.GetEnvironmentVariable(RequireNativeVariable) == "1",
            "yara_x_capi.dll bulunamadı ama KALKAN_REQUIRE_NATIVE=1 (build/Get-NativeDeps.ps1 çalıştırıldı mı?).");
        Assert.Skip("yara_x_capi.dll yok (build/Get-NativeDeps.ps1 ile indirilebilir).");
    }
}
