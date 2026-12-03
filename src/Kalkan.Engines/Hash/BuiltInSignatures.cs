using System.Security.Cryptography;
using System.Text;
using Kalkan.Core.Detection;
using Kalkan.Core.Hashing;

namespace Kalkan.Engines.Hash;

/// <summary>
/// Kalkan ile birlikte gelen, güncelleme gerektirmeyen imzalar.
/// </summary>
/// <remarks>
/// <para>
/// <b>EICAR:</b> Antivirüs endüstrisinin standart, tamamen zararsız test dosyasıdır. Burada yalnızca
/// SHA-256 özeti bulunur; EICAR metninin kendisi ürün kodunda yer almaz. Böylece Windows Defender
/// Kalkan'ın DLL'lerini işaretlemez.
/// </para>
/// <para>
/// <b>Zararsız test imzası:</b> Defender EICAR dosyasını diske yazılır yazılmaz kaldırdığı için uçtan uca
/// testlerde EICAR her zaman kullanılamaz. Bu imza Kalkan'a özgüdür. Hiçbir antivirüs onu tanımaz, ama Kalkan
/// tanır. <c>kalkan testfile</c> komutuyla üretilir ve tüm tespit yolunu Defender'a takılmadan sınar.
/// </para>
/// </remarks>
public static class BuiltInSignatures
{
    /// <summary>Yerleşik imzaların kaynak etiketi.</summary>
    public const string Source = "builtin";

    /// <summary>EICAR test dosyasının (68 baytlık standart biçim) tespit adı.</summary>
    public const string EicarThreatName = "Kalkan.Test.EICAR";

    /// <summary>Kalkan'a özgü zararsız test imzasının tespit adı.</summary>
    public const string HarmlessTestThreatName = "Kalkan.Test.HarmlessSignature";

    /// <summary>
    /// Zararsız test dosyasının içeriği (ASCII). Bu metin herhangi bir antivirüs için anlamsızdır;
    /// yalnızca Kalkan'ın hash veritabanında kayıtlıdır.
    /// </summary>
    public const string HarmlessTestContent =
        "KALKAN-HARMLESS-TEST-SIGNATURE-V1\r\n" +
        "Bu dosya zararsizdir. Yalnizca Kalkan tespit hattini sinamak icin uretilmistir.\r\n" +
        "This file is harmless. It only exists to exercise the Kalkan detection pipeline.\r\n";

    /// <summary>EICAR standart test dosyasının SHA-256 özeti (eicar.org tarafından yayımlanan değer).</summary>
    public static Sha256Hash EicarSha256 { get; } =
        Sha256Hash.Parse("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");

    /// <summary>Zararsız test dosyasının bayt içeriği.</summary>
    public static byte[] HarmlessTestBytes => Encoding.ASCII.GetBytes(HarmlessTestContent);

    /// <summary>Zararsız test dosyasının SHA-256 özeti (içerikten hesaplanır, elle yazılmaz).</summary>
    public static Sha256Hash HarmlessTestSha256 { get; } = Sha256Hash.FromBytes(SHA256.HashData(HarmlessTestBytes));

    /// <summary>Tüm yerleşik imzalar.</summary>
    public static IReadOnlyList<HashSignature> All { get; } =
    [
        new HashSignature(EicarSha256, EicarThreatName, Severity.Low, Source),
        new HashSignature(HarmlessTestSha256, HarmlessTestThreatName, Severity.Low, Source),
    ];
}
