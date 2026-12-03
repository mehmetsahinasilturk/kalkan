namespace Kalkan.Engines.Yara;

/// <summary>Kalkan ile gelen YARA kuralları.</summary>
/// <remarks>
/// Yalnızca zararsız test kuralı içerir. Gerçek kural setleri (ör. YARA Forge) 3. Aşamadaki güncelleyiciyle
/// indirilecek. EICAR için yerleşik YARA kuralı bilerek yoktur: kural metni EICAR dizgesini içerirdi ve
/// Defender Kalkan'ın DLL'ini işaretleyebilirdi. EICAR YARA yolu testlerde çalışma anında oluşturulan kuralla sınanır.
/// </remarks>
public static class BuiltInYaraRules
{
    /// <summary>Yerleşik kuralların ad alanı.</summary>
    public const string Namespace = "kalkan_builtin";

    /// <summary>Zararsız test kuralının tespit adı.</summary>
    public const string HarmlessTestThreatName = "Kalkan.Test.HarmlessSignature.Yara";

    /// <summary>
    /// Zararsız test dosyasının başlığıyla <b>başlayan</b> her dosyayı yakalar. Hash motorunun aksine, içeriğin
    /// geri kalanı değişse bile (ör. sonuna metin eklenmiş kopya) eşleşir; içerik tabanlı tespitin kanıtıdır.
    /// <c>at 0</c> koşulu, bu metni bir sabit olarak içeren Kalkan DLL'lerinin kendisinin eşleşmesini önler.
    /// </summary>
    public const string HarmlessTestRule = """
        rule Kalkan_Test_HarmlessSignature
        {
            meta:
                description = "Kalkan harmless test signature (YARA path). Not malware."
                severity = "low"
                threat_name = "Kalkan.Test.HarmlessSignature.Yara"
            strings:
                $header = "KALKAN-HARMLESS-TEST-SIGNATURE-V1"
            condition:
                $header at 0
        }
        """;

    /// <summary>Yerleşik kural kaynakları.</summary>
    public static IReadOnlyList<YaraRuleSource> All { get; } =
    [
        new YaraRuleSource("builtin:harmless-test", Namespace, HarmlessTestRule),
    ];
}
