using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Kalkan.Core.Trust;
using Kalkan.Engines.Trust.Native;
using Microsoft.Win32.SafeHandles;

namespace Kalkan.Engines.Trust;

/// <summary>
/// Windows'un kendi doğrulamasıyla (WinVerifyTrust) dosyanın dijital imzasını değerlendirir.
/// </summary>
/// <remarks>
/// <para><b>Sıra:</b> Önce dosyaya gömülü Authenticode imzası doğrulanır. İmza yoksa, Windows katalog veritabanında
/// dosyanın özeti aranır (Windows sistem dosyalarının çoğu gömülü değil katalog imzalıdır). Önce SHA-256, sonra
/// eski kataloglar için SHA-1 özetiyle denenir.</para>
/// <para><b>Ağ yok:</b> İptal listesi (CRL/OCSP) denetimi kapalıdır ve URL alımı yalnızca önbellektendir. Böylece
/// tarama sırasında dışarıya istek gitmez ve doğrulama hızlı kalır. Bedeli: yeni iptal edilmiş bir sertifika
/// hemen fark edilmeyebilir.</para>
/// <para><b>"Microsoft imzalı" kararı:</b> Zincir Windows'un güvendiği bir köke doğrulanmış olmalı, imzalayanın kuruluşu
/// (<c>O=</c>) "Microsoft Corporation" olmalı ve kök sertifikanın adı "Microsoft Root" içermelidir. Kök deposuna
/// sertifika eklemek yönetici yetkisi gerektirdiği için bu, sıradan bir saldırganın taklit edebileceği bir durum değildir.</para>
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed unsafe class AuthenticodeTrustProvider : IFileTrustProvider
{
    private const string MicrosoftOrganization = "Microsoft Corporation";
    private const string OrganizationOid = "2.5.4.10";
    internal const uint WtdRevokeWholeChain = 0x00000001;
    internal const uint WtdRevocationCheckChain = 0x00000040;
    internal const uint WtdDisableMd2AndMd4 = 0x00002000;
    internal const uint VerificationProvFlags = WtdRevocationCheckChain | WinTrustNative.WtdCacheOnlyUrlRetrieval | WtdDisableMd2AndMd4;

    /// <inheritdoc/>
    public FileTrust Evaluate(string filePath)
    {
        ArgumentException.ThrowIfNullOrEmpty(filePath);
        try
        {
            using SafeFileHandle handle = File.OpenHandle(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            (int status, FileTrust? embedded) = VerifyEmbedded(filePath, handle);
            if (status == 0)
            {
                return embedded!;
            }

            if (status is WinTrustNative.TrustENoSignature or WinTrustNative.TrustESubjectFormUnknown or WinTrustNative.TrustEProviderUnknown)
            {
                return VerifyCatalog(filePath, handle, "SHA256") ?? VerifyCatalog(filePath, handle, null) ?? new FileTrust(TrustLevel.NotSigned);
            }

            // İmza var ama doğrulanmadı: içerik değiştirilmiş, kök güvenilmez veya sertifika açıkça reddedilmiş.
            return new FileTrust(TrustLevel.InvalidSignature, $"0x{status:X8}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            return FileTrust.Unknown;
        }
    }

    private static (int Status, FileTrust? Trust) VerifyEmbedded(string filePath, SafeFileHandle handle)
    {
        fixed (char* path = filePath)
        {
            var fileInfo = new WinTrustFileInfo
            {
                CbStruct = (uint)sizeof(WinTrustFileInfo),
                FilePath = (nint)path,
                FileHandle = handle.DangerousGetHandle(),
            };
            return Verify(WinTrustNative.WtdChoiceFile, (nint)(&fileInfo), viaCatalog: false);
        }
    }

    private static FileTrust? VerifyCatalog(string filePath, SafeFileHandle handle, string? hashAlgorithm)
    {
        Guid subsystem = WinTrustNative.DriverActionVerify;
        if (!WinTrustNative.CryptCATAdminAcquireContext2(out nint catAdmin, &subsystem, hashAlgorithm, 0, 0))
        {
            return null;
        }

        try
        {
            uint hashSize = 64;
            byte* hash = stackalloc byte[64];
            if (!WinTrustNative.CryptCATAdminCalcHashFromFileHandle2(catAdmin, handle.DangerousGetHandle(), &hashSize, hash, 0))
            {
                return null;
            }

            nint previous = 0;
            nint catInfo = WinTrustNative.CryptCATAdminEnumCatalogFromHash(catAdmin, hash, hashSize, 0, &previous);
            if (catInfo == 0)
            {
                return null;
            }

            try
            {
                CatalogInfo info = default;
                info.CbStruct = (uint)sizeof(CatalogInfo);
                if (!WinTrustNative.CryptCATCatalogInfoFromContext(catInfo, &info, 0))
                {
                    return null;
                }

                string memberTag = Convert.ToHexString(new ReadOnlySpan<byte>(hash, (int)hashSize));
                char* catalogPath = info.CatalogFile;
                fixed (char* tag = memberTag)
                fixed (char* member = filePath)
                {
                    var catalog = new WinTrustCatalogInfo
                    {
                        CbStruct = (uint)sizeof(WinTrustCatalogInfo),
                        CatalogFilePath = (nint)catalogPath,
                        MemberTag = (nint)tag,
                        MemberFilePath = (nint)member,
                        MemberFile = handle.DangerousGetHandle(),
                        CalculatedFileHash = (nint)hash,
                        CalculatedFileHashSize = hashSize,
                        CatAdmin = catAdmin,
                    };
                    (int status, FileTrust? trust) = Verify(WinTrustNative.WtdChoiceCatalog, (nint)(&catalog), viaCatalog: true);
                    return status == 0 ? trust : new FileTrust(TrustLevel.InvalidSignature, $"katalog 0x{status:X8}", ViaCatalog: true);
                }
            }
            finally
            {
                WinTrustNative.CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
            }
        }
        finally
        {
            WinTrustNative.CryptCATAdminReleaseContext(catAdmin, 0);
        }
    }

    /// <summary>WinVerifyTrust'ı çağırır; başarılıysa imzalayanı durum verisinden okur ve durumu kapatır.</summary>
    private static (int Status, FileTrust? Trust) Verify(uint unionChoice, nint union, bool viaCatalog)
    {
        var data = new WinTrustData
        {
            CbStruct = (uint)sizeof(WinTrustData),
            UiChoice = WinTrustNative.WtdUiNone,
            RevocationChecks = WtdRevokeWholeChain,
            UnionChoice = unionChoice,
            Union = union,
            StateAction = WinTrustNative.WtdStateActionVerify,
            ProvFlags = VerificationProvFlags,
        };
        Guid action = WinTrustNative.GenericVerifyV2;

        int status = WinTrustNative.WinVerifyTrust(-1, &action, &data);
        try
        {
            return status == 0 ? (0, ReadSigner(data.StateData, viaCatalog)) : (status, null);
        }
        finally
        {
            data.StateAction = WinTrustNative.WtdStateActionClose;
            // Kapatma çağrısının sonucu önemsiz: yalnızca durum verisini serbest bırakır.
            _ = WinTrustNative.WinVerifyTrust(-1, &action, &data);
        }
    }

    /// <summary>İmzalayan sertifikayı ve zincirin kökünü okuyup güven düzeyini belirler.</summary>
    private static FileTrust ReadSigner(nint stateData, bool viaCatalog)
    {
        nint provider = WinTrustNative.WTHelperProvDataFromStateData(stateData);
        nint signer = provider == 0 ? 0 : WinTrustNative.WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if (signer == 0)
        {
            return new FileTrust(TrustLevel.TrustedPublisher, null, viaCatalog);
        }

        // CRYPT_PROVIDER_SGNR: cbStruct (0), sftVerifyAsOf (4, FILETIME), csCertChain (12).
        uint chainLength = *(uint*)(signer + 12);
        using X509Certificate2? leaf = CertificateAt(signer, 0);
        using X509Certificate2? root = chainLength > 0 ? CertificateAt(signer, chainLength - 1) : null;
        if (leaf is null)
        {
            return new FileTrust(TrustLevel.TrustedPublisher, null, viaCatalog);
        }

        string? organization = Organization(leaf);
        string publisher = organization ?? leaf.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        bool microsoftRoot = root?.Subject.Contains("Microsoft Root", StringComparison.Ordinal) == true;
        bool microsoft = organization == MicrosoftOrganization && microsoftRoot;
        return new FileTrust(microsoft ? TrustLevel.MicrosoftSigned : TrustLevel.TrustedPublisher, publisher, viaCatalog);
    }

    private static X509Certificate2? CertificateAt(nint signer, uint index)
    {
        // CRYPT_PROVIDER_CERT: cbStruct (0), pCert (8, PCCERT_CONTEXT).
        nint providerCert = WinTrustNative.WTHelperGetProvCertFromChain(signer, index);
        if (providerCert == 0)
        {
            return null;
        }

        nint certContext = *(nint*)(providerCert + 8);
        return certContext == 0 ? null : new X509Certificate2(certContext);
    }

    private static string? Organization(X509Certificate2 certificate)
    {
        foreach (X500RelativeDistinguishedName part in certificate.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (!part.HasMultipleElements && part.GetSingleElementType().Value == OrganizationOid)
            {
                return part.GetSingleElementValue();
            }
        }

        return null;
    }
}
