using System.Runtime.InteropServices;

namespace Kalkan.Engines.Trust.Native;

/// <summary><c>WINTRUST_FILE_INFO</c> (wintrust.h).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct WinTrustFileInfo
{
    public uint CbStruct;
    public nint FilePath;
    public nint FileHandle;
    public nint KnownSubject;
}

/// <summary><c>WINTRUST_CATALOG_INFO</c> (wintrust.h).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct WinTrustCatalogInfo
{
    public uint CbStruct;
    public uint CatalogVersion;
    public nint CatalogFilePath;
    public nint MemberTag;
    public nint MemberFilePath;
    public nint MemberFile;
    public nint CalculatedFileHash;
    public uint CalculatedFileHashSize;
    public nint CatalogContext;
    public nint CatAdmin;
}

/// <summary><c>WINTRUST_DATA</c> (wintrust.h). Birlik (union) alanı tek işaretçi olarak tutulur.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct WinTrustData
{
    public uint CbStruct;
    public nint PolicyCallbackData;
    public nint SipClientData;
    public uint UiChoice;
    public uint RevocationChecks;
    public uint UnionChoice;
    public nint Union;
    public uint StateAction;
    public nint StateData;
    public nint UrlReference;
    public uint ProvFlags;
    public uint UiContext;
    public nint SignatureSettings;
}

/// <summary><c>CATALOG_INFO</c> (mscat.h).</summary>
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
internal unsafe struct CatalogInfo
{
    public uint CbStruct;
    public fixed char CatalogFile[260];
}

/// <summary>
/// Windows güven doğrulama API'leri (wintrust.dll). Yalnızca doğrulama yapılır; arayüz gösterilmez ve
/// iptal listesi (CRL) için ağa çıkılmaz.
/// </summary>
internal static unsafe partial class WinTrustNative
{
    /// <summary>WINTRUST_ACTION_GENERIC_VERIFY_V2: standart Authenticode doğrulama ilkesi.</summary>
    public static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    /// <summary>DRIVER_ACTION_VERIFY: katalog yöneticisi alt sistemi.</summary>
    public static readonly Guid DriverActionVerify = new("F750E6C3-38EE-11d1-85E5-00C04FC295EE");

    public const uint WtdUiNone = 2;
    public const uint WtdRevokeNone = 0;
    public const uint WtdChoiceFile = 1;
    public const uint WtdChoiceCatalog = 2;
    public const uint WtdStateActionVerify = 1;
    public const uint WtdStateActionClose = 2;
    public const uint WtdRevocationCheckNone = 0x10;
    public const uint WtdCacheOnlyUrlRetrieval = 0x1000;

    public const int TrustENoSignature = unchecked((int)0x800B0100);
    public const int TrustESubjectFormUnknown = unchecked((int)0x800B0003);
    public const int TrustEProviderUnknown = unchecked((int)0x800B0001);
    public const int TrustESubjectNotTrusted = unchecked((int)0x800B0004);

    [LibraryImport("wintrust.dll")]
    public static partial int WinVerifyTrust(nint hwnd, Guid* actionId, WinTrustData* data);

    [LibraryImport("wintrust.dll")]
    public static partial nint WTHelperProvDataFromStateData(nint stateData);

    [LibraryImport("wintrust.dll")]
    public static partial nint WTHelperGetProvSignerFromChain(nint provData, uint signerIndex, [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterSignerIndex);

    [LibraryImport("wintrust.dll")]
    public static partial nint WTHelperGetProvCertFromChain(nint signer, uint certIndex);

    [LibraryImport("wintrust.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATAdminAcquireContext2(out nint catAdmin, Guid* subsystem, string? hashAlgorithm, nint strongHashPolicy, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATAdminReleaseContext(nint catAdmin, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATAdminCalcHashFromFileHandle2(nint catAdmin, nint file, uint* hashSize, byte* hash, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    public static partial nint CryptCATAdminEnumCatalogFromHash(nint catAdmin, byte* hash, uint hashSize, uint flags, nint* previousCatInfo);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATCatalogInfoFromContext(nint catInfo, CatalogInfo* info, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptCATAdminReleaseCatalogContext(nint catAdmin, nint catInfo, uint flags);
}
