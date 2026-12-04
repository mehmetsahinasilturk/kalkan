using System.Runtime.InteropServices;

namespace Kalkan.Engines.Yara.Native;

/// <summary>YARA-X C API sonuç kodları (<c>enum YRX_RESULT</c>, yara_x.h v1.25.0).</summary>
internal enum YrxResult
{
    Success = 0,
    SyntaxError = 1,
    VariableError = 2,
    ScanError = 3,
    ScanTimeout = 4,
    InvalidArgument = 5,
    InvalidUtf8 = 6,
    InvalidState = 7,
    SerializationError = 8,
    NoMetadata = 9,
    NotSupported = 10,
}

/// <summary>Kural meta verisinin türü (<c>enum YRX_METADATA_TYPE</c>).</summary>
internal enum YrxMetadataType
{
    I64 = 0,
    F64 = 1,
    Boolean = 2,
    String = 3,
    Bytes = 4,
}

/// <summary>
/// <c>struct YRX_METADATA</c> (x64): <c>const char* identifier</c> (0), <c>enum value_type</c> (8),
/// 8 bayta hizalanmış <c>union value</c> (16). Toplam 32 bayt.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 32)]
internal struct YrxMetadata
{
    [FieldOffset(0)]
    public nint Identifier;

    [FieldOffset(8)]
    public YrxMetadataType ValueType;

    [FieldOffset(16)]
    public long I64;

    [FieldOffset(16)]
    public double F64;

    [FieldOffset(16)]
    public byte Boolean;

    [FieldOffset(16)]
    public nint String;

    // YRX_METADATA_BYTES: size_t length (16), const uint8_t* data (24).
    [FieldOffset(16)]
    public nuint BytesLength;

    [FieldOffset(24)]
    public nint BytesData;
}

/// <summary><c>struct YRX_BUFFER</c>: <c>uint8_t* data</c>, <c>size_t length</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct YrxBuffer
{
    public nint Data;
    public nuint Length;
}

/// <summary>
/// YARA-X C API (<c>yara_x_capi.dll</c>) bildirimleri. Yalnızca Kalkan'ın kullandığı işlevler tanımlıdır.
/// İmzalar <c>yara_x.h</c> v1.25.0'dan birebir alınmıştır.
/// </summary>
/// <remarks>
/// Sahiplik kuralları: <c>YRX_RULES</c> birden çok tarayıcı tarafından farklı iş parçacıklarında paylaşılabilir;
/// her <c>YRX_SCANNER</c> aynı anda tek iş parçacığında kullanılmalı ve kurallardan önce yok edilmelidir.
/// </remarks>
internal static unsafe partial class YaraXNative
{
    public const string LibraryName = "yara_x_capi";

    /// <summary>Derleyici bayrağı: <c>include</c> yönergelerini kapat (kural dosyası diskte başka dosya okuyamasın).</summary>
    public const uint DisableIncludes = 32;

    [LibraryImport(LibraryName)]
    public static partial byte* yrx_last_error();

    [LibraryImport(LibraryName)]
    public static partial void yrx_buffer_destroy(YrxBuffer* buf);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_compiler_create(uint flags, nint* compiler);

    [LibraryImport(LibraryName)]
    public static partial void yrx_compiler_destroy(nint compiler);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_compiler_add_source_with_origin(nint compiler, byte* src, byte* origin);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_compiler_new_namespace(nint compiler, byte* ns);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_compiler_errors_json(nint compiler, YrxBuffer** buf);

    [LibraryImport(LibraryName)]
    public static partial nint yrx_compiler_build(nint compiler);

    [LibraryImport(LibraryName)]
    public static partial int yrx_rules_count(nint rules);

    [LibraryImport(LibraryName)]
    public static partial void yrx_rules_destroy(nint rules);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_scanner_create(nint rules, nint* scanner);

    [LibraryImport(LibraryName)]
    public static partial void yrx_scanner_destroy(nint scanner);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_scanner_set_timeout(nint scanner, ulong timeoutSeconds);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_scanner_on_matching_rule(
        nint scanner,
        delegate* unmanaged<nint, nint, void> callback,
        nint userData);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_scanner_scan(nint scanner, byte* data, nuint length);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_scanner_scan_file(nint scanner, byte* path);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_rule_identifier(nint rule, byte** identifier, nuint* length);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_rule_namespace(nint rule, byte** ns, nuint* length);

    [LibraryImport(LibraryName)]
    public static partial YrxResult yrx_rule_iter_metadata(
        nint rule,
        delegate* unmanaged<YrxMetadata*, nint, void> callback,
        nint userData);

    /// <summary>Son hatanın açıklaması (UTF-8, NUL sonlu; bir sonraki API çağrısına kadar geçerli).</summary>
    public static string LastError()
        => Marshal.PtrToStringUTF8((nint)yrx_last_error()) ?? "bilinmeyen YARA-X hatası";
}
