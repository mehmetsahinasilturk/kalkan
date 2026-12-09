using System.IO.Compression;
using System.Text;
using Kalkan.Core.Scanning;

namespace Kalkan.Engines.Heuristics;

/// <summary>
/// Betik (PowerShell, VBS, JS, BAT, HTA), belge (Office OpenXML, PDF) ve arşiv (ZIP) dosyalarında
/// bellek-sınırlı, diske çıkarma yapmayan sezgisel analiz.
/// </summary>
internal static class ScriptAndDocumentAnalyzer
{
    private const int MaxScriptBytes = 512 * 1024;
    private const int MaxPdfBytes = 2 * 1024 * 1024;
    private const long MaxContainerBytes = 10L * 1024 * 1024;
    private const int MaxArchiveEntries = 2000;

    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".hta", ".wsf",
    };

    private static readonly HashSet<string> OfficeZipExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
    };

    private static readonly HashSet<string> ArchiveExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".com", ".pif", ".cpl", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".lnk",
    };

    private static readonly HashSet<string> DocumentLikeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".png",
    };

    public static async Task AnalyzeAsync(ScanTarget target, List<HeuristicHit> hits, CancellationToken cancellationToken)
    {
        string ext = Path.GetExtension(target.DisplayPath);
        if (string.IsNullOrEmpty(ext) || target.Length <= 0)
        {
            return;
        }

        if (ScriptExtensions.Contains(ext))
        {
            string text = await ReadBoundedTextAsync(target, MaxScriptBytes, cancellationToken);
            EvaluateScript(text, hits);
            return;
        }

        if (string.Equals(ext, ".pdf", StringComparison.OrdinalIgnoreCase))
        {
            string text = await ReadBoundedTextAsync(target, MaxPdfBytes, cancellationToken);
            EvaluatePdf(text, hits);
            return;
        }

        if (target.Length <= MaxContainerBytes && (OfficeZipExtensions.Contains(ext) || string.Equals(ext, ".zip", StringComparison.OrdinalIgnoreCase)))
        {
            await EvaluateZipContainerAsync(target, ext, hits, cancellationToken);
        }
    }

    internal static void EvaluateScript(string content, List<HeuristicHit> hits)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return;
        }

        bool hasEncoded = ContainsAny(content, "-encodedcommand", " -enc ", " -ec ", "frombase64string");
        bool hasHiddenOrBypass = ContainsAny(content, "-windowstyle hidden", "-w hidden", "executionpolicy bypass", "-ep bypass", "-nop");
        if (hasEncoded && hasHiddenOrBypass)
        {
            hits.Add(new HeuristicHit(35, "Betikte gizli/atlatmalı ve kodlanmış komut yürütme örüntüsü"));
        }

        bool hasEval = ContainsAny(content, "invoke-expression", " iex ", "iex(", "eval(");
        bool hasNet = ContainsAny(content, "downloadstring", "downloadfile", "net.webclient", "invoke-webrequest", "invoke-restmethod", "xmlhttp");
        if (hasEval && hasNet)
        {
            hits.Add(new HeuristicHit(35, "Betikte ağdan indirip doğrudan yürütme (download-cradle) örüntüsü"));
        }

        bool hasLolBin = ContainsAny(content, "mshta http", "mshta.exe http", "certutil -urlcache", "bitsadmin /transfer")
            || (ContainsAny(content, "wscript.shell", "shell.application") && ContainsAny(content, "powershell", "cmd.exe", "cmd /c"));
        if (hasLolBin)
        {
            hits.Add(new HeuristicHit(30, "Betikte sistem aracı (LOLBin) veya kabuk üzerinden zararlı yürütme örüntüsü"));
        }
    }

    internal static void EvaluatePdf(string content, List<HeuristicHit> hits)
    {
        if (!content.StartsWith("%PDF-", StringComparison.Ordinal))
        {
            return;
        }

        bool hasJs = ContainsAny(content, "/JavaScript", "/JS");
        bool hasAutoAction = ContainsAny(content, "/OpenAction", "/AA", "/Launch");
        if (hasJs && hasAutoAction)
        {
            hits.Add(new HeuristicHit(35, "PDF belgesinde otomatik tetiklenen JavaScript/Launch eylemi"));
        }
    }

    private static async Task EvaluateZipContainerAsync(ScanTarget target, string ext, List<HeuristicHit> hits, CancellationToken cancellationToken)
    {
        byte[] bytes = await ReadBoundedBytesAsync(target, (int)Math.Min(target.Length, MaxContainerBytes), cancellationToken);
        if (bytes.Length < 4 || bytes[0] != 0x50 || bytes[1] != 0x4B)
        {
            return;
        }

        try
        {
            using var ms = new MemoryStream(bytes, writable: false);
            using var archive = new ZipArchive(ms, ZipArchiveMode.Read, leaveOpen: false);

            bool isOffice = OfficeZipExtensions.Contains(ext);
            bool hasMacro = false;
            bool hasExternalRel = false;
            bool hasZipSlip = false;
            bool hasExecEntry = false;
            bool hasDoubleExtEntry = false;
            bool hasZipBombRatio = false;

            int count = 0;
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                if (++count > MaxArchiveEntries)
                {
                    break;
                }

                string fullName = entry.FullName.Replace('\\', '/');
                if (fullName.StartsWith('/') || fullName.Contains("../", StringComparison.Ordinal) || fullName.Contains(":/", StringComparison.Ordinal))
                {
                    hasZipSlip = true;
                }

                if (entry.CompressedLength > 0 && entry.Length > 50L * 1024 * 1024 && (entry.Length / entry.CompressedLength) > 100)
                {
                    hasZipBombRatio = true;
                }

                if (isOffice)
                {
                    if (fullName.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase))
                    {
                        hasMacro = true;
                    }
                    else if (fullName.EndsWith(".rels", StringComparison.OrdinalIgnoreCase) && entry.Length is > 0 and <= 64 * 1024)
                    {
                        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
                        string relText = await reader.ReadToEndAsync(cancellationToken);
                        if (relText.Contains("TargetMode=\"External\"", StringComparison.OrdinalIgnoreCase)
                            && relText.Contains("http", StringComparison.OrdinalIgnoreCase))
                        {
                            hasExternalRel = true;
                        }
                    }
                }
                else
                {
                    string entryName = Path.GetFileName(fullName);
                    string entryExt = Path.GetExtension(entryName);
                    if (ArchiveExecutableExtensions.Contains(entryExt))
                    {
                        hasExecEntry = true;
                        string innerExt = Path.GetExtension(Path.GetFileNameWithoutExtension(entryName));
                        if (DocumentLikeExtensions.Contains(innerExt))
                        {
                            hasDoubleExtEntry = true;
                        }
                    }
                }
            }

            if (hasZipSlip)
            {
                hits.Add(new HeuristicHit(45, "Arşivde klasör dışına yazma (Zip-Slip) yol dizisi tespit edildi"));
            }

            if (hasZipBombRatio)
            {
                hits.Add(new HeuristicHit(35, "Arşivde aşırı sıkıştırma oranı (zip-bomb göstergesi)"));
            }

            if (isOffice)
            {
                if (hasMacro)
                {
                    bool disguised = ext is ".docx" or ".xlsx" or ".pptx";
                    hits.Add(new HeuristicHit(disguised ? 40 : 25, disguised
                        ? "Makrosuz Office uzantısında gizli VBA makrosu (vbaProject.bin)"
                        : "Office belgesinde gömülü VBA makrosu (vbaProject.bin)"));
                }

                if (hasExternalRel)
                {
                    hits.Add(new HeuristicHit(25, "Office belgesinde harici uzak şablon/ilişki (External TargetMode)"));
                }
            }
            else
            {
                if (hasDoubleExtEntry)
                {
                    hits.Add(new HeuristicHit(40, "ZIP arşivinde belge görünümlü çift uzantılı çalıştırılabilir/betik dosya"));
                }
                else if (hasExecEntry)
                {
                    hits.Add(new HeuristicHit(25, "ZIP arşivinde çalıştırılabilir veya betik dosya bulunuyor"));
                }
            }
        }
        catch (InvalidDataException)
        {
            // Bozuk arşiv sessizce atlanır.
        }
    }

    private static async Task<string> ReadBoundedTextAsync(ScanTarget target, int maxBytes, CancellationToken cancellationToken)
    {
        byte[] bytes = await ReadBoundedBytesAsync(target, (int)Math.Min(target.Length, maxBytes), cancellationToken);
        return Encoding.UTF8.GetString(bytes);
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(ScanTarget target, int length, CancellationToken cancellationToken)
    {
        await using Stream stream = target.OpenRead();
        byte[] buffer = new byte[length];
        int read = await stream.ReadAtLeastAsync(buffer, length, throwOnEndOfStream: false, cancellationToken);
        return read == length ? buffer : buffer[..read];
    }

    private static bool ContainsAny(string haystack, params ReadOnlySpan<string> needles)
    {
        foreach (string needle in needles)
        {
            if (haystack.Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}