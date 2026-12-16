using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Order;
using FileGuard.Abstractions;
using FileGuard.Extensions;
using FileGuard.Policies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace FileGuard.Benchmarks;

[MemoryDiagnoser]
[Orderer(SummaryOrderPolicy.FastestToSlowest)]
[RankColumn]
public class FileValidationBenchmarks
{
    private IFormFile _validPng = null!;
    private IFormFile _validJpegWithExif = null!;
    private IFormFile _validSvg = null!;
    private IFormFile _dirtySvg = null!;
    private IFormFile _dirtyCsv = null!;
    private IFormFile _validXlsx = null!;
    private IFormFile _macroDocx = null!;
    private IFormFile _flateJsPdf = null!;
    private IFormFile _spoofedExeAsPng = null!;
    private IFormFile _customSqlite = null!;

    private FileValidationPolicy _pngHardenedPolicy = null!;
    private FileValidationPolicy _pngAuditPolicy = null!;
    private FileValidationPolicy _pdfPolicy = null!;
    private FileValidationPolicy _docxPolicy = null!;

    [GlobalSetup]
    public void Setup()
    {
        var services = new ServiceCollection();
        services.AddFileGuard(options =>
        {
            options.AddPolicy("Avatar", p => p
                .AllowImages(ImageFormat.Png | ImageFormat.Jpg | ImageFormat.Svg)
                .MaxSize(FileSize.FromMegabytes(5)));

            options.AddPolicy("Spreadsheet", p => p
                .AllowDocuments(DocumentFormat.Xlsx)
                .MaxSize(FileSize.FromMegabytes(10)));

            options.AddPolicy("CustomSqlite", p => p
                .AllowCustomFormat("sqlite", "SQLite format 3\0"u8.ToArray())
                .MaxSize(FileSize.FromMegabytes(50)));
        });

        _pngHardenedPolicy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .WithMaxImageDimensions(4096, 4096)
            .WithFileNameValidation()
            .Build();

        _pngAuditPolicy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .WithSha256Hash()
            .WithRandomFileName(useGuidV7: true)
            .Build();

        _pdfPolicy = FileValidationPolicy.Create()
            .AllowDocuments(DocumentFormat.Pdf)
            .MaxSize(FileSize.FromMegabytes(10))
            .Build();

        _docxPolicy = FileValidationPolicy.Create()
            .AllowDocuments(DocumentFormat.Docx)
            .MaxSize(FileSize.FromMegabytes(10))
            .Build();

        // 1. PNG valide avec en-tête IHDR 800x600 (8 Ko)
        byte[] pngBytes = new byte[8224];
        ReadOnlySpan<byte> pngSig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        pngSig.CopyTo(pngBytes);
        BinaryPrimitives.WriteUInt32BigEndian(pngBytes.AsSpan(8, 4), 13);
        "IHDR"u8.CopyTo(pngBytes.AsSpan(12, 4));
        BinaryPrimitives.WriteInt32BigEndian(pngBytes.AsSpan(16, 4), 800);
        BinaryPrimitives.WriteInt32BigEndian(pngBytes.AsSpan(20, 4), 600);
        _validPng = CreateFormFile("avatar.png", pngBytes);

        // 2. JPEG valide avec segment APP1 EXIF/GPS + SOS + marqueur EOI FF D9 (~16 Ko)
        byte[] app1Payload = "Exif\0\0GPS_LAT_48_8566_LON_2_3522"u8.ToArray();
        int app1Len = app1Payload.Length + 2;
        byte[] jpgWithExif =
        [
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00, // APP0 JFIF
            0xFF, 0xE1, (byte)(app1Len >> 8), (byte)(app1Len & 0xFF), .. app1Payload, // APP1 EXIF
            0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00, // SOS
            .. new byte[16384],
            0xFF, 0xD9 // EOI
        ];
        _validJpegWithExif = CreateFormFile("photo.jpg", jpgWithExif);

        // 3. SVG propre (~4 Ko)
        var sb = new StringBuilder("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 100\">");
        for (int i = 0; i < 60; i++)
            sb.Append($"<circle cx=\"{i}\" cy=\"{i}\" r=\"10\" fill=\"#123456\" />");
        sb.Append("</svg>");
        _validSvg = CreateFormFile("icon.svg", Encoding.UTF8.GetBytes(sb.ToString()));

        // 4. SVG piégé (pour benchmark de nettoyage)
        _dirtySvg = CreateFormFile("dirty.svg",
            "<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"><script>evil()</script><circle cx=\"5\" cy=\"5\" r=\"4\"/></svg>"u8.ToArray());

        // 5. CSV avec formules (pour benchmark de nettoyage)
        _dirtyCsv = CreateFormFile("export.csv",
            "Name,Amount,Formula\nAlice,100,=1+1\nBob,200,+CMD\nCharlie,300,Normal\n"u8.ToArray());

        // 6. XLSX OpenXML valide
        using (var ms = new MemoryStream())
        {
            using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(archive, "[Content_Types].xml", "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"></Types>"u8);
                WriteEntry(archive, "xl/workbook.xml", "<workbook></workbook>"u8);
                WriteEntry(archive, "xl/worksheets/sheet1.xml", "<worksheet><sheetData/></worksheet>"u8);
            }
            _validXlsx = CreateFormFile("report.xlsx", ms.ToArray());
        }

        // 7. DOCX contenant une macro VBA cachée (rejet anti-macro)
        using (var ms = new MemoryStream())
        {
            using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                WriteEntry(archive, "[Content_Types].xml", "<Types/>"u8);
                WriteEntry(archive, "word/document.xml", "<w:document/>"u8);
                WriteEntry(archive, "word/vbaProject.bin", "MZ_VBA_PAYLOAD"u8);
            }
            _macroDocx = CreateFormFile("macro.docx", ms.ToArray());
        }

        // 8. PDF avec JavaScript caché dans un flux compressé /FlateDecode
        using (var compressed = new MemoryStream())
        {
            using (var zlib = new ZLibStream(compressed, CompressionLevel.Fastest, leaveOpen: true))
            {
                zlib.Write("1 0 obj << /OpenAction << /S /JavaScript /JS (alert(1)) >> >> endobj"u8);
            }

            byte[] header = "%PDF-1.7\n1 0 obj << /Filter /FlateDecode >>\nstream\n"u8.ToArray();
            byte[] footer = "\nendstream\nendobj\n%%EOF"u8.ToArray();
            _flateJsPdf = CreateFormFile("trapped.pdf", [.. header, .. compressed.ToArray(), .. footer]);
        }

        // 9. Exécutable Windows (MZ) renommé en .png
        byte[] exeBytes = [0x4D, 0x5A, 0x90, 0x00, .. new byte[1024]];
        _spoofedExeAsPng = CreateFormFile("malware.png", exeBytes);

        // 10. Format personnalisé SQLite
        byte[] sqliteBytes = [.. "SQLite format 3\0"u8, .. new byte[1024]];
        _customSqlite = CreateFormFile("backup.sqlite", sqliteBytes);
    }

    // =========================================================================
    // 1. VITESSE PURE & ZÉRO ALLOCATION
    // =========================================================================

    [Benchmark(Baseline = true)]
    public bool IsPng_Direct()
        => _validPng.IsPng();

    [Benchmark]
    public bool HasValidFileName_Simd()
        => _validPng.HasValidFileName();

    [Benchmark]
    public string ToRandomFileName_GuidV7_Stackalloc()
        => _validPng.ToRandomFileName(useGuidV7: true);

    [Benchmark]
    public FileValidationStatus ValidatePolicy_CustomFormat_Precompiled()
        => _customSqlite.ValidateWithPolicy("CustomSqlite");

    [Benchmark]
    public FileValidationStatus ValidatePolicy_Png_PixelFloodAndFileName()
        => _validPng.ValidateWithPolicy(_pngHardenedPolicy);

    [Benchmark]
    public FileValidationStatus ValidatePolicy_Jpeg_WithTrailerCheck()
        => _validJpegWithExif.ValidateWithPolicy("Avatar");

    // =========================================================================
    // 2. PROTECTION ACTIVE (REJET D'ATTAQUES & SCAN PROFOND)
    // =========================================================================

    [Benchmark]
    public FileValidationStatus Reject_SpoofedExeAsPng_FastReject()
        => _spoofedExeAsPng.ValidateWithPolicy("Avatar");

    [Benchmark]
    public FileValidationStatus Reject_Pdf_FlateCompressedJs()
        => _flateJsPdf.ValidateWithPolicy(_pdfPolicy);

    [Benchmark]
    public FileValidationStatus Reject_Docx_HiddenVbaMacro()
        => _macroDocx.ValidateWithPolicy(_docxPolicy);

    [Benchmark]
    public FileValidationStatus ValidatePolicy_Svg_SimdXssScan()
        => _validSvg.ValidateWithPolicy("Avatar");

    [Benchmark]
    public FileValidationStatus ValidatePolicy_Xlsx_OpenXmlAndZipBombCheck()
        => _validXlsx.ValidateWithPolicy("Spreadsheet");

    // =========================================================================
    // 3. NETTOYAGE AUTOMATIQUE & AUDIT (SANITIZATION + SHA-256)
    // =========================================================================

    [Benchmark]
    public bool Sanitize_DirtyCsv_BulkCopy()
    {
        if (_dirtyCsv.IsCsv(out var clean))
        {
            clean!.Dispose();
            return true;
        }
        return false;
    }

    [Benchmark]
    public bool Sanitize_Jpeg_StripExifGps_ZeroReencode()
    {
        if (_validJpegWithExif.IsJpg(out var clean))
        {
            clean!.Dispose();
            return true;
        }
        return false;
    }

    [Benchmark]
    public bool Sanitize_DirtySvg_FullXmlRebuild()
    {
        if (_dirtySvg.IsSvg(out var clean))
        {
            clean!.Dispose();
            return true;
        }
        return false;
    }

    [Benchmark]
    public string? Validate_Png_WithSha256AndRandomName()
    {
        var result = _validPng.SanitizeAndValidate(_pngAuditPolicy);
        result.Stream.Dispose();
        return result.Sha256Hash;
    }

    private static IFormFile CreateFormFile(string fileName, byte[] data)
        => new FormFile(new MemoryStream(data), 0, data.Length, "file", fileName);

    private static void WriteEntry(ZipArchive archive, string path, ReadOnlySpan<byte> content)
    {
        var entry = archive.CreateEntry(path, CompressionLevel.Fastest);
        using var s = entry.Open();
        s.Write(content);
    }
}
