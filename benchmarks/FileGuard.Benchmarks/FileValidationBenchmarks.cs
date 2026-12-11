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
    private IFormFile _validJpeg = null!;
    private IFormFile _validSvg = null!;
    private IFormFile _validXlsx = null!;
    private IFormFile _spoofedExeAsPng = null!;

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
        });

        // 1. PNG valide (8 Ko)
        byte[] pngHeader = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] pngBytes = [.. pngHeader, .. new byte[8192]];
        _validPng = CreateFormFile("avatar.png", pngBytes);

        // 2. JPEG valide avec marqueur EOI FF D9 (16 Ko)
        byte[] jpgHeader = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        byte[] jpgTrailer = [0xFF, 0xD9];
        byte[] jpgBytes = [.. jpgHeader, .. new byte[16384], .. jpgTrailer];
        _validJpeg = CreateFormFile("photo.jpg", jpgBytes);

        // 3. SVG propre (~4 Ko)
        var sb = new StringBuilder("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 100 100\">");
        for (int i = 0; i < 60; i++)
            sb.Append($"<circle cx=\"{i}\" cy=\"{i}\" r=\"10\" fill=\"#123456\" />");
        sb.Append("</svg>");
        _validSvg = CreateFormFile("icon.svg", Encoding.UTF8.GetBytes(sb.ToString()));

        // 4. XLSX OpenXML valide
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteEntry(archive, "[Content_Types].xml", "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"></Types>"u8);
            WriteEntry(archive, "xl/workbook.xml", "<workbook></workbook>"u8);
            WriteEntry(archive, "xl/worksheets/sheet1.xml", "<worksheet><sheetData/></worksheet>"u8);
        }
        _validXlsx = CreateFormFile("report.xlsx", ms.ToArray());

        // 5. Exécutable Windows (MZ) renommé en .png
        byte[] exeBytes = [0x4D, 0x5A, 0x90, 0x00, .. new byte[1024]];
        _spoofedExeAsPng = CreateFormFile("malware.png", exeBytes);
    }

    [Benchmark(Baseline = true)]
    public bool IsPng_Direct()
        => _validPng.IsPng();

    [Benchmark]
    public FileValidationStatus ValidatePolicy_SpoofedExeAsPng_FastReject()
        => _spoofedExeAsPng.ValidateWithPolicy("Avatar");

    [Benchmark]
    public FileValidationStatus ValidatePolicy_Jpeg_WithTrailerCheck()
        => _validJpeg.ValidateWithPolicy("Avatar");

    [Benchmark]
    public FileValidationStatus ValidatePolicy_Svg_SimdXssScan()
        => _validSvg.ValidateWithPolicy("Avatar");

    [Benchmark]
    public FileValidationStatus ValidatePolicy_Xlsx_OpenXmlAndZipBombCheck()
        => _validXlsx.ValidateWithPolicy("Spreadsheet");

    private static IFormFile CreateFormFile(string fileName, byte[] data)
        => new FormFile(new MemoryStream(data), 0, data.Length, "file", fileName);

    private static void WriteEntry(ZipArchive archive, string path, ReadOnlySpan<byte> content)
    {
        var entry = archive.CreateEntry(path, CompressionLevel.Fastest);
        using var s = entry.Open();
        s.Write(content);
    }
}
