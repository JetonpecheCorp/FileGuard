using System.Buffers.Binary;
using System.Diagnostics.Metrics;
using System.Formats.Tar;
using System.IO.Compression;
using FileGuard.Abstractions;
using FileGuard.Extensions;
using FileGuard.Internal;
using FileGuard.Policies;
using FileGuard.Tests.Helpers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FileGuard.Tests;

[Collection("FilePolicyRegistry")]
public sealed class FileGuardAdvancedProtectionTests : IDisposable
{
    public FileGuardAdvancedProtectionTests() => FilePolicyRegistry.Reset();
    public void Dispose() => FilePolicyRegistry.Reset();

    // =========================================================================
    // 1. GZIP BOMB & TAR SLIP / SYMLINK PROTECTION
    // =========================================================================

    [Fact]
    public void ValidateWithPolicy_GzipBomb_ReturnsZipBomb()
    {
        var policy = FileValidationPolicy.Create()
            .AllowArchives(ArchiveFormat.Gzip)
            .WithArchiveLimits(maxUncompressedSize: FileSize.FromKilobytes(64))
            .Build();

        using var ms = new MemoryStream();
        using (var gzip = new GZipStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            gzip.Write(new byte[256 * 1024]); // 256 Ko de zéros -> très compressé, dépasse 64 Ko
        }

        var gzFile = TestFileFactory.CreateFromBytes("bomb.gz", ms.ToArray());
        Assert.Equal(FileValidationStatus.ZipBomb, gzFile.ValidateWithPolicy(policy));
    }

    [Fact]
    public void ValidateWithPolicy_ValidGzip_ReturnsValid()
    {
        var policy = FileValidationPolicy.Create()
            .AllowArchives(ArchiveFormat.Gzip)
            .Build();

        using var ms = new MemoryStream();
        using (var gzip = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
        {
            gzip.Write("Hello FileGuard GZIP!"u8);
        }

        var gzFile = TestFileFactory.CreateFromBytes("ok.gz", ms.ToArray());
        Assert.Equal(FileValidationStatus.Valid, gzFile.ValidateWithPolicy(policy));
    }

    [Fact]
    public void ValidateWithPolicy_TarWithPathTraversalOrDangerousSymlink_ReturnsInvalidContentStructure()
    {
        var policy = FileValidationPolicy.Create()
            .AllowArchives(ArchiveFormat.Tar)
            .Build();

        using var msTraversal = new MemoryStream();
        using (var writer = new TarWriter(msTraversal, TarEntryFormat.Ustar, leaveOpen: true))
        {
            var entry = new UstarTarEntry(TarEntryType.RegularFile, "../../etc/cron.d/pwn")
            {
                DataStream = new MemoryStream("evil"u8.ToArray())
            };
            writer.WriteEntry(entry);
        }
        var tarTraversal = TestFileFactory.CreateFromBytes("slip.tar", msTraversal.ToArray());
        Assert.Equal(FileValidationStatus.InvalidContentStructure, tarTraversal.ValidateWithPolicy(policy));

        using var msSymlink = new MemoryStream();
        using (var writer = new TarWriter(msSymlink, TarEntryFormat.Ustar, leaveOpen: true))
        {
            var sym = new UstarTarEntry(TarEntryType.SymbolicLink, "link.txt")
            {
                LinkName = "/etc/passwd"
            };
            writer.WriteEntry(sym);
        }
        var tarSymlink = TestFileFactory.CreateFromBytes("symlink.tar", msSymlink.ToArray());
        Assert.Equal(FileValidationStatus.InvalidContentStructure, tarSymlink.ValidateWithPolicy(policy));
    }

    // =========================================================================
    // 2. FICHIERS CHIFFRÉS (PDF /Encrypt & ZIP BIT 0)
    // =========================================================================

    [Fact]
    public void ValidateWithPolicy_EncryptedPdf_ReturnsEncryptedFileNotAllowed()
    {
        var policy = FileValidationPolicy.Create()
            .AllowDocuments(DocumentFormat.Pdf)
            .Build();

        var encryptedPdf = TestFileFactory.CreateFromText("secret.pdf", "%PDF-1.7\ntrailer << /Size 2 /Encrypt 1 0 R >>\n%%EOF");
        Assert.Equal(FileValidationStatus.EncryptedFileNotAllowed, encryptedPdf.ValidateWithPolicy(policy));
    }

    [Fact]
    public void ValidateWithPolicy_EncryptedZip_ReturnsEncryptedFileNotAllowed()
    {
        var policy = FileValidationPolicy.Create()
            .AllowArchives(ArchiveFormat.Zip)
            .Build();

        // Créer un ZIP normal puis activer le bit 0 (chiffré) dans son Local File Header (offset 6)
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var e = archive.CreateEntry("secret.txt");
            using var s = e.Open();
            s.Write("secret"u8);
        }

        byte[] zipBytes = ms.ToArray();
        zipBytes[6] |= 0x01; // General Purpose Bit Flag bit 0 = Encrypted

        var encryptedZip = TestFileFactory.CreateFromBytes("locked.zip", zipBytes);
        Assert.Equal(FileValidationStatus.EncryptedFileNotAllowed, encryptedZip.ValidateWithPolicy(policy));
    }

    // =========================================================================
    // 3. DIMENSIONS TIFF & AVIF/HEIC (ANTI-PIXEL FLOOD)
    // =========================================================================

    [Fact]
    public void ValidateWithPolicy_OversizedTiffAndAvif_ReturnsImageDimensionsTooLarge()
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Tiff | ImageFormat.Avif)
            .WithMaxImageDimensions(1000, 1000)
            .Build();

        // TIFF Little-Endian minimal : IFD @ offset 8 avec 2 entrées (Width=5000, Height=5000)
        byte[] tiff = new byte[64];
        tiff[0] = 0x49; tiff[1] = 0x49; tiff[2] = 0x2A; tiff[3] = 0x00;
        BinaryPrimitives.WriteUInt32LittleEndian(tiff.AsSpan(4, 4), 8); // IFD offset = 8
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(8, 2), 2); // 2 entries
        // Entry 1: Tag 0x0100 (Width), Type 4 (LONG), Count 1, Value 5000
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(10, 2), 0x0100);
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(12, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(tiff.AsSpan(14, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(tiff.AsSpan(18, 4), 5000);
        // Entry 2: Tag 0x0101 (Height), Type 4 (LONG), Count 1, Value 5000
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(22, 2), 0x0101);
        BinaryPrimitives.WriteUInt16LittleEndian(tiff.AsSpan(24, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(tiff.AsSpan(26, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(tiff.AsSpan(30, 4), 5000);

        var tiffFile = TestFileFactory.CreateFromBytes("huge.tiff", tiff);
        Assert.Equal(FileValidationStatus.ImageDimensionsTooLarge, tiffFile.ValidateWithPolicy(policy));

        // AVIF minimal : box ftyp + box ispe (Width=8000, Height=6000)
        byte[] avif = new byte[128];
        "ftypavif"u8.CopyTo(avif.AsSpan(4, 8));
        "ispe"u8.CopyTo(avif.AsSpan(72, 4)); // au-delà des 64 premiers octets !
        BinaryPrimitives.WriteUInt32BigEndian(avif.AsSpan(80, 4), 8000);
        BinaryPrimitives.WriteUInt32BigEndian(avif.AsSpan(84, 4), 6000);

        var avifFile = TestFileFactory.CreateFromBytes("huge.avif", avif);
        Assert.Equal(FileValidationStatus.ImageDimensionsTooLarge, avifFile.ValidateWithPolicy(policy));
    }

    // =========================================================================
    // 4. LIMITES DE LOT (WithBatchLimits)
    // =========================================================================

    [Fact]
    public void ValidateAllWithPolicy_ExceedingMaxBatchFilesOrTotalSize_ReturnsBatchLimitExceeded()
    {
        var countPolicy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .WithBatchLimits(maxFiles: 2)
            .Build();

        IFormFile[] threeFiles =
        [
            TestFileFactory.CreateValidPng("1.png"),
            TestFileFactory.CreateValidPng("2.png"),
            TestFileFactory.CreateValidPng("3.png")
        ];

        var countResult = threeFiles.ValidateAllWithPolicy(countPolicy);
        Assert.False(countResult.IsValid);
        Assert.Equal(FileValidationStatus.BatchLimitExceeded, countResult.Status);

        var totalSizePolicy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .WithBatchLimits(maxTotalSize: FileSize.FromBytes(60))
            .Build();

        IFormFile[] twoFiles =
        [
            TestFileFactory.CreateValidPng("1.png", extraPaddingBytes: 32), // 40 B
            TestFileFactory.CreateValidPng("2.png", extraPaddingBytes: 32)  // 40 B -> total 80 B > 60 B
        ];

        var sizeResult = twoFiles.ValidateAllWithPolicy(totalSizePolicy);
        Assert.False(sizeResult.IsValid);
        Assert.Equal(FileValidationStatus.BatchLimitExceeded, sizeResult.Status);
    }

    // =========================================================================
    // 5. BYTE[] / READONLYMEMORY<BYTE> & PRESETS & HISTOGRAMME OTEL
    // =========================================================================

    [Fact]
    public void ByteArrayAndReadOnlyMemory_WithPresets_ValidatesCleanly()
    {
        byte[] pngHeader = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] iend = [0x00, 0x00, 0x00, 0x00, (byte)'I', (byte)'E', (byte)'N', (byte)'D', 0xAE, 0x42, 0x60, 0x82];
        byte[] validPng = [.. pngHeader, .. iend];

        var resBytes = validPng.ValidateWithPolicy("avatar.png", FileGuardPresets.StrictAvatars());
        using var _1 = resBytes.Stream;
        Assert.True(resBytes.IsValid);
        Assert.NotNull(resBytes.RandomFileName);
        Assert.EndsWith(".png", resBytes.RandomFileName!, StringComparison.Ordinal);

        ReadOnlyMemory<byte> mem = validPng;
        var resMem = mem.ValidateWithPolicy("photo.png", FileGuardPresets.WebImages());
        using var _2 = resMem.Stream;
        Assert.True(resMem.IsValid);
    }

    [Fact]
    public void Metrics_RecordsValidationDurationHistogram()
    {
        var durations = new List<double>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == FileGuardMetrics.MeterName
                && instrument.Name == FileGuardMetrics.ValidationDurationHistogramName)
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>((instrument, measurement, tags, state) =>
        {
            durations.Add(measurement);
        });
        listener.Start();

        var png = TestFileFactory.CreateValidPng("ok.png");
        Assert.True(png.IsPng());
        Assert.NotEmpty(durations);
        Assert.All(durations, d => Assert.True(d >= 0));
    }

    // =========================================================================
    // 6. ANTI-POLYGLOTTE PNG, ANTI-EXÉCUTABLES/IMBRIQUÉS ZIP/TAR, PROBLEM DETAILS
    // =========================================================================

    [Fact]
    public void ValidateWithPolicy_PngWithTrailingPolyglotAfterIend_ReturnsInvalidContentStructure()
    {
        var policy = FileValidationPolicy.Create().AllowImages(ImageFormat.Png).Build();

        byte[] pngHeader = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        byte[] iend = [0x00, 0x00, 0x00, 0x00, (byte)'I', (byte)'E', (byte)'N', (byte)'D', 0xAE, 0x42, 0x60, 0x82];
        byte[] cleanPng = [.. pngHeader, .. iend];
        byte[] polyglotPng = [.. pngHeader, .. iend, .. "<?php system($_GET['c']); ?>"u8];

        Assert.Equal(FileValidationStatus.Valid, TestFileFactory.CreateFromBytes("clean.png", cleanPng).ValidateWithPolicy(policy));
        Assert.Equal(FileValidationStatus.InvalidContentStructure, TestFileFactory.CreateFromBytes("poly.png", polyglotPng).ValidateWithPolicy(policy));
    }

    [Fact]
    public void ValidateWithPolicy_ZipOrTarWithExecutableOrNestedArchive_ReturnsDangerousContentDetected()
    {
        var policy = FileValidationPolicy.Create()
            .AllowArchives(ArchiveFormat.Zip | ArchiveFormat.Tar)
            .Build();

        var zipWithExe = TestFileFactory.CreateZipArchive("dropper.zip", ("payload.exe", "MZ"u8.ToArray()));
        var zipWithNestedZip = TestFileFactory.CreateZipArchive("nested.zip", ("inner.zip", "PK\x03\x04"u8.ToArray()));

        Assert.Equal(FileValidationStatus.DangerousContentDetected, zipWithExe.ValidateWithPolicy(policy));
        Assert.Equal(FileValidationStatus.DangerousContentDetected, zipWithNestedZip.ValidateWithPolicy(policy));

        using var tarMs = new MemoryStream();
        using (var writer = new TarWriter(tarMs, TarEntryFormat.Ustar, leaveOpen: true))
        {
            var entry = new UstarTarEntry(TarEntryType.RegularFile, "install.sh")
            {
                DataStream = new MemoryStream("#!/bin/sh\nrm -rf /"u8.ToArray())
            };
            writer.WriteEntry(entry);
        }
        var tarWithSh = TestFileFactory.CreateFromBytes("script.tar", tarMs.ToArray());
        Assert.Equal(FileValidationStatus.DangerousContentDetected, tarWithSh.ValidateWithPolicy(policy));
    }

    [Fact]
    public async Task MinimalApiEndpointFilter_WithUseProblemDetails_ReturnsRfc7807ProblemJson()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddFileGuard(options => options
            .UseProblemDetails()
            .AddPolicy("PngOnly", p => p.AllowImages(ImageFormat.Png)));

        await using var app = builder.Build();
        app.MapPost("/upload-pd", () => Results.Ok()).AddFileGuard("PngOnly");

        var endpoint = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .Single();

        var httpContext = new DefaultHttpContext
        {
            RequestServices = app.Services,
            Response = { Body = new MemoryStream() }
        };
        var fakePng = TestFileFactory.CreateFromBytes("bad.png", [0x4D, 0x5A, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00]);
        httpContext.Request.Form = new FormCollection([], new FormFileCollection { fakePng });

        await endpoint.RequestDelegate!(httpContext);

        Assert.Equal(StatusCodes.Status400BadRequest, httpContext.Response.StatusCode);
        Assert.StartsWith("application/problem+json", httpContext.Response.ContentType, StringComparison.OrdinalIgnoreCase);

        httpContext.Response.Body.Position = 0;
        string body = await new StreamReader(httpContext.Response.Body).ReadToEndAsync();
        Assert.Contains("\"errorCode\":\"InvalidSignature\"", body);
        Assert.Contains("\"title\":\"File validation failed\"", body);
    }
}
