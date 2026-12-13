using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using FileGuard.Abstractions;
using FileGuard.Extensions;
using FileGuard.Policies;
using FileGuard.Tests.Helpers;
using Xunit;

namespace FileGuard.Tests;

[Collection("FilePolicyRegistry")]
public sealed class FileGuardOpenDocumentAndWebpTests : IDisposable
{
    public FileGuardOpenDocumentAndWebpTests() => FilePolicyRegistry.Reset();
    public void Dispose() => FilePolicyRegistry.Reset();

    [Fact]
    public async Task OpenDocument_WithBasicMacros_RejectedByDefault_AndCleanedWhenSanitized()
    {
        var dirtyOdt = TestFileFactory.CreateZipArchive("macro.odt",
            ("mimetype", "application/vnd.oasis.opendocument.text"u8.ToArray()),
            ("content.xml", "<office:document-content>Hello</office:document-content>"u8.ToArray()),
            ("Basic/Standard/Module1.xml", "<script:module>Shell(\"calc.exe\")</script:module>"u8.ToArray()),
            ("Scripts/python/evil.py", "import os"u8.ToArray()));

        var policy = FileValidationPolicy.Create().AllowDocuments(DocumentFormat.Odt).Build();
        Assert.Equal(FileValidationStatus.DangerousContentDetected, dirtyOdt.ValidateWithPolicy(policy));
        Assert.False(dirtyOdt.IsOdt());

        // Nettoyage asynchrone
        var clean = await dirtyOdt.SanitizeAndValidateOdtAsync();
        Assert.True(clean.IsValid);

        using var archive = new ZipArchive(clean.Stream, ZipArchiveMode.Read, leaveOpen: false);
        Assert.Null(archive.GetEntry("Basic/Standard/Module1.xml"));
        Assert.Null(archive.GetEntry("Scripts/python/evil.py"));
        Assert.NotNull(archive.GetEntry("mimetype"));
        Assert.NotNull(archive.GetEntry("content.xml"));

        // One-shot synchrone
        Assert.True(dirtyOdt.IsOdt(out Stream? syncClean));
        Assert.NotNull(syncClean);
        syncClean!.Dispose();
    }

    [Fact]
    public async Task Webp_SanitizeStripsExifAndXmpChunks_AndUpdatesRiffSize()
    {
        // Construire un WebP étendu (VP8X avec bits EXIF 0x08 + XMP 0x04, un chunk VP8 , EXIF, XMP )
        byte[] vp8xData = [0x0C, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x09, 0x00, 0x00]; // 10x10, EXIF+XMP flags
        byte[] vp8Data = [0x01, 0x02, 0x03, 0x04];
        byte[] exifData = "SECRET_GPS_COORDS"u8.ToArray(); // longueur impaire (17) -> padding 1 octet
        byte[] xmpData = "<x:xmpmeta>Private</x:xmpmeta>"u8.ToArray();

        using var ms = new MemoryStream();
        ms.Write("RIFF"u8);
        ms.Write([0, 0, 0, 0]);
        ms.Write("WEBP"u8);
        WriteRiffChunk(ms, "VP8X", vp8xData);
        WriteRiffChunk(ms, "VP8 ", vp8Data);
        WriteRiffChunk(ms, "EXIF", exifData);
        WriteRiffChunk(ms, "XMP ", xmpData);

        byte[] raw = ms.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(raw.AsSpan(4, 4), (uint)(raw.Length - 8));

        var file = TestFileFactory.CreateFromBytes("photo.webp", raw);
        var result = await file.SanitizeAndValidateWebpAsync();

        Assert.True(result.IsValid);

        using var outMs = new MemoryStream();
        await result.Stream.CopyToAsync(outMs);
        byte[] cleaned = outMs.ToArray();
        string ascii = Encoding.ASCII.GetString(cleaned);

        Assert.DoesNotContain("SECRET_GPS_COORDS", ascii, StringComparison.Ordinal);
        Assert.DoesNotContain("xmpmeta", ascii, StringComparison.Ordinal);
        Assert.Contains("VP8X", ascii, StringComparison.Ordinal);
        Assert.Contains("VP8 ", ascii, StringComparison.Ordinal);

        // Vérifier que les bits EXIF (0x08) et XMP (0x04) de VP8X sont bien remis à 0
        Assert.Equal(0x00, cleaned[20] & 0x0C);
        // Vérifier que la taille RIFF correspond exactement à la taille finale - 8
        Assert.Equal((uint)(cleaned.Length - 8), BinaryPrimitives.ReadUInt32LittleEndian(cleaned.AsSpan(4, 4)));

        // One-shot synchrone
        Assert.True(file.IsWebp(out Stream? syncClean));
        Assert.NotNull(syncClean);
        syncClean!.Dispose();
    }

    private static void WriteRiffChunk(MemoryStream ms, string fourCc, byte[] data)
    {
        ms.Write(Encoding.ASCII.GetBytes(fourCc));
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(len, (uint)data.Length);
        ms.Write(len);
        ms.Write(data);
        if ((data.Length & 1) == 1)
            ms.WriteByte(0x00);
    }
}
