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
public sealed class FileGuardSecurityHardeningTests : IDisposable
{
    public FileGuardSecurityHardeningTests()
    {
        FilePolicyRegistry.Reset();
    }

    public void Dispose()
    {
        FilePolicyRegistry.Reset();
    }

    // =========================================================================
    // 1. AUTO-PROTECTION : BOMBE PDF MULTI-FLUX
    // =========================================================================

    [Fact]
    public void ValidateWithPolicy_PdfWithTooManyCompressedStreams_ReturnsZipBombWithoutThrowing()
    {
        var policy = FileValidationPolicy.Create()
            .AllowDocuments(DocumentFormat.Pdf)
            .Build();

        // Générer un flux zlib valide minuscule
        byte[] compressedChunk;
        using (var ms = new MemoryStream())
        {
            using (var z = new ZLibStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                z.Write("hello"u8);
            compressedChunk = ms.ToArray();
        }

        // Construire un PDF contenant 120 flux /FlateDecode (> limite interne de 100)
        using var pdf = new MemoryStream();
        pdf.Write("%PDF-1.7\n"u8);
        for (int i = 0; i < 120; i++)
        {
            pdf.Write("1 0 obj << /Filter /FlateDecode >>\nstream\n"u8);
            pdf.Write(compressedChunk);
            pdf.Write("\nendstream\nendobj\n"u8);
        }
        pdf.Write("%%EOF\n"u8);

        var file = TestFileFactory.CreateFromBytes("multistream_bomb.pdf", pdf.ToArray());
        var status = file.ValidateWithPolicy(policy);

        Assert.Equal(FileValidationStatus.ZipBomb, status);
    }

    // =========================================================================
    // 2. AUTO-PROTECTION : IMBRICATION PROFONDE XML / SVG
    // =========================================================================

    [Fact]
    public async Task SanitizeAndValidateSvgAsync_DeeplyNestedXml_RejectedCleanlyWithoutException()
    {
        var sb = new StringBuilder();
        sb.Append("<svg xmlns=\"http://www.w3.org/2000/svg\">");
        for (int i = 0; i < 200; i++)
            sb.Append("<g>");
        sb.Append("<rect width=\"1\" height=\"1\"/>");
        for (int i = 0; i < 200; i++)
            sb.Append("</g>");
        sb.Append("</svg>");

        var file = TestFileFactory.CreateFromText("deep.svg", sb.ToString());
        var result = await file.SanitizeAndValidateSvgAsync();

        Assert.False(result.IsValid);
        Assert.Equal(FileValidationStatus.InvalidContentStructure, result.Status);
    }

    // =========================================================================
    // 3. ANTI-PIXEL FLOOD (DIMENSIONS D'IMAGES : PNG, JPEG, GIF, BMP, WEBP)
    // =========================================================================

    [Fact]
    public async Task WithMaxImageDimensions_BlocksPixelFloodImagesAndAllowsNormalOnes()
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png | ImageFormat.Jpg | ImageFormat.Gif | ImageFormat.Bmp | ImageFormat.Webp)
            .WithMaxImageDimensions(maxWidth: 4000, maxHeight: 4000)
            .Build();

        // PNG 60000 x 60000 (bombe d'image de quelques octets)
        byte[] giantPng = CreatePngHeader(60_000, 60_000);
        Assert.Equal(FileValidationStatus.ImageDimensionsTooLarge,
            await TestFileFactory.CreateFromBytes("giant.png", giantPng).ValidateWithPolicyAsync(policy));

        // PNG 800 x 600 (valide)
        byte[] okPng = CreatePngHeader(800, 600);
        Assert.Equal(FileValidationStatus.Valid,
            await TestFileFactory.CreateFromBytes("ok.png", okPng).ValidateWithPolicyAsync(policy));

        // GIF 5000 x 5000 (rejeté)
        byte[] giantGif = [(byte)'G', (byte)'I', (byte)'F', (byte)'8', (byte)'9', (byte)'a', 0x88, 0x13, 0x88, 0x13];
        Assert.Equal(FileValidationStatus.ImageDimensionsTooLarge,
            TestFileFactory.CreateFromBytes("giant.gif", giantGif).ValidateWithPolicy(policy));

        // BMP 5000 x 100 (rejeté)
        byte[] giantBmp = new byte[30];
        giantBmp[0] = 0x42; giantBmp[1] = 0x4D;
        BinaryPrimitives.WriteInt32LittleEndian(giantBmp.AsSpan(18, 4), 5000);
        BinaryPrimitives.WriteInt32LittleEndian(giantBmp.AsSpan(22, 4), 100);
        Assert.Equal(FileValidationStatus.ImageDimensionsTooLarge,
            TestFileFactory.CreateFromBytes("giant.bmp", giantBmp).ValidateWithPolicy(policy));

        // JPEG avec marqueur SOF0 (0xC0) déclarant 10000 x 8000 (rejeté)
        byte[] giantJpg =
        [
            0xFF, 0xD8,
            0xFF, 0xC0, 0x00, 0x0B, 0x08,
            0x1F, 0x40, // height = 8000
            0x27, 0x10, // width = 10000
            0x03, 0x01, 0x11, 0x00,
            0xFF, 0xD9
        ];
        Assert.Equal(FileValidationStatus.ImageDimensionsTooLarge,
            await TestFileFactory.CreateFromBytes("giant.jpg", giantJpg).ValidateWithPolicyAsync(policy));
    }

    // =========================================================================
    // 4. FUZZING / ROBUSTESSE : JAMAIS D'EXCEPTION NON GÉRÉE
    // =========================================================================

    [Fact]
    public async Task Fuzzing_RandomAndTruncatedInputs_NeverThrowsUnhandledException()
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages()
            .AllowDocuments()
            .AllowAudios()
            .AllowVideos()
            .AllowArchives()
            .WithMaxImageDimensions(4096, 4096)
            .WithSanitization()
            .Build();

        string[] extensions = ["png", "jpg", "svg", "xml", "csv", "json", "pdf", "docx", "zip", "tar", "opus", "avif"];
        var rng = new Random(42);

        foreach (string ext in extensions)
        {
            for (int size = 1; size <= 64; size += 7)
            {
                byte[] garbage = new byte[size];
                rng.NextBytes(garbage);
                var file = TestFileFactory.CreateFromBytes($"fuzz.{ext}", garbage);

                // Ne doit jamais lever d'exception, toujours retourner un code de statut propre
                var status = file.ValidateWithPolicy(policy);
                Assert.True(Enum.IsDefined(status));

                var sanitized = await file.SanitizeAndValidateAsync(policy);
                Assert.True(Enum.IsDefined(sanitized.Status));
                await sanitized.Stream.DisposeAsync();
            }
        }
    }

    private static byte[] CreatePngHeader(int width, int height)
    {
        byte[] png = new byte[33];
        ReadOnlySpan<byte> sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        sig.CopyTo(png);
        BinaryPrimitives.WriteUInt32BigEndian(png.AsSpan(8, 4), 13);
        "IHDR"u8.CopyTo(png.AsSpan(12, 4));
        BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(16, 4), width);
        BinaryPrimitives.WriteInt32BigEndian(png.AsSpan(20, 4), height);
        return png;
    }
}
