using FileGuard.Abstractions;
using FileGuard.Extensions;
using FileGuard.Policies;
using FileGuard.Tests.Helpers;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FileGuard.Tests;

[Collection("FilePolicyRegistry")]
public sealed class FileGuardExtendedTests : IDisposable
{
    public FileGuardExtendedTests()
    {
        FilePolicyRegistry.Reset();
    }

    public void Dispose()
    {
        FilePolicyRegistry.Reset();
    }

    // =========================================================================
    // 1. NOUVEAUX FORMATS D'IMAGE (AVIF, TIFF)
    // =========================================================================

    [Fact]
    public async Task NewImageFormats_AvifAndTiff_ValidateSuccessfully()
    {
        byte[] avifBytes = [0x00, 0x00, 0x00, 0x1C, (byte)'f', (byte)'t', (byte)'y', (byte)'p', (byte)'a', (byte)'v', (byte)'i', (byte)'f', 0x00, 0x00, 0x00, 0x00];
        byte[] tiffLe = [0x49, 0x49, 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00];
        byte[] tiffBe = [0x4D, 0x4D, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08];

        var avif = TestFileFactory.CreateFromBytes("photo.avif", avifBytes);
        var tifLe = TestFileFactory.CreateFromBytes("scan.tif", tiffLe);
        var tifBe = TestFileFactory.CreateFromBytes("scan.tiff", tiffBe);

        Assert.True(avif.IsAvif());
        Assert.True(await avif.IsAvifAsync());
        Assert.True(tifLe.IsTiff());
        Assert.True(await tifBe.IsTiffAsync());
    }

    // =========================================================================
    // 2. NOUVEAUX FORMATS DOCUMENT (RTF, ODT, ODS, ODP)
    // =========================================================================

    [Fact]
    public async Task NewDocumentFormats_RtfAndOpenDocument_ValidateSuccessfully()
    {
        var rtf = TestFileFactory.CreateFromText("letter.rtf", @"{\rtf1\ansi Hello world}");
        var odt = TestFileFactory.CreateZipArchive("doc.odt",
            ("mimetype", "application/vnd.oasis.opendocument.text"u8.ToArray()),
            ("content.xml", "<office:document-content/>"u8.ToArray()));
        var ods = TestFileFactory.CreateZipArchive("sheet.ods",
            ("mimetype", "application/vnd.oasis.opendocument.spreadsheet"u8.ToArray()),
            ("content.xml", "<office:document-content/>"u8.ToArray()));
        var odp = TestFileFactory.CreateZipArchive("slides.odp",
            ("mimetype", "application/vnd.oasis.opendocument.presentation"u8.ToArray()),
            ("content.xml", "<office:document-content/>"u8.ToArray()));

        Assert.True(rtf.IsRtf());
        Assert.True(await rtf.IsRtfAsync());
        Assert.True(odt.IsOdt());
        Assert.True(await odt.IsOdtAsync());
        Assert.True(ods.IsOds());
        Assert.True(await ods.IsOdsAsync());
        Assert.True(odp.IsOdp());
        Assert.True(await odp.IsOdpAsync());
    }

    [Fact]
    public void OpenDocument_WrongMimeType_ReturnsInvalidContentStructure()
    {
        var policy = FileValidationPolicy.Create().AllowDocuments(DocumentFormat.Odt).Build();
        var fakeOdt = TestFileFactory.CreateZipArchive("fake.odt",
            ("mimetype", "application/vnd.oasis.opendocument.spreadsheet"u8.ToArray()),
            ("content.xml", "<office:document-content/>"u8.ToArray()));

        Assert.Equal(FileValidationStatus.InvalidContentStructure, fakeOdt.ValidateWithPolicy(policy));
    }

    // =========================================================================
    // 3. NOUVEAUX FORMATS AUDIO (AAC, OPUS)
    // =========================================================================

    [Fact]
    public async Task NewAudioFormats_AacAndOpus_ValidateAndRejectSpoofing()
    {
        byte[] aacBytes = [0xFF, 0xF1, 0x50, 0x80, 0x02, 0x1F, 0xFC, 0x00];
        var aac = TestFileFactory.CreateFromBytes("track.aac", aacBytes);
        Assert.True(aac.IsAac());
        Assert.True(await aac.IsAacAsync());

        byte[] opusBytes = new byte[40];
        "OggS"u8.CopyTo(opusBytes.AsSpan(0));
        "OpusHead"u8.CopyTo(opusBytes.AsSpan(28));
        var opus = TestFileFactory.CreateFromBytes("voice.opus", opusBytes);
        Assert.True(opus.IsOpus());
        Assert.True(await opus.IsOpusAsync());

        // Un flux Ogg sans en-tête OpusHead ne doit pas passer comme Opus
        byte[] oggNotOpus = new byte[40];
        "OggS"u8.CopyTo(oggNotOpus.AsSpan(0));
        "vorbis!!"u8.CopyTo(oggNotOpus.AsSpan(28));
        var fakeOpus = TestFileFactory.CreateFromBytes("fake.opus", oggNotOpus);
        Assert.False(fakeOpus.IsOpus());
    }

    // =========================================================================
    // 4. NOUVEAUX FORMATS ARCHIVE (ZIP, GZIP, TAR)
    // =========================================================================

    [Fact]
    public async Task NewArchiveFormats_ZipGzipTar_ValidateAndProtectZip()
    {
        var zip = TestFileFactory.CreateZipArchive("bundle.zip", ("readme.txt", "hello"u8.ToArray()));
        Assert.True(zip.IsZip());
        Assert.True(await zip.IsZipAsync());

        // Zip Slip dans un ZIP générique -> rejeté
        var zipSlip = TestFileFactory.CreateZipArchive("slip.zip", ("../../etc/passwd", "root"u8.ToArray()));
        var zipPolicy = FileValidationPolicy.Create().AllowArchives(ArchiveFormat.Zip).Build();
        Assert.Equal(FileValidationStatus.InvalidContentStructure, zipSlip.ValidateWithPolicy(zipPolicy));

        // GZIP valide
        using var gzMs = new MemoryStream();
        using (var gzip = new System.IO.Compression.GZipStream(gzMs, System.IO.Compression.CompressionLevel.Fastest, leaveOpen: true))
            gzip.Write("hello gzip"u8);
        var gz = TestFileFactory.CreateFromBytes("data.gz", gzMs.ToArray());
        Assert.True(gz.IsGzip());
        Assert.True(await gz.IsGzipAsync());

        // TAR valide (format Ustar)
        using var tarMs = new MemoryStream();
        using (var tarWriter = new System.Formats.Tar.TarWriter(tarMs, System.Formats.Tar.TarEntryFormat.Ustar, leaveOpen: true))
        {
            var entry = new System.Formats.Tar.UstarTarEntry(System.Formats.Tar.TarEntryType.RegularFile, "readme.txt")
            {
                DataStream = new MemoryStream("hello tar"u8.ToArray())
            };
            tarWriter.WriteEntry(entry);
        }
        var tar = TestFileFactory.CreateFromBytes("backup.tar", tarMs.ToArray());
        Assert.True(tar.IsTar());
        Assert.True(await tar.IsTarAsync());
    }

    // =========================================================================
    // 5. VALIDATION DU NOM DE FICHIER
    // =========================================================================

    [Theory]
    [InlineData("../evil.png")]
    [InlineData("folder/evil.png")]
    [InlineData("folder\\evil.png")]
    [InlineData("payload.exe.png")]
    [InlineData("shell.php.png")]
    [InlineData("bad?.png")]
    [InlineData("bad\0name.png")]
    [InlineData("trailingdot.png.")]
    public void ValidateWithPolicy_DangerousFileName_ReturnsInvalidFileName(string badName)
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .WithFileNameValidation()
            .Build();
        var file = TestFileFactory.CreateValidPng(badName);

        Assert.Equal(FileValidationStatus.InvalidFileName, file.ValidateWithPolicy(policy));
        Assert.False(file.HasValidFileName());
    }

    [Fact]
    public void HasValidFileName_ExtensionOnIFormFile_ValidatesDirectly()
    {
        var valid = TestFileFactory.CreateValidPng("report.2026.png");
        var tooLong = TestFileFactory.CreateValidPng("very_long_avatar_name.png");
        Microsoft.AspNetCore.Http.IFormFile? nullFile = null;

        Assert.True(valid.HasValidFileName());
        Assert.False(tooLong.HasValidFileName(maxLength: 10));
        Assert.False(nullFile.HasValidFileName());
    }

    [Fact]
    public async Task ValidateWithPolicy_FileNameIgnoredByDefault_AndValidatedWhenEnabledOnNonSeekableStream()
    {
        // Par défaut, le nom de fichier n'est pas bloquant (seule l'extension + contenu comptent)
        var defaultPolicy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .Build();

        var doubleExt = TestFileFactory.CreateValidPng("archive.exe.png");
        Assert.Equal(FileValidationStatus.Valid, doubleExt.ValidateWithPolicy(defaultPolicy));

        // Lorsque WithFileNameValidation est activé, il s'applique aussi sur Stream non-navigable (CanSeek == false)
        var strictPolicy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .WithFileNameValidation(maxLength: 20)
            .Build();

        byte[] pngHeader = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
        using var badStream = new NonSeekableMemoryStream(pngHeader);
        var badResult = await badStream.ValidateWithPolicyAsync("../evil.png", strictPolicy);
        Assert.Equal(FileValidationStatus.InvalidFileName, badResult.Status);

        using var longStream = new NonSeekableMemoryStream(pngHeader);
        var longResult = await longStream.ValidateWithPolicyAsync("very_long_avatar_name.png", strictPolicy);
        Assert.Equal(FileValidationStatus.InvalidFileName, longResult.Status);

        using var okStream = new NonSeekableMemoryStream(pngHeader);
        var okResult = await okStream.ValidateWithPolicyAsync("report.2026.png", strictPolicy);
        Assert.Equal(FileValidationStatus.Valid, okResult.Status);
    }

    // =========================================================================
    // 6. HOOK VALIDATEUR ASYNCHRONE PERSONNALISÉ (EX. ANTIVIRUS)
    // =========================================================================

    [Fact]
    public async Task ValidateWithPolicyAsync_CustomValidatorHook_InvokedAfterBuiltInChecks()
    {
        bool called = false;
        long observedPosition = -1;

        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .WithCustomValidator(async (stream, fileName, ct) =>
            {
                called = true;
                observedPosition = stream.Position;
                await Task.Yield();
                return fileName.Contains("eicar", StringComparison.OrdinalIgnoreCase)
                    ? FileValidationStatus.DangerousContentDetected
                    : FileValidationStatus.Valid;
            })
            .Build();

        var infected = TestFileFactory.CreateValidPng("eicar_test.png");
        var status = await infected.ValidateWithPolicyAsync(policy);

        Assert.True(called);
        Assert.Equal(0, observedPosition);
        Assert.Equal(FileValidationStatus.DangerousContentDetected, status);

        var clean = TestFileFactory.CreateValidPng("clean.png");
        Assert.Equal(FileValidationStatus.Valid, await clean.ValidateWithPolicyAsync(policy));
    }

    // =========================================================================
    // 7. CONFIGURATION VIA ICONFIGURATION (100 % NATIVE AOT)
    // =========================================================================

    [Fact]
    public async Task AddFileGuard_FromConfiguration_LoadsDefaultAndNamedPolicies()
    {
        var configData = new Dictionary<string, string?>
        {
            ["FileGuard:DefaultPolicy:Images:0"] = "Png",
            ["FileGuard:DefaultPolicy:Images:1"] = "Avif",
            ["FileGuard:DefaultPolicy:MaxSizeKilobytes"] = "50",
            ["FileGuard:Policies:Archives:Archives"] = "Zip, Gzip",
            ["FileGuard:Policies:Archives:MaxArchiveEntries"] = "100",
            ["FileGuard:Policies:Archives:MaxFileNameLength"] = "40"
        };

        IConfiguration config = new ConfigurationBuilder()
            .AddInMemoryCollection(configData)
            .Build();

        var services = new ServiceCollection();
        services.AddFileGuard(config.GetSection("FileGuard"));

        var png = TestFileFactory.CreateValidPng("ok.png");
        Assert.Equal(FileValidationStatus.Valid, await png.ValidateWithPolicyAsync());

        var zip = TestFileFactory.CreateZipArchive("ok.zip", ("a.txt", "123"u8.ToArray()));
        Assert.Equal(FileValidationStatus.Valid, await zip.ValidateWithPolicyAsync("Archives"));

        var tooLongZipName = TestFileFactory.CreateZipArchive(new string('a', 45) + ".zip", ("a.txt", "123"u8.ToArray()));
        Assert.Equal(FileValidationStatus.InvalidFileName, await tooLongZipName.ValidateWithPolicyAsync("Archives"));
    }

    // =========================================================================
    // 8. FLUX NON-NAVIGABLE JPEG : VÉRIFICATION DU TRAILER FF D9
    // =========================================================================

    [Fact]
    public async Task ValidateStreamAsync_NonSeekableJpeg_VerifiesEoiTrailer()
    {
        var policy = FileValidationPolicy.Create().AllowImages(ImageFormat.Jpg).Build();

        byte[] validJpg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0xFF, 0xD9];
        using var validNonSeekable = new NonSeekableMemoryStream(validJpg);
        var okResult = await validNonSeekable.ValidateWithPolicyAsync("photo.jpg", policy);
        Assert.Equal(FileValidationStatus.Valid, okResult.Status);

        // Vérifier que le flux rejoué contient bien tous les octets
        using var replayCopy = new MemoryStream();
        await okResult.Stream.CopyToAsync(replayCopy);
        Assert.Equal(validJpg, replayCopy.ToArray());

        byte[] truncatedJpg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x00];
        using var badNonSeekable = new NonSeekableMemoryStream(truncatedJpg);
        var badResult = await badNonSeekable.ValidateWithPolicyAsync("broken.jpg", policy);
        Assert.Equal(FileValidationStatus.InvalidContentStructure, badResult.Status);
    }

    private sealed class NonSeekableMemoryStream(byte[] data) : Stream
    {
        private readonly MemoryStream _inner = new(data, writable: false);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => _inner.ReadAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
