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
public sealed class FileGuardSanitizationTests : IDisposable
{
    public FileGuardSanitizationTests()
    {
        FilePolicyRegistry.Reset();
    }

    public void Dispose()
    {
        FilePolicyRegistry.Reset();
    }

    [Fact]
    public async Task SanitizeAndValidateSvgAsync_StripsScriptsEventsAndXxe_PreservesDrawing()
    {
        string dirtySvg =
            """
            <!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">
              <script>alert('xss')</script>
              <a href="javascript:alert(2)"><rect width="10" height="10" onclick="evil()" /></a>
              <circle cx="5" cy="5" r="4" fill="blue" />
            </svg>
            """;

        var file = TestFileFactory.CreateFromText("icon.svg", dirtySvg);

        // En validation simple, rejeté
        Assert.False(file.IsSvg());

        // Avec nettoyage async
        var result = await file.SanitizeAndValidateSvgAsync();
        Assert.True(result.IsValid);

        using var reader = new StreamReader(result.Stream, Encoding.UTF8);
        string cleaned = await reader.ReadToEndAsync();

        Assert.DoesNotContain("<script", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onload", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onclick", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("javascript:", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<!DOCTYPE", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<circle", cleaned, StringComparison.OrdinalIgnoreCase);

        // One-shot sync avec out Stream?
        Assert.True(file.IsSvg(out Stream? syncClean));
        Assert.NotNull(syncClean);
        syncClean!.Dispose();
    }

    [Fact]
    public async Task SanitizeAndValidateXmlAsync_StripsDoctypeXxe_PreservesData()
    {
        string dirtyXml = """<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root><item>Hello</item></root>""";
        var file = TestFileFactory.CreateFromText("data.xml", dirtyXml);

        Assert.False(file.IsXml());

        var result = await file.SanitizeAndValidateXmlAsync();
        Assert.True(result.IsValid);

        using var reader = new StreamReader(result.Stream, Encoding.UTF8);
        string cleaned = await reader.ReadToEndAsync();

        Assert.DoesNotContain("<!DOCTYPE", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<!ENTITY", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<item>Hello</item>", cleaned, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SanitizeAndValidateCsvAsync_NeutralizesFormulaInjection()
    {
        string dirtyCsv = "Name,Formula\nAlice,=CMD|' /C calc'!A0\nBob,\"+1+1\"\nCharlie,Normal\n";
        var file = TestFileFactory.CreateFromText("import.csv", dirtyCsv);

        Assert.False(file.IsCsv());

        var result = await file.SanitizeAndValidateCsvAsync();
        Assert.True(result.IsValid);

        using var reader = new StreamReader(result.Stream, Encoding.UTF8);
        string cleaned = await reader.ReadToEndAsync();

        Assert.Contains("Alice,'=CMD", cleaned, StringComparison.Ordinal);
        Assert.Contains("Bob,\"'+1+1\"", cleaned, StringComparison.Ordinal);
        Assert.Contains("Charlie,Normal", cleaned, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SanitizeAndValidateJpgAsync_StripsExifAndCommentSegments()
    {
        // JPEG minimal : SOI + APP0 (JFIF) + APP1 (EXIF GPS) + COM (commentaire) + SOS + données + EOI + payload polyglotte
        using var ms = new MemoryStream();
        ms.Write([0xFF, 0xD8]); // SOI
        ms.Write([0xFF, 0xE0, 0x00, 0x06, (byte)'J', (byte)'F', (byte)'I', (byte)'F']); // APP0 (conservé)
        ms.Write([0xFF, 0xE1, 0x00, 0x0A, (byte)'E', (byte)'x', (byte)'i', (byte)'f', (byte)'_', (byte)'G', (byte)'P', (byte)'S']); // APP1 (supprimé)
        ms.Write([0xFF, 0xFE, 0x00, 0x06, (byte)'S', (byte)'E', (byte)'C', (byte)'R']); // COM (supprimé)
        ms.Write([0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0xAA, 0xBB, 0xFF, 0xD9]); // SOS + pixels + EOI
        ms.Write("HIDDEN_POLYGLOT"u8); // Trailing après EOI (supprimé)

        var file = TestFileFactory.CreateFromBytes("photo.jpg", ms.ToArray());
        var result = await file.SanitizeAndValidateJpgAsync();

        Assert.True(result.IsValid);

        using var outMs = new MemoryStream();
        await result.Stream.CopyToAsync(outMs);
        byte[] cleaned = outMs.ToArray();
        string asAscii = Encoding.ASCII.GetString(cleaned);

        Assert.Contains("JFIF", asAscii, StringComparison.Ordinal);
        Assert.DoesNotContain("Exif_GPS", asAscii, StringComparison.Ordinal);
        Assert.DoesNotContain("SECR", asAscii, StringComparison.Ordinal);
        Assert.DoesNotContain("HIDDEN_POLYGLOT", asAscii, StringComparison.Ordinal);
        Assert.Equal(0xFF, cleaned[^2]);
        Assert.Equal(0xD9, cleaned[^1]);
    }

    [Fact]
    public async Task SanitizeAndValidatePngAsync_StripsTextAndExifChunks()
    {
        using var ms = new MemoryStream();
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]); // Signature PNG
        WritePngChunk(ms, "IHDR", new byte[13]);
        WritePngChunk(ms, "tEXt", "Author\0SecretName"u8.ToArray());
        WritePngChunk(ms, "eXIf", "GPS_DATA"u8.ToArray());
        WritePngChunk(ms, "IDAT", [0x01, 0x02, 0x03]);
        WritePngChunk(ms, "IEND", []);
        ms.Write("TRAILING"u8);

        var file = TestFileFactory.CreateFromBytes("image.png", ms.ToArray());
        var result = await file.SanitizeAndValidatePngAsync();

        Assert.True(result.IsValid);

        using var outMs = new MemoryStream();
        await result.Stream.CopyToAsync(outMs);
        string asAscii = Encoding.ASCII.GetString(outMs.ToArray());

        Assert.Contains("IHDR", asAscii, StringComparison.Ordinal);
        Assert.Contains("IDAT", asAscii, StringComparison.Ordinal);
        Assert.Contains("IEND", asAscii, StringComparison.Ordinal);
        Assert.DoesNotContain("SecretName", asAscii, StringComparison.Ordinal);
        Assert.DoesNotContain("GPS_DATA", asAscii, StringComparison.Ordinal);
        Assert.DoesNotContain("TRAILING", asAscii, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SanitizeAndValidateDocxAsync_StripsVbaMacroAndExternalTemplate()
    {
        var dirtyDocx = TestFileFactory.CreateZipArchive("contract.docx",
            ("[Content_Types].xml", "<Types/>"u8.ToArray()),
            ("word/document.xml", "<w:document>Hello</w:document>"u8.ToArray()),
            ("word/vbaProject.bin", "MZ_FAKE_MACRO"u8.ToArray()),
            ("word/_rels/settings.xml.rels", "<Relationships><Relationship Id=\"r1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate\" Target=\"https://evil.test/a.dotm\" TargetMode=\"External\"/><Relationship Id=\"r2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink\" Target=\"https://safe.example\" TargetMode=\"External\"/></Relationships>"u8.ToArray()));

        Assert.False(dirtyDocx.IsDocx());

        var result = await dirtyDocx.SanitizeAndValidateDocxAsync();
        Assert.True(result.IsValid);

        using var archive = new ZipArchive(result.Stream, ZipArchiveMode.Read, leaveOpen: false);
        Assert.Null(archive.GetEntry("word/vbaProject.bin"));
        Assert.NotNull(archive.GetEntry("word/document.xml"));

        var relsEntry = archive.GetEntry("word/_rels/settings.xml.rels");
        Assert.NotNull(relsEntry);
        using var sr = new StreamReader(relsEntry!.Open());
        string cleanedRels = await sr.ReadToEndAsync();
        Assert.DoesNotContain("evil.test", cleanedRels, StringComparison.Ordinal);
        Assert.Contains("safe.example", cleanedRels, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SanitizeAndValidateAsync_PdfWithJavaScript_RemainsRejected()
    {
        var policy = FileValidationPolicy.Create()
            .AllowDocuments(DocumentFormat.Pdf)
            .WithSanitization()
            .Build();

        var maliciousPdf = TestFileFactory.CreateFromText("bad.pdf", "%PDF-1.7\n1 0 obj << /JS (app.alert(1)) >> endobj\n%%EOF");
        var result = await maliciousPdf.SanitizeAndValidateAsync(policy);

        Assert.False(result.IsValid);
        Assert.Equal(FileValidationStatus.DangerousContentDetected, result.Status);
    }

    [Fact]
    public async Task ValidateStreamAsync_WithSanitizationOnNonSeekableStream_ReturnsCleanStream()
    {
        var policy = FileValidationPolicy.Create()
            .AllowDocuments(DocumentFormat.Csv)
            .WithSanitization()
            .Build();

        byte[] dirtyCsv = "User,Val\nA,=1+1\n"u8.ToArray();
        using var nonSeekable = new NonSeekableStream(dirtyCsv);

        var result = await nonSeekable.ValidateWithPolicyAsync("export.csv", policy);
        Assert.True(result.IsValid);

        using var sr = new StreamReader(result.Stream, Encoding.UTF8);
        string cleaned = await sr.ReadToEndAsync();
        Assert.Contains("A,'=1+1", cleaned, StringComparison.Ordinal);
    }

    private static void WritePngChunk(MemoryStream ms, string type, byte[] data)
    {
        Span<byte> lenBytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(lenBytes, (uint)data.Length);
        ms.Write(lenBytes);
        ms.Write(Encoding.ASCII.GetBytes(type));
        ms.Write(data);
        ms.Write([0x00, 0x00, 0x00, 0x00]); // CRC factice pour test structurel
    }

    private sealed class NonSeekableStream(byte[] data) : Stream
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
