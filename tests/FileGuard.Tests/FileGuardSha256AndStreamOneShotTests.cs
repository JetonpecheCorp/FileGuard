using System.Security.Cryptography;
using System.Text;
using FileGuard.Abstractions;
using FileGuard.Extensions;
using FileGuard.Policies;
using FileGuard.Tests.Helpers;
using Xunit;

namespace FileGuard.Tests;

[Collection("FilePolicyRegistry")]
public sealed class FileGuardSha256AndStreamOneShotTests : IDisposable
{
    public FileGuardSha256AndStreamOneShotTests() => FilePolicyRegistry.Reset();
    public void Dispose() => FilePolicyRegistry.Reset();

    [Fact]
    public async Task WithSha256Hash_ComputesExactHash_OnSeekableAndNonSeekableStreams()
    {
        byte[] csvBytes = "Name,Val\nAlice,42\n"u8.ToArray();
        string expectedHash = Convert.ToHexStringLower(SHA256.HashData(csvBytes));

        var policy = FileValidationPolicy.Create()
            .AllowDocuments(DocumentFormat.Csv)
            .WithSha256Hash()
            .Build();

        // 1. Flux navigable
        using var seekable = new MemoryStream(csvBytes);
        var r1 = await seekable.ValidateWithPolicyAsync("data.csv", policy);
        Assert.True(r1.IsValid);
        Assert.Equal(expectedHash, r1.Sha256Hash);
        Assert.Equal(0, r1.Stream.Position);

        // 2. Flux non-navigable (CanSeek == false)
        using var nonSeekable = new NonSeekableTestStream(csvBytes);
        var r2 = await nonSeekable.ValidateWithPolicyAsync("data.csv", policy);
        Assert.True(r2.IsValid);
        Assert.Equal(expectedHash, r2.Sha256Hash);

        // 3. IFormFile avec nettoyage + SHA-256 (hash calculé sur le flux nettoyé)
        var dirtyCsv = TestFileFactory.CreateFromText("dirty.csv", "Name,Val\nAlice,=1+1\n");
        var r3 = await dirtyCsv.SanitizeAndValidateAsync(policy);
        Assert.True(r3.IsValid);
        Assert.NotNull(r3.Sha256Hash);
        Assert.Equal(64, r3.Sha256Hash!.Length);
        await r3.Stream.DisposeAsync();
    }

    [Fact]
    public async Task StreamOneShotMethods_ValidateAndSanitizeDirectly()
    {
        byte[] pngBytes = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
        using var pngStream = new NonSeekableTestStream(pngBytes);
        var pngResult = await pngStream.IsPngAsync();
        Assert.True(pngResult.IsValid);

        byte[] dirtySvg = "<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"x()\"><script>bad()</script><rect width=\"1\" height=\"1\"/></svg>"u8.ToArray();
        using var svgStream = new NonSeekableTestStream(dirtySvg);
        var svgResult = await svgStream.SanitizeAndValidateSvgAsync();
        Assert.True(svgResult.IsValid);

        using var sr = new StreamReader(svgResult.Stream, Encoding.UTF8);
        string cleaned = await sr.ReadToEndAsync();
        Assert.DoesNotContain("<script", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onload", cleaned, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<rect", cleaned, StringComparison.OrdinalIgnoreCase);

        byte[] dirtyCsv = "A,B\n1,=SUM(A1)\n"u8.ToArray();
        using var csvStream = new NonSeekableTestStream(dirtyCsv);
        var csvResult = await csvStream.SanitizeAndValidateCsvAsync();
        Assert.True(csvResult.IsValid);
        using var sr2 = new StreamReader(csvResult.Stream, Encoding.UTF8);
        Assert.Contains("'=SUM(A1)", await sr2.ReadToEndAsync(), StringComparison.Ordinal);
    }

    private sealed class NonSeekableTestStream(byte[] data) : Stream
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
