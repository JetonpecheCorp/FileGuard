using System.Text;
using FileGuard.Abstractions;
using FileGuard.Extensions;
using FileGuard.Policies;
using FileGuard.Tests.Helpers;
using Xunit;

namespace FileGuard.Tests;

[Collection("FilePolicyRegistry")]
public sealed class FileGuardConcurrencyTests : IDisposable
{
    public FileGuardConcurrencyTests() => FilePolicyRegistry.Reset();
    public void Dispose() => FilePolicyRegistry.Reset();

    [Fact]
    public async Task ParallelValidationAndSanitization_200ConcurrentCalls_NoCorruptionOrExceptions()
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png | ImageFormat.Svg)
            .AllowDocuments(DocumentFormat.Csv | DocumentFormat.Docx)
            .WithSanitization()
            .WithSha256Hash()
            .Build();

        await Parallel.ForEachAsync(Enumerable.Range(0, 200), new ParallelOptions { MaxDegreeOfParallelism = 16 }, async (i, ct) =>
        {
            switch (i % 4)
            {
                case 0:
                {
                    var png = TestFileFactory.CreateValidPng($"img_{i}.png");
                    Assert.Equal(FileValidationStatus.Valid, await png.ValidateWithPolicyAsync(policy, ct));
                    break;
                }
                case 1:
                {
                    var svg = TestFileFactory.CreateFromText($"icon_{i}.svg",
                        $"<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"x()\"><script>bad({i})</script><circle r=\"{i}\"/></svg>");
                    var res = await svg.SanitizeAndValidateAsync(policy, ct);
                    Assert.True(res.IsValid);
                    Assert.NotNull(res.Sha256Hash);
                    using var sr = new StreamReader(res.Stream, Encoding.UTF8);
                    string text = await sr.ReadToEndAsync(ct);
                    Assert.DoesNotContain("<script", text, StringComparison.OrdinalIgnoreCase);
                    Assert.Contains($"r=\"{i}\"", text, StringComparison.Ordinal);
                    break;
                }
                case 2:
                {
                    var csv = TestFileFactory.CreateFromText($"data_{i}.csv", $"Id,Formula\n{i},=1+{i}\n");
                    var res = await csv.SanitizeAndValidateAsync(policy, ct);
                    Assert.True(res.IsValid);
                    using var sr = new StreamReader(res.Stream, Encoding.UTF8);
                    string text = await sr.ReadToEndAsync(ct);
                    Assert.Contains($"'=1+{i}", text, StringComparison.Ordinal);
                    break;
                }
                default:
                {
                    var docx = TestFileFactory.CreateZipArchive($"doc_{i}.docx",
                        ("[Content_Types].xml", "<Types/>"u8.ToArray()),
                        ("word/document.xml", Encoding.UTF8.GetBytes($"<w:document>{i}</w:document>")),
                        ("word/vbaProject.bin", "MACRO"u8.ToArray()));
                    var res = await docx.SanitizeAndValidateAsync(policy, ct);
                    Assert.True(res.IsValid);
                    await res.Stream.DisposeAsync();
                    break;
                }
            }
        });
    }
}
