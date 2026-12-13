using System.Text.Json.Serialization;
using FileGuard.Abstractions;
using FileGuard.Extensions;

var builder = WebApplication.CreateSlimBuilder(args);

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.TypeInfoResolverChain.Insert(0, AppJsonSerializerContext.Default);
});

builder.Services.AddFileGuard(options =>
{
    options.AddDefaultPolicy(policy => policy
        .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp | ImageFormat.Svg | ImageFormat.Avif)
        .MaxSize(FileSize.FromMegabytes(5))
        .WithMaxImageDimensions(4096, 4096)
        .WithSanitization()
        .WithSha256Hash());

    options.AddPolicy("Documents", policy => policy
        .AllowDocuments(DocumentFormat.Pdf | DocumentFormat.Docx | DocumentFormat.Xlsx | DocumentFormat.Csv | DocumentFormat.Odt)
        .MaxSize(FileSize.FromMegabytes(20))
        .WithFileNameValidation(maxLength: 120));
});

var app = builder.Build();

// 1. Upload protégé + nettoyé automatiquement via .AddFileGuard() (DefaultPolicy)
app.MapPost("/upload/avatar", (HttpContext httpContext, IFormFile file) =>
{
    Stream? cleanStream = httpContext.GetSanitizedFile();
    string? sha256 = httpContext.GetFileSha256();
    return Results.Ok(new UploadResponse(file.FileName, cleanStream?.Length ?? file.Length, sha256));
})
.AddFileGuard()
.DisableAntiforgery();

// 2. Upload de document avec politique nommée
app.MapPost("/upload/document", (IFormFile file) =>
    Results.Ok(new UploadResponse(file.FileName, file.Length, null)))
.AddFileGuard("Documents")
.DisableAntiforgery();

// 3. Nettoyage one-shot sur un SVG
app.MapPost("/upload/svg", async (IFormFile file) =>
{
    StreamValidationResult result = await file.SanitizeAndValidateSvgAsync(FileSize.FromMegabytes(2));
    if (!result.IsValid)
        return Results.BadRequest(new ErrorResponse(result.Status.ToString()));

    await using var clean = result.Stream;
    return Results.Ok(new UploadResponse(file.FileName, clean.Length, result.Sha256Hash));
})
.DisableAntiforgery();

// 4. Streaming réseau pur (CanSeek == false)
app.MapPost("/upload/stream/png", async (HttpRequest request) =>
{
    StreamValidationResult result = await request.Body.IsPngAsync(FileSize.FromMegabytes(5));
    if (!result.IsValid)
        return Results.BadRequest(new ErrorResponse(result.Status.ToString()));

    return Results.Ok(new UploadResponse("stream.png", 0, result.Sha256Hash));
});

app.Run();

public sealed record UploadResponse(string FileName, long Length, string? Sha256);
public sealed record ErrorResponse(string Status);

[JsonSerializable(typeof(UploadResponse))]
[JsonSerializable(typeof(ErrorResponse))]
internal partial class AppJsonSerializerContext : JsonSerializerContext;
