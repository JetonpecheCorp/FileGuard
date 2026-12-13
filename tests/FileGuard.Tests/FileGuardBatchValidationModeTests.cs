using System.Text.Json;
using FileGuard.Abstractions;
using FileGuard.Extensions;
using FileGuard.Internal;
using FileGuard.Policies;
using FileGuard.Tests.Helpers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace FileGuard.Tests;

[Collection("FilePolicyRegistry")]
public sealed class FileGuardBatchValidationModeTests : IDisposable
{
    public FileGuardBatchValidationModeTests() => FilePolicyRegistry.Reset();
    public void Dispose() => FilePolicyRegistry.Reset();

    [Fact]
    public async Task ValidateAllWithPolicy_StopOnFirstFailure_StopsImmediately_AndLeavesFailuresNull()
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .MaxSize(FileSize.FromKilobytes(5))
            .Build();

        var files = new FormFileCollection
        {
            TestFileFactory.CreateValidPng("ok.png"),
            TestFileFactory.CreateFromBytes("fake.png", [0x4D, 0x5A, 0x90, 0x00]), // Index 1 : InvalidSignature
            TestFileFactory.CreateValidPng("too_big.png", extraPaddingBytes: 10_000) // Index 2 : FileTooLarge
        };

        var syncResult = files.ValidateAllWithPolicy(policy);
        Assert.False(syncResult.IsValid);
        Assert.Equal(FileValidationStatus.InvalidSignature, syncResult.Status);
        Assert.Equal(1, syncResult.FailedFileIndex);
        Assert.Equal("fake.png", syncResult.FailedFileName);
        Assert.Null(syncResult.Failures);

        var asyncResult = await files.ValidateAllWithPolicyAsync(policy);
        Assert.Equal(syncResult.Status, asyncResult.Status);
        Assert.Null(asyncResult.Failures);
    }

    [Fact]
    public async Task ValidateAllWithPolicy_ValidateAllMode_CollectsAllFailures()
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .MaxSize(FileSize.FromKilobytes(5))
            .Build();

        var files = new FormFileCollection
        {
            TestFileFactory.CreateValidPng("ok1.png"),
            TestFileFactory.CreateFromBytes("fake.png", [0x4D, 0x5A, 0x90, 0x00]),   // Index 1 : InvalidSignature
            TestFileFactory.CreateValidPng("ok2.png"),
            TestFileFactory.CreateValidPng("too_big.png", extraPaddingBytes: 10_000), // Index 3 : FileTooLarge
            TestFileFactory.CreateFromBytes("bad_ext.exe", [0x4D, 0x5A, 0x90, 0x00])  // Index 4 : ExtensionNotAllowed
        };

        var syncResult = files.ValidateAllWithPolicy(policy, BatchValidationMode.ValidateAll);
        Assert.False(syncResult.IsValid);
        Assert.Equal(FileValidationStatus.InvalidSignature, syncResult.Status);
        Assert.Equal(1, syncResult.FailedFileIndex);
        Assert.NotNull(syncResult.Failures);
        Assert.Equal(3, syncResult.Failures!.Count);

        Assert.Equal(new FileValidationFailure(1, "fake.png", FileValidationStatus.InvalidSignature), syncResult.Failures[0]);
        Assert.Equal(new FileValidationFailure(3, "too_big.png", FileValidationStatus.FileTooLarge), syncResult.Failures[1]);
        Assert.Equal(new FileValidationFailure(4, "bad_ext.exe", FileValidationStatus.ExtensionNotAllowed), syncResult.Failures[2]);

        var asyncResult = await files.ValidateAllWithPolicyAsync(policy, BatchValidationMode.ValidateAll);
        Assert.NotNull(asyncResult.Failures);
        Assert.Equal(3, asyncResult.Failures!.Count);

        // Vérifier la sérialisation JSON Native AOT
        string json = JsonSerializer.Serialize(asyncResult, FileGuardJsonContext.Default.BatchValidationResult);
        Assert.Contains("\"failures\":", json, StringComparison.Ordinal);
        Assert.Contains("too_big.png", json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EndpointFilter_ValidateAllMode_ReturnsAllFailuresInJsonResponse()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddFileGuard(options =>
        {
            options.AddDefaultPolicy(p => p.AllowImages(ImageFormat.Png));
        });

        await using var app = builder.Build();
        app.MapPost("/upload/gallery", () => Results.Ok())
           .AddFileGuard(batchMode: BatchValidationMode.ValidateAll);

        var dataSource = ((Microsoft.AspNetCore.Routing.IEndpointRouteBuilder)app).DataSources.First();
        var routeEndpoint = dataSource.Endpoints.First();

        var formFiles = new FormFileCollection
        {
            TestFileFactory.CreateFromBytes("bad1.png", [0x4D, 0x5A, 0x00, 0x00]),
            TestFileFactory.CreateValidPng("good.png"),
            TestFileFactory.CreateFromBytes("bad2.txt", "hello"u8.ToArray())
        };

        using var responseBody = new MemoryStream();
        var httpContext = new DefaultHttpContext
        {
            RequestServices = app.Services
        };
        httpContext.Response.Body = responseBody;
        httpContext.Request.ContentType = "multipart/form-data; boundary=---test";
        httpContext.Features.Set<Microsoft.AspNetCore.Http.Features.IFormFeature>(
            new Microsoft.AspNetCore.Http.Features.FormFeature(new FormCollection([], formFiles)));

        await routeEndpoint.RequestDelegate!(httpContext);

        Assert.Equal(StatusCodes.Status400BadRequest, httpContext.Response.StatusCode);

        responseBody.Position = 0;
        var parsed = await JsonSerializer.DeserializeAsync(
            responseBody,
            FileGuardJsonContext.Default.BatchValidationResult);

        Assert.NotNull(parsed.Failures);
        Assert.Equal(2, parsed.Failures!.Count);
        Assert.Equal("bad1.png", parsed.Failures[0].FileName);
        Assert.Equal("bad2.txt", parsed.Failures[1].FileName);
    }

    [Fact]
    public async Task PolicyBuilder_WithBatchValidationMode_AppliesAutomaticallyToCollectionAndEndpoint()
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Png)
            .WithBatchValidationMode(BatchValidationMode.ValidateAll)
            .Build();

        var files = new FormFileCollection
        {
            TestFileFactory.CreateFromBytes("bad1.png", [0x4D, 0x5A, 0x00, 0x00]),
            TestFileFactory.CreateValidPng("good.png"),
            TestFileFactory.CreateFromBytes("bad2.txt", "hello"u8.ToArray())
        };

        // Sans préciser le paramètre mode : utilise policy.BatchMode
        var result = await files.ValidateAllWithPolicyAsync(policy);
        Assert.NotNull(result.Failures);
        Assert.Equal(2, result.Failures!.Count);

        // Surcharge explicite possible pour forcer StopOnFirstFailure
        var overrideResult = await files.ValidateAllWithPolicyAsync(policy, BatchValidationMode.StopOnFirstFailure);
        Assert.Null(overrideResult.Failures);
        Assert.Equal(0, overrideResult.FailedFileIndex);
    }
}
