using System.Text;
using FileGuard.Abstractions;
using FileGuard.Extensions;
using FileGuard.Policies;
using FileGuard.Tests.Helpers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace FileGuard.Tests;

[Collection("FilePolicyRegistry")]
public sealed class FileGuardEndpointSanitizationTests : IDisposable
{
    public FileGuardEndpointSanitizationTests() => FilePolicyRegistry.Reset();
    public void Dispose() => FilePolicyRegistry.Reset();

    [Fact]
    public async Task EndpointFilter_WithSanitizationAndSha256_ExposesCleanStreamAndHashOnHttpContext()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddFileGuard(options =>
        {
            options.AddDefaultPolicy(p => p
                .AllowImages(ImageFormat.Svg)
                .WithSanitization()
                .WithSha256Hash());
        });

        await using var app = builder.Build();
        var endpoint = app.MapPost("/upload", () => Results.Ok()).AddFileGuard();

        // Récupérer le filtre d'endpoint enregistré par AddFileGuard()
        var dataSource = ((Microsoft.AspNetCore.Routing.IEndpointRouteBuilder)app).DataSources.First();
        var routeEndpoint = dataSource.Endpoints.First();
        var filterFactory = routeEndpoint.Metadata.GetMetadata<IEndpointFilter>();

        // Simuler une requête multipart avec un SVG piégé
        var dirtySvg = TestFileFactory.CreateFromText("logo.svg",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script><circle cx=\"5\" cy=\"5\" r=\"3\"/></svg>");

        var formFiles = new FormFileCollection { dirtySvg };
        var httpContext = new DefaultHttpContext
        {
            RequestServices = app.Services
        };
        httpContext.Request.ContentType = "multipart/form-data; boundary=---test";
        httpContext.Features.Set<Microsoft.AspNetCore.Http.Features.IFormFeature>(
            new Microsoft.AspNetCore.Http.Features.FormFeature(new FormCollection([], formFiles)));

        // Exécuter directement le pipeline du filtre via RequestDelegate
        await routeEndpoint.RequestDelegate!(httpContext);

        Assert.Equal(StatusCodes.Status200OK, httpContext.Response.StatusCode);

        Stream? sanitized = httpContext.GetSanitizedFile();
        Assert.NotNull(sanitized);

        using var sr = new StreamReader(sanitized!, Encoding.UTF8, leaveOpen: true);
        string content = await sr.ReadToEndAsync();
        Assert.DoesNotContain("<script", content, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<circle", content, StringComparison.OrdinalIgnoreCase);

        string? hash = httpContext.GetFileSha256();
        Assert.NotNull(hash);
        Assert.Equal(64, hash!.Length);
        Assert.Single(httpContext.GetSanitizedFiles());
    }
}
