using System.Diagnostics.Metrics;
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
public sealed class FileGuardImprovementsTests : IDisposable
{
    public FileGuardImprovementsTests()
    {
        FilePolicyRegistry.Reset();
    }

    public void Dispose()
    {
        FilePolicyRegistry.Reset();
    }

    // =========================================================================
    // 1. MULTI-UPLOAD AVEC MÊME NOM DE CHAMP (PAS D'ÉCRASEMENT)
    // =========================================================================

    [Fact]
    public async Task MinimalApiEndpointFilter_MultipleFilesSameFieldName_PreservesAllSanitizedStreamsAndHashes()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddFileGuard(options =>
        {
            options.AddPolicy("Gallery", p => p
                .AllowImages(ImageFormat.Svg)
                .WithSanitization()
                .WithSha256Hash());
        });

        await using var app = builder.Build();
        IReadOnlyDictionary<string, Stream>? capturedFiles = null;
        IReadOnlyDictionary<string, string>? capturedHashes = null;

        app.MapPost("/upload-gallery", (HttpContext ctx) =>
        {
            capturedFiles = ctx.GetSanitizedFiles();
            capturedHashes = ctx.GetFileSha256Hashes();
            return Results.Ok();
        }).AddFileGuard("Gallery");

        var endpoint = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .Single();

        var httpContext = new DefaultHttpContext { RequestServices = app.Services };
        var svg1 = new FormFile(new MemoryStream("<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"5\"/></svg>"u8.ToArray()), 0, 61, "files", "a.svg");
        var svg2 = new FormFile(new MemoryStream("<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"10\"/></svg>"u8.ToArray()), 0, 65, "files", "b.svg");
        var svg3 = new FormFile(new MemoryStream("<svg xmlns=\"http://www.w3.org/2000/svg\"><line x1=\"1\"/></svg>"u8.ToArray()), 0, 62, "files", "a.svg");

        httpContext.Request.Form = new FormCollection([], new FormFileCollection { svg1, svg2, svg3 });

        await endpoint.RequestDelegate!(httpContext);

        Assert.Equal(StatusCodes.Status200OK, httpContext.Response.StatusCode);
        Assert.NotNull(capturedFiles);
        Assert.NotNull(capturedHashes);
        Assert.Equal(3, capturedFiles!.Count);
        Assert.Equal(3, capturedHashes!.Count);
    }

    // =========================================================================
    // 2. SHA-256 SUR ENDPOINT MINIMAL API SANS SANITIZATION
    // =========================================================================

    [Fact]
    public async Task MinimalApiEndpointFilter_WithSha256WithoutSanitization_ExposesHashesOnHttpContext()
    {
        var builder = WebApplication.CreateBuilder();
        builder.Services.AddFileGuard(options =>
        {
            options.AddPolicy("AuditPng", p => p
                .AllowImages(ImageFormat.Png)
                .WithSha256Hash());
        });

        await using var app = builder.Build();
        string? capturedHash = null;
        IReadOnlyDictionary<string, string>? capturedAll = null;

        app.MapPost("/upload-audit", (HttpContext ctx) =>
        {
            capturedHash = ctx.GetFileSha256();
            capturedAll = ctx.GetFileSha256Hashes();
            return Results.Ok();
        }).AddFileGuard("AuditPng");

        var endpoint = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .Single();

        var httpContext = new DefaultHttpContext { RequestServices = app.Services };
        var png = TestFileFactory.CreateValidPng("avatar.png");
        httpContext.Request.Form = new FormCollection([], new FormFileCollection { png });

        await endpoint.RequestDelegate!(httpContext);

        Assert.Equal(StatusCodes.Status200OK, httpContext.Response.StatusCode);
        Assert.NotNull(capturedHash);
        Assert.Equal(64, capturedHash!.Length);
        Assert.NotNull(capturedAll);
        Assert.Single(capturedAll!);
    }

    // =========================================================================
    // 3. ISOLATION DI DES POLITIQUES ENTRE DEUX APPLICATIONS (TESTS PARALLÈLES)
    // =========================================================================

    [Fact]
    public async Task MinimalApiEndpointFilter_TwoIsolatedAppsWithSamePolicyName_DoNotCollide()
    {
        var builderA = WebApplication.CreateBuilder();
        builderA.Services.AddFileGuard(o => o.AddPolicy("Shared", p => p.AllowImages(ImageFormat.Png)));
        await using var appA = builderA.Build();

        // La seconde app écrase le registre statique avec une politique différente sous le même nom "Shared"
        var builderB = WebApplication.CreateBuilder();
        builderB.Services.AddFileGuard(o => o.AddPolicy("Shared", p => p.AllowDocuments(DocumentFormat.Pdf)));
        await using var appB = builderB.Build();

        appA.MapPost("/a", () => Results.Ok()).AddFileGuard("Shared");
        var endpointA = ((IEndpointRouteBuilder)appA).DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .Single();

        var ctxA = new DefaultHttpContext { RequestServices = appA.Services };
        ctxA.Request.Form = new FormCollection([], new FormFileCollection { TestFileFactory.CreateValidPng("ok.png") });

        await endpointA.RequestDelegate!(ctxA);

        // appA doit toujours utiliser sa propre politique DI (PNG autorisé) malgré appB
        Assert.Equal(StatusCodes.Status200OK, ctxA.Response.StatusCode);
    }

    // =========================================================================
    // 4. GÉNÉRATEUR DE NOM DE FICHIER SÛR (ToRandomFileName)
    // =========================================================================

    [Fact]
    public void ToRandomFileName_SanitizesDangerousNamesAndSupportsGuidV4AndV7()
    {
        var normal = TestFileFactory.CreateValidPng("Ma Photo (été).PNG");
        string safeV4 = normal.ToRandomFileName();
        Assert.EndsWith(".png", safeV4, StringComparison.Ordinal);
        Assert.Equal(32 + 4, safeV4.Length); // Guid N (32) + ".png"
        Assert.Equal('4', safeV4[12]); // Version 4 par défaut

        string safeV7 = normal.ToRandomFileName(useGuidV7: true);
        Assert.EndsWith(".png", safeV7, StringComparison.Ordinal);
        Assert.Equal(32 + 4, safeV7.Length);
        Assert.Equal('7', safeV7[12]); // Version 7

        var traversal = TestFileFactory.CreateValidPng("../../etc/passwd.exe.jpg");
        string safeTraversal = traversal.ToRandomFileName();
        Assert.EndsWith(".jpg", safeTraversal, StringComparison.Ordinal);
        Assert.DoesNotContain("..", safeTraversal);
        Assert.DoesNotContain("/", safeTraversal);
        Assert.DoesNotContain("exe", safeTraversal);

        var weirdExt = TestFileFactory.CreateValidPng("file.p$ng");
        string safeWeird = weirdExt.ToRandomFileName();
        Assert.DoesNotContain(".", safeWeird);
        Assert.Equal(32, safeWeird.Length);

        IFormFile? nullFile = null;
        string safeNull = nullFile.ToRandomFileName();
        Assert.Equal(32, safeNull.Length);
    }

    // =========================================================================
    // 5. MÉTRIQUES NATIVES OPENTELEMETRY (System.Diagnostics.Metrics.Meter)
    // =========================================================================

    [Fact]
    public void Metrics_RecordsValidationCountsWithStatusTag()
    {
        var recorded = new List<string>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meterListener) =>
        {
            if (instrument.Meter.Name == FileGuardMetrics.MeterName
                && instrument.Name == FileGuardMetrics.ValidationsCounterName)
            {
                meterListener.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>((instrument, measurement, tags, state) =>
        {
            foreach (var tag in tags)
            {
                if (tag.Key == "status" && tag.Value is string s)
                    recorded.Add(s);
            }
        });
        listener.Start();

        var validPng = TestFileFactory.CreateValidPng("ok.png");
        var fakePng = TestFileFactory.CreateFromBytes("fake.png", [0x4D, 0x5A, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00]);

        Assert.True(validPng.IsPng());
        Assert.False(fakePng.IsPng());

        Assert.Contains(nameof(FileValidationStatus.Valid), recorded);
        Assert.Contains(nameof(FileValidationStatus.InvalidSignature), recorded);
    }

    // =========================================================================
    // 6. BUILDER ALIGNÉ : WithRandomFileName (StreamValidationResult & Minimal API)
    // =========================================================================

    [Fact]
    public async Task WithRandomFileName_BuilderAndMinimalApi_GeneratesSafeNames()
    {
        var policy = FileValidationPolicy.Create()
            .AllowImages(ImageFormat.Svg)
            .WithRandomFileName(useGuidV7: true)
            .Build();

        var svg = TestFileFactory.CreateFromText("../../photo.SVG", "<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"5\"/></svg>");
        var streamResult = await svg.SanitizeAndValidateAsync(policy);
        await using var _ = streamResult.Stream;

        Assert.True(streamResult.IsValid);
        Assert.NotNull(streamResult.RandomFileName);
        Assert.EndsWith(".svg", streamResult.RandomFileName!, StringComparison.Ordinal);
        Assert.Equal('7', streamResult.RandomFileName![12]);

        var builder = WebApplication.CreateBuilder();
        builder.Services.AddFileGuard(o => o.AddPolicy("Rnd", p => p
            .AllowImages(ImageFormat.Png)
            .WithRandomFileName()));

        await using var app = builder.Build();
        string? capturedName = null;
        IReadOnlyDictionary<string, string>? capturedAll = null;

        app.MapPost("/upload-rnd", (HttpContext ctx) =>
        {
            capturedName = ctx.GetRandomFileName();
            capturedAll = ctx.GetRandomFileNames();
            return Results.Ok();
        }).AddFileGuard("Rnd");

        var endpoint = ((IEndpointRouteBuilder)app).DataSources
            .SelectMany(ds => ds.Endpoints)
            .OfType<RouteEndpoint>()
            .Single();

        var httpContext = new DefaultHttpContext { RequestServices = app.Services };
        httpContext.Request.Form = new FormCollection([], new FormFileCollection { TestFileFactory.CreateValidPng("avatar.png") });

        await endpoint.RequestDelegate!(httpContext);

        Assert.Equal(StatusCodes.Status200OK, httpContext.Response.StatusCode);
        Assert.NotNull(capturedName);
        Assert.EndsWith(".png", capturedName!, StringComparison.Ordinal);
        Assert.Equal('4', capturedName![12]);
        Assert.NotNull(capturedAll);
        Assert.Single(capturedAll!);
    }
}
