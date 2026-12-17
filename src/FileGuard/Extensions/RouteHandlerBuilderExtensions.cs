using FileGuard.Abstractions;
using FileGuard.Internal;
using FileGuard.Policies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes d'extension pour protéger automatiquement les endpoints Minimal API ASP.NET Core.
/// </summary>
public static class RouteHandlerBuilderExtensions
{
    /// <summary>
    /// Protège automatiquement cette route en vérifiant les fichiers envoyés avec la règle par défaut.
    /// </summary>
    /// <param name="builder">La route à protéger.</param>
    /// <param name="requireAtLeastOneFile">Indique si au moins un fichier doit être envoyé (<see langword="true"/> par défaut).</param>
    /// <param name="batchMode">Détermine si la vérification s'arrête au premier fichier invalide ou vérifie tout le lot.</param>
    /// <param name="useProblemDetails">Active ou désactive le format d'erreur standard ASP.NET Core (ProblemDetails) sur cette route.</param>
    public static RouteHandlerBuilder AddFileGuard(
        this RouteHandlerBuilder builder,
        bool requireAtLeastOneFile = true,
        BatchValidationMode? batchMode = null,
        bool? useProblemDetails = null)
    {
        return builder.AddEndpointFilter(async (context, next) =>
        {
            if (!TryResolveDefaultPolicy(context.HttpContext, out var policy, out bool defaultProblemDetails) || policy is null)
                return Results.Problem("FileGuard default policy is not configured.", statusCode: StatusCodes.Status500InternalServerError);

            var errorResult = await ValidateRequestFilesAsync(context.HttpContext, policy, requireAtLeastOneFile, batchMode, useProblemDetails ?? defaultProblemDetails);
            return errorResult ?? await next(context);
        });
    }

    /// <summary>
    /// Protège automatiquement cette route en vérifiant les fichiers envoyés avec une règle nommée.
    /// </summary>
    /// <param name="builder">La route à protéger.</param>
    /// <param name="policyName">Le nom de la règle de sécurité à appliquer.</param>
    /// <param name="requireAtLeastOneFile">Indique si au moins un fichier doit être envoyé (<see langword="true"/> par défaut).</param>
    /// <param name="batchMode">Détermine si la vérification s'arrête au premier fichier invalide ou vérifie tout le lot.</param>
    /// <param name="useProblemDetails">Active ou désactive le format d'erreur standard ASP.NET Core (ProblemDetails) sur cette route.</param>
    public static RouteHandlerBuilder AddFileGuard(
        this RouteHandlerBuilder builder,
        string policyName,
        bool requireAtLeastOneFile = true,
        BatchValidationMode? batchMode = null,
        bool? useProblemDetails = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(policyName);

        return builder.AddEndpointFilter(async (context, next) =>
        {
            if (!TryResolvePolicy(context.HttpContext, policyName, out var policy, out bool defaultProblemDetails) || policy is null)
                return Results.Problem($"FileGuard policy '{policyName}' was not found.", statusCode: StatusCodes.Status500InternalServerError);

            var errorResult = await ValidateRequestFilesAsync(context.HttpContext, policy, requireAtLeastOneFile, batchMode, useProblemDetails ?? defaultProblemDetails);
            return errorResult ?? await next(context);
        });
    }

    private static bool TryResolveDefaultPolicy(HttpContext httpContext, out FileValidationPolicy? policy, out bool useProblemDetails)
    {
        var store = httpContext.RequestServices?.GetService<FilePolicyStore>();
        if (store is not null)
        {
            useProblemDetails = store.UseProblemDetails;
            return store.TryGetDefaultPolicy(out policy);
        }

        useProblemDetails = FilePolicyRegistry.UseProblemDetails;
        return FilePolicyRegistry.TryGetDefaultPolicy(out policy);
    }

    private static bool TryResolvePolicy(HttpContext httpContext, string policyName, out FileValidationPolicy? policy, out bool useProblemDetails)
    {
        var store = httpContext.RequestServices?.GetService<FilePolicyStore>();
        if (store is not null)
        {
            useProblemDetails = store.UseProblemDetails;
            return store.TryGetPolicy(policyName, out policy);
        }

        useProblemDetails = FilePolicyRegistry.UseProblemDetails;
        return FilePolicyRegistry.TryGetPolicy(policyName, out policy);
    }

    private static async ValueTask<IResult?> ValidateRequestFilesAsync(
        HttpContext httpContext,
        FileValidationPolicy policy,
        bool requireAtLeastOneFile,
        BatchValidationMode? batchMode,
        bool useProblemDetails)
    {
        if (!httpContext.Request.HasFormContentType)
        {
            return requireAtLeastOneFile
                ? BuildErrorResult(new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null), StatusCodes.Status400BadRequest, useProblemDetails)
                : null;
        }

        var form = await httpContext.Request.ReadFormAsync(httpContext.RequestAborted);
        if (form.Files.Count == 0)
        {
            return requireAtLeastOneFile
                ? BuildErrorResult(new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null), StatusCodes.Status400BadRequest, useProblemDetails)
                : null;
        }

        if (FormFileCollectionExtensions.ExceedsBatchLimits(form.Files, policy))
        {
            var limitResult = new BatchValidationResult(FileValidationStatus.BatchLimitExceeded, 0, null);
            return BuildErrorResult(limitResult, StatusCodes.Status413PayloadTooLarge, useProblemDetails);
        }

        var effectiveBatchMode = batchMode ?? policy.BatchMode;

        if (policy.SanitizeContent)
        {
            var sanitizedFiles = new Dictionary<string, Stream>(form.Files.Count, StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string>? hashes = policy.ComputeSha256
                ? new Dictionary<string, string>(form.Files.Count, StringComparer.OrdinalIgnoreCase)
                : null;
            Dictionary<string, string>? randomNames = policy.GenerateRandomFileName
                ? new Dictionary<string, string>(form.Files.Count, StringComparer.OrdinalIgnoreCase)
                : null;
            List<FileValidationFailure>? failures = null;

            for (int i = 0; i < form.Files.Count; i++)
            {
                var file = form.Files[i];
                var result = await FileValidationEngine.ValidateAndSanitizeAsync(file, policy, httpContext.RequestAborted);
                if (!result.IsValid)
                {
                    if (effectiveBatchMode == BatchValidationMode.StopOnFirstFailure)
                    {
                        foreach (var s in sanitizedFiles.Values)
                            await s.DisposeAsync();

                        var failed = new BatchValidationResult(result.Status, i, file.FileName);
                        return result.Status == FileValidationStatus.FileTooLarge
                            ? (useProblemDetails
                                ? BuildErrorResult(failed, StatusCodes.Status413PayloadTooLarge, useProblemDetails: true)
                                : Results.StatusCode(StatusCodes.Status413PayloadTooLarge))
                            : BuildErrorResult(failed, StatusCodes.Status400BadRequest, useProblemDetails);
                    }

                    failures ??= [];
                    failures.Add(new FileValidationFailure(i, file.FileName, result.Status));
                    continue;
                }

                httpContext.Response.RegisterForDisposeAsync(result.Stream);
                string key = ResolveUniqueKey(sanitizedFiles, file, i);
                sanitizedFiles[key] = result.Stream;

                if (hashes is not null && result.Sha256Hash is not null)
                    hashes[key] = result.Sha256Hash;

                if (randomNames is not null && result.RandomFileName is not null)
                    randomNames[key] = result.RandomFileName;
            }

            if (failures is { Count: > 0 })
            {
                foreach (var s in sanitizedFiles.Values)
                    await s.DisposeAsync();

                var first = failures[0];
                var batchFailure = new BatchValidationResult(first.Status, first.FileIndex, first.FileName, failures);
                return BuildErrorResult(batchFailure, StatusCodes.Status400BadRequest, useProblemDetails);
            }

            httpContext.Items[HttpContextExtensions.SanitizedFilesKey] = sanitizedFiles;
            if (hashes is not null)
                httpContext.Items[HttpContextExtensions.FileHashesKey] = hashes;
            if (randomNames is not null)
                httpContext.Items[HttpContextExtensions.RandomFileNamesKey] = randomNames;

            return null;
        }

        var batchResult = await form.Files.ValidateAllWithPolicyAsync(policy, effectiveBatchMode, httpContext.RequestAborted);
        if (!batchResult.IsValid)
        {
            return batchResult.Status == FileValidationStatus.FileTooLarge && batchResult.Failures is null
                ? (useProblemDetails
                    ? BuildErrorResult(batchResult, StatusCodes.Status413PayloadTooLarge, useProblemDetails: true)
                    : Results.StatusCode(StatusCodes.Status413PayloadTooLarge))
                : BuildErrorResult(batchResult, StatusCodes.Status400BadRequest, useProblemDetails);
        }

        if (policy.ComputeSha256 || policy.GenerateRandomFileName)
        {
            Dictionary<string, string>? hashes = policy.ComputeSha256
                ? new Dictionary<string, string>(form.Files.Count, StringComparer.OrdinalIgnoreCase)
                : null;
            Dictionary<string, string>? randomNames = policy.GenerateRandomFileName
                ? new Dictionary<string, string>(form.Files.Count, StringComparer.OrdinalIgnoreCase)
                : null;

            for (int i = 0; i < form.Files.Count; i++)
            {
                var file = form.Files[i];
                if (hashes is not null)
                {
                    string? hash = await FileValidationEngine.ComputeFormFileSha256Async(file, httpContext.RequestAborted);
                    if (hash is not null)
                    {
                        string key = ResolveUniqueKey(hashes, file, i);
                        hashes[key] = hash;
                    }
                }

                if (randomNames is not null)
                {
                    string key = ResolveUniqueKey(randomNames, file, i);
                    randomNames[key] = FileValidationEngine.GenerateRandomFileName(file.FileName, policy.UseGuidV7);
                }
            }

            if (hashes is not null)
                httpContext.Items[HttpContextExtensions.FileHashesKey] = hashes;
            if (randomNames is not null)
                httpContext.Items[HttpContextExtensions.RandomFileNamesKey] = randomNames;
        }

        return null;
    }

    private static string ResolveUniqueKey<TValue>(Dictionary<string, TValue> map, IFormFile file, int index)
    {
        string primary = !string.IsNullOrWhiteSpace(file.Name) ? file.Name : (file.FileName ?? $"file_{index}");
        if (!map.ContainsKey(primary))
            return primary;

        if (!string.IsNullOrWhiteSpace(file.FileName) && !map.ContainsKey(file.FileName))
            return file.FileName;

        string indexed = $"{primary}_{index}";
        int suffix = index;
        while (map.ContainsKey(indexed))
        {
            suffix++;
            indexed = $"{primary}_{suffix}";
        }

        return indexed;
    }

    private static IResult BuildErrorResult(BatchValidationResult result, int statusCode, bool useProblemDetails)
    {
        if (!useProblemDetails)
            return Results.Json(result, FileGuardJsonContext.Default.BatchValidationResult, statusCode: statusCode);

        string type = statusCode == StatusCodes.Status413PayloadTooLarge
            ? "https://tools.ietf.org/html/rfc9110#section-15.5.14"
            : "https://tools.ietf.org/html/rfc9110#section-15.5.1";

        string title = statusCode == StatusCodes.Status413PayloadTooLarge
            ? "Payload Too Large"
            : "File validation failed";

        string detail = $"File rejected with status '{result.Status}'.";

        var problem = new FileGuardProblemDetails(
            Type: type,
            Title: title,
            Status: statusCode,
            Detail: detail,
            ErrorCode: result.Status,
            FailedFileIndex: result.FailedFileIndex,
            FailedFileName: result.FailedFileName,
            Failures: result.Failures);

        return Results.Json(
            problem,
            FileGuardJsonContext.Default.FileGuardProblemDetails,
            contentType: "application/problem+json",
            statusCode: statusCode);
    }
}
