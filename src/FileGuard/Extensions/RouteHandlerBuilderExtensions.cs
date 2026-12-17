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
    /// Ajoute un filtre d'endpoint validant automatiquement les fichiers de la requête selon la politique par défaut configurée via <c>AddDefaultPolicy</c>.
    /// </summary>
    /// <param name="builder">Le constructeur de route Minimal API.</param>
    /// <param name="requireAtLeastOneFile">Indique si la requête doit contenir au moins un fichier (true par défaut).</param>
    /// <param name="batchMode">Mode de validation lorsque plusieurs fichiers sont envoyés (arrêt au premier échec par défaut, ou validation complète).</param>
    public static RouteHandlerBuilder AddFileGuard(
        this RouteHandlerBuilder builder,
        bool requireAtLeastOneFile = true,
        BatchValidationMode? batchMode = null)
    {
        return builder.AddEndpointFilter(async (context, next) =>
        {
            if (!TryResolveDefaultPolicy(context.HttpContext, out var policy) || policy is null)
                return Results.Problem("FileGuard default policy is not configured.", statusCode: StatusCodes.Status500InternalServerError);

            var errorResult = await ValidateRequestFilesAsync(context.HttpContext, policy, requireAtLeastOneFile, batchMode);
            return errorResult ?? await next(context);
        });
    }

    /// <summary>
    /// Ajoute un filtre d'endpoint validant automatiquement les fichiers de la requête selon une politique nommée enregistrée via <c>AddFileGuard</c>.
    /// </summary>
    /// <param name="builder">Le constructeur de route Minimal API.</param>
    /// <param name="policyName">Le nom de la politique de validation à appliquer.</param>
    /// <param name="requireAtLeastOneFile">Indique si la requête doit contenir au moins un fichier (true par défaut).</param>
    /// <param name="batchMode">Mode de validation lorsque plusieurs fichiers sont envoyés (utilise le mode de la politique par défaut).</param>
    public static RouteHandlerBuilder AddFileGuard(
        this RouteHandlerBuilder builder,
        string policyName,
        bool requireAtLeastOneFile = true,
        BatchValidationMode? batchMode = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(policyName);

        return builder.AddEndpointFilter(async (context, next) =>
        {
            if (!TryResolvePolicy(context.HttpContext, policyName, out var policy) || policy is null)
                return Results.Problem($"FileGuard policy '{policyName}' was not found.", statusCode: StatusCodes.Status500InternalServerError);

            var errorResult = await ValidateRequestFilesAsync(context.HttpContext, policy, requireAtLeastOneFile, batchMode);
            return errorResult ?? await next(context);
        });
    }

    private static bool TryResolveDefaultPolicy(HttpContext httpContext, out FileValidationPolicy? policy)
    {
        var store = httpContext.RequestServices?.GetService<FilePolicyStore>();
        if (store is not null)
            return store.TryGetDefaultPolicy(out policy);

        return FilePolicyRegistry.TryGetDefaultPolicy(out policy);
    }

    private static bool TryResolvePolicy(HttpContext httpContext, string policyName, out FileValidationPolicy? policy)
    {
        var store = httpContext.RequestServices?.GetService<FilePolicyStore>();
        if (store is not null)
            return store.TryGetPolicy(policyName, out policy);

        return FilePolicyRegistry.TryGetPolicy(policyName, out policy);
    }

    private static async ValueTask<IResult?> ValidateRequestFilesAsync(
        HttpContext httpContext,
        FileValidationPolicy policy,
        bool requireAtLeastOneFile,
        BatchValidationMode? batchMode)
    {
        if (!httpContext.Request.HasFormContentType)
        {
            return requireAtLeastOneFile
                ? Results.Json(new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null), FileGuardJsonContext.Default.BatchValidationResult, statusCode: StatusCodes.Status400BadRequest)
                : null;
        }

        var form = await httpContext.Request.ReadFormAsync(httpContext.RequestAborted);
        if (form.Files.Count == 0)
        {
            return requireAtLeastOneFile
                ? Results.Json(new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null), FileGuardJsonContext.Default.BatchValidationResult, statusCode: StatusCodes.Status400BadRequest)
                : null;
        }

        if (FormFileCollectionExtensions.ExceedsBatchLimits(form.Files, policy))
        {
            var limitResult = new BatchValidationResult(FileValidationStatus.BatchLimitExceeded, 0, null);
            return Results.Json(limitResult, FileGuardJsonContext.Default.BatchValidationResult, statusCode: StatusCodes.Status413PayloadTooLarge);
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
                            ? Results.StatusCode(StatusCodes.Status413PayloadTooLarge)
                            : Results.Json(failed, FileGuardJsonContext.Default.BatchValidationResult, statusCode: StatusCodes.Status400BadRequest);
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
                return Results.Json(batchFailure, FileGuardJsonContext.Default.BatchValidationResult, statusCode: StatusCodes.Status400BadRequest);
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
                ? Results.StatusCode(StatusCodes.Status413PayloadTooLarge)
                : Results.Json(batchResult, FileGuardJsonContext.Default.BatchValidationResult, statusCode: StatusCodes.Status400BadRequest);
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
}
