using FileGuard.Abstractions;
using FileGuard.Internal;
using FileGuard.Policies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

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
    public static RouteHandlerBuilder AddFileGuard(
        this RouteHandlerBuilder builder,
        bool requireAtLeastOneFile = true)
    {
        return builder.AddEndpointFilter(async (context, next) =>
        {
            if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
                return Results.Problem("FileGuard default policy is not configured.", statusCode: StatusCodes.Status500InternalServerError);

            var errorResult = await ValidateRequestFilesAsync(context.HttpContext, policy, requireAtLeastOneFile);
            return errorResult ?? await next(context);
        });
    }

    /// <summary>
    /// Ajoute un filtre d'endpoint validant automatiquement les fichiers de la requête selon une politique nommée enregistrée via <c>AddFileGuard</c>.
    /// </summary>
    /// <param name="builder">Le constructeur de route Minimal API.</param>
    /// <param name="policyName">Le nom de la politique de validation à appliquer.</param>
    /// <param name="requireAtLeastOneFile">Indique si la requête doit contenir au moins un fichier (true par défaut).</param>
    public static RouteHandlerBuilder AddFileGuard(
        this RouteHandlerBuilder builder,
        string policyName,
        bool requireAtLeastOneFile = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(policyName);

        return builder.AddEndpointFilter(async (context, next) =>
        {
            if (!FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
                return Results.Problem($"FileGuard policy '{policyName}' was not found.", statusCode: StatusCodes.Status500InternalServerError);

            var errorResult = await ValidateRequestFilesAsync(context.HttpContext, policy, requireAtLeastOneFile);
            return errorResult ?? await next(context);
        });
    }

    private static async ValueTask<IResult?> ValidateRequestFilesAsync(
        HttpContext httpContext,
        FileValidationPolicy policy,
        bool requireAtLeastOneFile)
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

        var batchResult = await form.Files.ValidateAllWithPolicyAsync(policy, httpContext.RequestAborted);
        if (batchResult.IsValid)
            return null;

        return batchResult.Status == FileValidationStatus.FileTooLarge
            ? Results.StatusCode(StatusCodes.Status413PayloadTooLarge)
            : Results.Json(batchResult, FileGuardJsonContext.Default.BatchValidationResult, statusCode: StatusCodes.Status400BadRequest);
    }
}
