using FileGuard.Abstractions;
using FileGuard.Internal;
using FileGuard.Policies;
using Microsoft.AspNetCore.Http;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes d'extension pour valider des collections de fichiers uploadés (<see cref="IEnumerable{IFormFile}"/> / <see cref="IFormFileCollection"/>).
/// </summary>
public static class FormFileCollectionExtensions
{
    /// <summary>
    /// Valide tous les fichiers du lot selon la politique par défaut enregistrée via <c>AddDefaultPolicy</c>, avec arrêt immédiat au premier échec.
    /// </summary>
    public static BatchValidationResult ValidateAllWithPolicy(this IEnumerable<IFormFile>? files)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return new BatchValidationResult(FileValidationStatus.PolicyNotFound);

        return ValidateAllWithPolicy(files, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon la politique par défaut enregistrée via <c>AddDefaultPolicy</c>, avec arrêt immédiat au premier échec.
    /// </summary>
    public static ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        CancellationToken cancellationToken = default)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return ValueTask.FromResult(new BatchValidationResult(FileValidationStatus.PolicyNotFound));

        return ValidateAllWithPolicyAsync(files, policy, cancellationToken);
    }

    /// <summary>
    /// Valide tous les fichiers du lot selon une politique nommée enregistrée via <c>AddFileGuard</c>, avec arrêt immédiat au premier échec.
    /// </summary>
    public static BatchValidationResult ValidateAllWithPolicy(
        this IEnumerable<IFormFile>? files,
        string policyName)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return new BatchValidationResult(FileValidationStatus.PolicyNotFound);

        return ValidateAllWithPolicy(files, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon une politique nommée enregistrée via <c>AddFileGuard</c>, avec arrêt immédiat au premier échec.
    /// </summary>
    public static ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        string policyName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return ValueTask.FromResult(new BatchValidationResult(FileValidationStatus.PolicyNotFound));

        return ValidateAllWithPolicyAsync(files, policy, cancellationToken);
    }

    /// <summary>
    /// Valide tous les fichiers du lot selon une instance autonome de <see cref="FileValidationPolicy"/>, avec arrêt immédiat au premier échec.
    /// </summary>
    public static BatchValidationResult ValidateAllWithPolicy(
        this IEnumerable<IFormFile>? files,
        FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (files is null)
            return new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null);

        int index = 0;
        foreach (var file in files)
        {
            var status = FileValidationEngine.Validate(file, policy);
            if (status != FileValidationStatus.Valid)
                return new BatchValidationResult(status, index, file?.FileName);

            index++;
        }

        return index == 0
            ? new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null)
            : new BatchValidationResult(FileValidationStatus.Valid);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon une instance autonome de <see cref="FileValidationPolicy"/>, avec arrêt immédiat au premier échec.
    /// </summary>
    public static async ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (files is null)
            return new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null);

        int index = 0;
        foreach (var file in files)
        {
            var status = await FileValidationEngine.ValidateAsync(file, policy, cancellationToken);
            if (status != FileValidationStatus.Valid)
                return new BatchValidationResult(status, index, file?.FileName);

            index++;
        }

        return index == 0
            ? new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null)
            : new BatchValidationResult(FileValidationStatus.Valid);
    }
}
