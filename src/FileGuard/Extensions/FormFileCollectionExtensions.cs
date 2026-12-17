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
    /// Valide tous les fichiers du lot selon la politique par défaut enregistrée via <c>AddDefaultPolicy</c>.
    /// Utilise le mode configuré sur la politique (arrêt au premier échec par défaut), ou le <paramref name="mode"/> précisé.
    /// </summary>
    public static BatchValidationResult ValidateAllWithPolicy(
        this IEnumerable<IFormFile>? files,
        BatchValidationMode? mode = null)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return new BatchValidationResult(FileValidationStatus.PolicyNotFound);

        return ValidateAllWithPolicy(files, policy, mode);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon la politique par défaut enregistrée via <c>AddDefaultPolicy</c>.
    /// Utilise le mode configuré sur la politique (arrêt au premier échec par défaut), ou le <paramref name="mode"/> précisé.
    /// </summary>
    public static ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        BatchValidationMode? mode = null,
        CancellationToken cancellationToken = default)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return ValueTask.FromResult(new BatchValidationResult(FileValidationStatus.PolicyNotFound));

        return ValidateAllWithPolicyAsync(files, policy, mode, cancellationToken);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon la politique par défaut.
    /// </summary>
    public static ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        CancellationToken cancellationToken)
        => files.ValidateAllWithPolicyAsync((BatchValidationMode?)null, cancellationToken);

    /// <summary>
    /// Valide tous les fichiers du lot selon une politique nommée enregistrée via <c>AddFileGuard</c>.
    /// </summary>
    public static BatchValidationResult ValidateAllWithPolicy(
        this IEnumerable<IFormFile>? files,
        string policyName,
        BatchValidationMode? mode = null)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return new BatchValidationResult(FileValidationStatus.PolicyNotFound);

        return ValidateAllWithPolicy(files, policy, mode);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon une politique nommée enregistrée via <c>AddFileGuard</c>.
    /// </summary>
    public static ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        string policyName,
        BatchValidationMode? mode = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return ValueTask.FromResult(new BatchValidationResult(FileValidationStatus.PolicyNotFound));

        return ValidateAllWithPolicyAsync(files, policy, mode, cancellationToken);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon une politique nommée.
    /// </summary>
    public static ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        string policyName,
        CancellationToken cancellationToken)
        => files.ValidateAllWithPolicyAsync(policyName, null, cancellationToken);

    /// <summary>
    /// Valide tous les fichiers du lot selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static BatchValidationResult ValidateAllWithPolicy(
        this IEnumerable<IFormFile>? files,
        FileValidationPolicy policy,
        BatchValidationMode? mode = null)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (files is null)
            return new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null);

        var effectiveMode = mode ?? policy.BatchMode;
        List<FileValidationFailure>? failures = null;

        if (files is IReadOnlyList<IFormFile> list)
        {
            if (list.Count == 0)
                return new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null);

            if (ExceedsBatchLimits(list, policy))
                return new BatchValidationResult(FileValidationStatus.BatchLimitExceeded, 0, null);

            for (int i = 0; i < list.Count; i++)
            {
                var file = list[i];
                var status = FileValidationEngine.Validate(file, policy);
                if (status != FileValidationStatus.Valid)
                {
                    if (effectiveMode == BatchValidationMode.StopOnFirstFailure)
                        return new BatchValidationResult(status, i, file?.FileName);

                    failures ??= [];
                    failures.Add(new FileValidationFailure(i, file?.FileName, status));
                }
            }

            if (failures is { Count: > 0 })
            {
                var first = failures[0];
                return new BatchValidationResult(first.Status, first.FileIndex, first.FileName, failures);
            }

            return new BatchValidationResult(FileValidationStatus.Valid);
        }

        int index = 0;
        long totalBytes = 0;
        foreach (var file in files)
        {
            if (policy.MaxBatchFiles.HasValue && index + 1 > policy.MaxBatchFiles.Value)
                return new BatchValidationResult(FileValidationStatus.BatchLimitExceeded, index, file?.FileName);

            if (policy.MaxBatchTotalSize.HasValue && file is not null)
            {
                totalBytes += file.Length;
                if (totalBytes > policy.MaxBatchTotalSize.Value.Bytes)
                    return new BatchValidationResult(FileValidationStatus.BatchLimitExceeded, index, file.FileName);
            }

            var status = FileValidationEngine.Validate(file, policy);
            if (status != FileValidationStatus.Valid)
            {
                if (effectiveMode == BatchValidationMode.StopOnFirstFailure)
                    return new BatchValidationResult(status, index, file?.FileName);

                failures ??= [];
                failures.Add(new FileValidationFailure(index, file?.FileName, status));
            }

            index++;
        }

        if (failures is { Count: > 0 })
        {
            var first = failures[0];
            return new BatchValidationResult(first.Status, first.FileIndex, first.FileName, failures);
        }

        return index == 0
            ? new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null)
            : new BatchValidationResult(FileValidationStatus.Valid);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static async ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        FileValidationPolicy policy,
        BatchValidationMode? mode = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (files is null)
            return new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null);

        var effectiveMode = mode ?? policy.BatchMode;
        List<FileValidationFailure>? failures = null;

        if (files is IReadOnlyList<IFormFile> list)
        {
            if (list.Count == 0)
                return new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null);

            if (ExceedsBatchLimits(list, policy))
                return new BatchValidationResult(FileValidationStatus.BatchLimitExceeded, 0, null);

            for (int i = 0; i < list.Count; i++)
            {
                var file = list[i];
                var status = await FileValidationEngine.ValidateAsync(file, policy, cancellationToken);
                if (status != FileValidationStatus.Valid)
                {
                    if (effectiveMode == BatchValidationMode.StopOnFirstFailure)
                        return new BatchValidationResult(status, i, file?.FileName);

                    failures ??= [];
                    failures.Add(new FileValidationFailure(i, file?.FileName, status));
                }
            }

            if (failures is { Count: > 0 })
            {
                var first = failures[0];
                return new BatchValidationResult(first.Status, first.FileIndex, first.FileName, failures);
            }

            return new BatchValidationResult(FileValidationStatus.Valid);
        }

        int index = 0;
        long totalBytes = 0;
        foreach (var file in files)
        {
            if (policy.MaxBatchFiles.HasValue && index + 1 > policy.MaxBatchFiles.Value)
                return new BatchValidationResult(FileValidationStatus.BatchLimitExceeded, index, file?.FileName);

            if (policy.MaxBatchTotalSize.HasValue && file is not null)
            {
                totalBytes += file.Length;
                if (totalBytes > policy.MaxBatchTotalSize.Value.Bytes)
                    return new BatchValidationResult(FileValidationStatus.BatchLimitExceeded, index, file.FileName);
            }

            var status = await FileValidationEngine.ValidateAsync(file, policy, cancellationToken);
            if (status != FileValidationStatus.Valid)
            {
                if (effectiveMode == BatchValidationMode.StopOnFirstFailure)
                    return new BatchValidationResult(status, index, file?.FileName);

                failures ??= [];
                failures.Add(new FileValidationFailure(index, file?.FileName, status));
            }

            index++;
        }

        if (failures is { Count: > 0 })
        {
            var first = failures[0];
            return new BatchValidationResult(first.Status, first.FileIndex, first.FileName, failures);
        }

        return index == 0
            ? new BatchValidationResult(FileValidationStatus.EmptyFile, 0, null)
            : new BatchValidationResult(FileValidationStatus.Valid);
    }

    /// <summary>
    /// Valide de manière asynchrone tous les fichiers du lot selon une instance autonome.
    /// </summary>
    public static ValueTask<BatchValidationResult> ValidateAllWithPolicyAsync(
        this IEnumerable<IFormFile>? files,
        FileValidationPolicy policy,
        CancellationToken cancellationToken)
        => files.ValidateAllWithPolicyAsync(policy, null, cancellationToken);

    internal static bool ExceedsBatchLimits(IReadOnlyList<IFormFile> files, FileValidationPolicy policy)
    {
        if (policy.MaxBatchFiles.HasValue && files.Count > policy.MaxBatchFiles.Value)
            return true;

        if (policy.MaxBatchTotalSize.HasValue)
        {
            long maxBytes = policy.MaxBatchTotalSize.Value.Bytes;
            long total = 0;
            for (int i = 0; i < files.Count; i++)
            {
                var f = files[i];
                if (f is not null)
                {
                    total += f.Length;
                    if (total > maxBytes)
                        return true;
                }
            }
        }

        return false;
    }
}
