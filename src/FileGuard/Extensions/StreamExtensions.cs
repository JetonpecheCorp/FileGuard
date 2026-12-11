using FileGuard.Abstractions;
using FileGuard.Internal;
using FileGuard.Policies;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes d'extension pour valider des flux <see cref="Stream"/> bruts (navigables ou non-navigables).
/// </summary>
public static class StreamExtensions
{
    /// <summary>
    /// Valide un flux brut (navigable ou réseau non-navigable) selon la politique par défaut
    /// et retourne le résultat accompagné du flux complet rejouable.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this Stream? stream, string fileName)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, stream ?? Stream.Null);

        return FileValidationEngine.ValidateStream(stream, fileName, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone un flux brut selon la politique par défaut.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this Stream? stream,
        string fileName,
        CancellationToken cancellationToken = default)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, stream ?? Stream.Null));

        return FileValidationEngine.ValidateStreamAsync(stream, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide un flux brut selon une politique nommée enregistrée via AddFileGuard.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this Stream? stream, string fileName, string policyName)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, stream ?? Stream.Null);

        return FileValidationEngine.ValidateStream(stream, fileName, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone un flux brut selon une politique nommée.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this Stream? stream,
        string fileName,
        string policyName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, stream ?? Stream.Null));

        return FileValidationEngine.ValidateStreamAsync(stream, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide un flux brut selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this Stream? stream, string fileName, FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return FileValidationEngine.ValidateStream(stream, fileName, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone un flux brut selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this Stream? stream,
        string fileName,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return FileValidationEngine.ValidateStreamAsync(stream, fileName, policy, cancellationToken);
    }
}

