using System.Runtime.InteropServices;
using FileGuard.Abstractions;
using FileGuard.Internal;
using FileGuard.Policies;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes pour vérifier un fichier déjà chargé en mémoire (par exemple reçu en Base64 ou depuis un autre service).
/// </summary>
public static class ByteArrayExtensions
{
    /// <summary>
    /// Vérifie (et nettoie si activé) le fichier en mémoire avec la règle par défaut.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this byte[]? bytes, string fileName)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null);

        return ValidateWithPolicy(bytes, fileName, policy);
    }

    /// <summary>
    /// Vérifie (et nettoie si activé) le fichier en mémoire avec une règle nommée.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this byte[]? bytes, string fileName, string policyName)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null);

        return ValidateWithPolicy(bytes, fileName, policy);
    }

    /// <summary>
    /// Vérifie (et nettoie si activé) le fichier en mémoire avec une règle personnalisée.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this byte[]? bytes, string fileName, FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (bytes is null || bytes.Length == 0)
            return new StreamValidationResult(FileValidationStatus.EmptyFile, Stream.Null);

        var ms = new MemoryStream(bytes, 0, bytes.Length, writable: false, publiclyVisible: true);
        return FileValidationEngine.ValidateStream(ms, fileName, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone un tableau d'octets selon la politique par défaut enregistrée via <c>AddDefaultPolicy</c>.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this byte[]? bytes,
        string fileName,
        CancellationToken cancellationToken = default)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null));

        return ValidateWithPolicyAsync(bytes, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide de manière asynchrone un tableau d'octets selon une politique nommée enregistrée via <c>AddFileGuard</c>.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this byte[]? bytes,
        string fileName,
        string policyName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null));

        return ValidateWithPolicyAsync(bytes, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide de manière asynchrone un tableau d'octets selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this byte[]? bytes,
        string fileName,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (bytes is null || bytes.Length == 0)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.EmptyFile, Stream.Null));

        var ms = new MemoryStream(bytes, 0, bytes.Length, writable: false, publiclyVisible: true);
        return FileValidationEngine.ValidateStreamAsync(ms, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide (et nettoie si activé) un tampon <see cref="ReadOnlyMemory{T}"/> selon la politique par défaut enregistrée via <c>AddDefaultPolicy</c>.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this ReadOnlyMemory<byte> bytes, string fileName)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null);

        return ValidateWithPolicy(bytes, fileName, policy);
    }

    /// <summary>
    /// Valide (et nettoie si activé) un tampon <see cref="ReadOnlyMemory{T}"/> selon une politique nommée enregistrée via <c>AddFileGuard</c>.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this ReadOnlyMemory<byte> bytes, string fileName, string policyName)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null);

        return ValidateWithPolicy(bytes, fileName, policy);
    }

    /// <summary>
    /// Valide (et nettoie si activé) un tampon <see cref="ReadOnlyMemory{T}"/> selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this ReadOnlyMemory<byte> bytes, string fileName, FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (bytes.IsEmpty)
            return new StreamValidationResult(FileValidationStatus.EmptyFile, Stream.Null);

        var ms = CreateStreamWithoutCopy(bytes);
        return FileValidationEngine.ValidateStream(ms, fileName, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone un tampon <see cref="ReadOnlyMemory{T}"/> selon la politique par défaut enregistrée via <c>AddDefaultPolicy</c>.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this ReadOnlyMemory<byte> bytes,
        string fileName,
        CancellationToken cancellationToken = default)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null));

        return ValidateWithPolicyAsync(bytes, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide de manière asynchrone un tampon <see cref="ReadOnlyMemory{T}"/> selon une politique nommée enregistrée via <c>AddFileGuard</c>.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this ReadOnlyMemory<byte> bytes,
        string fileName,
        string policyName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null));

        return ValidateWithPolicyAsync(bytes, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide de manière asynchrone un tampon <see cref="ReadOnlyMemory{T}"/> selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this ReadOnlyMemory<byte> bytes,
        string fileName,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (bytes.IsEmpty)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.EmptyFile, Stream.Null));

        var ms = CreateStreamWithoutCopy(bytes);
        return FileValidationEngine.ValidateStreamAsync(ms, fileName, policy, cancellationToken);
    }

    private static MemoryStream CreateStreamWithoutCopy(ReadOnlyMemory<byte> bytes)
    {
        if (MemoryMarshal.TryGetArray(bytes, out var segment) && segment.Array is not null)
            return new MemoryStream(segment.Array, segment.Offset, segment.Count, writable: false, publiclyVisible: true);

        byte[] copy = bytes.ToArray();
        return new MemoryStream(copy, 0, copy.Length, writable: false, publiclyVisible: true);
    }
}
