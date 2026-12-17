using System.Runtime.InteropServices;
using FileGuard.Abstractions;
using FileGuard.Internal;
using FileGuard.Policies;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes d'extension pour valider des fichiers déjà chargés en mémoire (<see cref="T:System.Byte[]"/> ou <see cref="ReadOnlyMemory{T}"/>),
/// par exemple issus d'un payload JSON Base64, gRPC ou d'une file de messages (RabbitMQ, Kafka).
/// </summary>
public static class ByteArrayExtensions
{
    /// <summary>
    /// Valide (et nettoie si activé) un tableau d'octets selon la politique par défaut enregistrée via <c>AddDefaultPolicy</c>.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this byte[]? bytes, string fileName)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null);

        return ValidateWithPolicy(bytes, fileName, policy);
    }

    /// <summary>
    /// Valide (et nettoie si activé) un tableau d'octets selon une politique nommée enregistrée via <c>AddFileGuard</c>.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this byte[]? bytes, string fileName, string policyName)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null);

        return ValidateWithPolicy(bytes, fileName, policy);
    }

    /// <summary>
    /// Valide (et nettoie si activé) un tableau d'octets selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this byte[]? bytes, string fileName, FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (bytes is null || bytes.Length == 0)
            return new StreamValidationResult(FileValidationStatus.EmptyFile, Stream.Null);

        var ms = new MemoryStream(bytes, writable: false);
        return FileValidationEngine.ValidateStream(ms, fileName, policy);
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

        var ms = new MemoryStream(bytes, writable: false);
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

        return new MemoryStream(bytes.ToArray(), writable: false);
    }
}
