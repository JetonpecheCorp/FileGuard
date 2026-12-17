using System.Text.Json.Serialization;
using FileGuard.Abstractions;

namespace FileGuard.Internal;

/// <summary>
/// Réponse d'erreur conforme RFC 7807 (<c>application/problem+json</c>), 100 % compatible Native AOT
/// (sans <c>IDictionary&lt;string, object?&gt;</c> nécessitant de la réflexion).
/// </summary>
internal sealed record FileGuardProblemDetails(
    string Type,
    string Title,
    int Status,
    string Detail,
    FileValidationStatus ErrorCode,
    int FailedFileIndex = -1,
    string? FailedFileName = null,
    IReadOnlyList<FileValidationFailure>? Failures = null);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(BatchValidationResult))]
[JsonSerializable(typeof(FileGuardProblemDetails))]
[JsonSerializable(typeof(FileValidationFailure))]
[JsonSerializable(typeof(IReadOnlyList<FileValidationFailure>))]
[JsonSerializable(typeof(FileValidationStatus))]
internal partial class FileGuardJsonContext : JsonSerializerContext;
