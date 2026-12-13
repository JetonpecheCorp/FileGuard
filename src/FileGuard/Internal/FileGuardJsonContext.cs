using System.Text.Json.Serialization;
using FileGuard.Abstractions;

namespace FileGuard.Internal;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(BatchValidationResult))]
[JsonSerializable(typeof(FileValidationFailure))]
[JsonSerializable(typeof(IReadOnlyList<FileValidationFailure>))]
[JsonSerializable(typeof(FileValidationStatus))]
internal partial class FileGuardJsonContext : JsonSerializerContext;
