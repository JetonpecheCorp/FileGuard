namespace FileGuard.Abstractions;

/// <summary>
/// Résultat de la validation d'un lot de fichiers uploadés.
/// </summary>
public readonly record struct BatchValidationResult(
    FileValidationStatus Status,
    int FailedFileIndex = -1,
    string? FailedFileName = null)
{
    public bool IsValid => Status == FileValidationStatus.Valid;
}
