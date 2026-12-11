namespace FileGuard.Abstractions;

/// <summary>
/// Résultat de la validation d'un flux brut (<see cref="Stream"/>), incluant le flux rejouable complet.
/// </summary>
public readonly record struct StreamValidationResult(
    FileValidationStatus Status,
    Stream Stream)
{
    public bool IsValid => Status == FileValidationStatus.Valid;
}
