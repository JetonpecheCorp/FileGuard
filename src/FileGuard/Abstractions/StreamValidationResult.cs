namespace FileGuard.Abstractions;

/// <summary>
/// Résultat de la validation d'un flux brut (<see cref="Stream"/>), incluant le flux rejouable complet.
/// </summary>
/// <param name="Status">Statut de validation du flux.</param>
/// <param name="Stream">Flux complet rejouable depuis l'octet 0.</param>
public readonly record struct StreamValidationResult(
    FileValidationStatus Status,
    Stream Stream)
{
    /// <summary>
    /// Indique si le flux a été validé avec succès.
    /// </summary>
    public bool IsValid => Status == FileValidationStatus.Valid;
}
