namespace FileGuard.Abstractions;

/// <summary>
/// Résultat de la validation d'un lot de fichiers uploadés.
/// </summary>
/// <param name="Status">Statut de validation global (ou statut du premier fichier en échec).</param>
/// <param name="FailedFileIndex">Index base 0 du premier fichier rejeté, ou -1 si le lot est valide.</param>
/// <param name="FailedFileName">Nom du premier fichier rejeté, ou <see langword="null"/> si non applicable.</param>
public readonly record struct BatchValidationResult(
    FileValidationStatus Status,
    int FailedFileIndex = -1,
    string? FailedFileName = null)
{
    /// <summary>
    /// Indique si tous les fichiers du lot ont été validés avec succès.
    /// </summary>
    public bool IsValid => Status == FileValidationStatus.Valid;
}
