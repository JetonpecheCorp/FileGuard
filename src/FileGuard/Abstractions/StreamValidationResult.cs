namespace FileGuard.Abstractions;

/// <summary>
/// Résultat de la validation (et éventuellement du nettoyage) d'un fichier sous forme de flux (<see cref="Stream"/>),
/// contenant le statut, le flux prêt à être enregistré et, si demandés, son empreinte SHA-256 et son nom aléatoire sûr.
/// </summary>
/// <param name="Status">Résultat détaillé de la vérification.</param>
/// <param name="Stream">Flux complet (ou nettoyé) prêt à être lu depuis le début.</param>
/// <param name="Sha256Hash">Empreinte unique SHA-256 du fichier en hexadécimal minuscule si <c>WithSha256Hash()</c> est activé, sinon <see langword="null"/>.</param>
/// <param name="RandomFileName">Nom de fichier aléatoire sûr si <c>WithRandomFileName()</c> est activé, sinon <see langword="null"/>.</param>
public readonly record struct StreamValidationResult(
    FileValidationStatus Status,
    Stream Stream,
    string? Sha256Hash = null,
    string? RandomFileName = null)
{
    /// <summary>
    /// Indique si le fichier a été validé avec succès.
    /// </summary>
    public bool IsValid => Status == FileValidationStatus.Valid;
}
