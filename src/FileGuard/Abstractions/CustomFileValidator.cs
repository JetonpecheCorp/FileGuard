namespace FileGuard.Abstractions;

/// <summary>
/// Délégué de validation personnalisé asynchrone exécuté après les contrôles intégrés de FileGuard
/// (ex. analyse antivirus ClamAV ou règle métier sur le flux).
/// </summary>
/// <param name="stream">Le flux du fichier positionné au début (octet 0).</param>
/// <param name="fileName">Le nom du fichier en cours de validation.</param>
/// <param name="cancellationToken">Jeton d'annulation de l'opération asynchrone.</param>
/// <returns><see cref="FileValidationStatus.Valid"/> si le fichier est accepté, sinon le code d'erreur approprié.</returns>
public delegate ValueTask<FileValidationStatus> CustomFileValidator(
    Stream stream,
    string fileName,
    CancellationToken cancellationToken);
