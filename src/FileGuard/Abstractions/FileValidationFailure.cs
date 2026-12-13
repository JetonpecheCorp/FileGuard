namespace FileGuard.Abstractions;

/// <summary>
/// Détail d'un fichier rejeté lors de la validation d'un lot en mode <see cref="BatchValidationMode.ValidateAll"/>.
/// </summary>
/// <param name="FileIndex">Position du fichier dans l'envoi (à partir de 0).</param>
/// <param name="FileName">Nom du fichier rejeté, ou <see langword="null"/>.</param>
/// <param name="Status">Raison précise du rejet.</param>
public readonly record struct FileValidationFailure(
    int FileIndex,
    string? FileName,
    FileValidationStatus Status);
