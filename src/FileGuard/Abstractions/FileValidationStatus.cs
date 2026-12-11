namespace FileGuard.Abstractions;

/// <summary>
/// Résultat détaillé d'une validation de fichier.
/// </summary>
public enum FileValidationStatus
{
    Valid = 0,
    EmptyFile = 1,
    FileTooLarge = 2,
    ExtensionNotAllowed = 3,
    InvalidSignature = 4,
    InvalidContentStructure = 5,
    DangerousContentDetected = 6,
    ExternalEntityDetected = 7,
    ZipBomb = 8,
    FormulaInjectionDetected = 9,
    PolicyNotFound = 10,
    UnreadableStream = 11
}