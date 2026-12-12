namespace FileGuard.Abstractions;

/// <summary>
/// Résultat détaillé d'une validation de fichier.
/// </summary>
public enum FileValidationStatus
{
    /// <summary>Le fichier est authentique, sûr et conforme à la politique.</summary>
    Valid = 0,
    /// <summary>Le fichier est nul ou vide (0 octet).</summary>
    EmptyFile = 1,
    /// <summary>Le fichier dépasse la taille maximale autorisée.</summary>
    FileTooLarge = 2,
    /// <summary>L'extension du fichier est absente ou interdite par la politique.</summary>
    ExtensionNotAllowed = 3,
    /// <summary>La signature binaire réelle ne correspond pas à l'extension (tentative de spoofing).</summary>
    InvalidSignature = 4,
    /// <summary>Structure interne invalide (archive Office corrompue, Path Traversal, marqueur de fin manquant).</summary>
    InvalidContentStructure = 5,
    /// <summary>Contenu exécutable ou dangereux détecté (ex. script SVG ou JavaScript PDF).</summary>
    DangerousContentDetected = 6,
    /// <summary>Déclaration d'entité externe (XXE) détectée dans un fichier XML ou SVG.</summary>
    ExternalEntityDetected = 7,
    /// <summary>Archive suspecte dépassant les limites anti-ZIP bomb.</summary>
    ZipBomb = 8,
    /// <summary>Cellule CSV commençant par un caractère d'injection de formule (=, +, -, @).</summary>
    FormulaInjectionDetected = 9,
    /// <summary>La politique demandée est introuvable ou aucune politique par défaut n'a été configurée.</summary>
    PolicyNotFound = 10,
    /// <summary>Le flux de données est fermé ou illisible.</summary>
    UnreadableStream = 11,
    /// <summary>Le nom du fichier est invalide ou dangereux (traversée de répertoire, caractères interdits, longueur excessive ou double extension exécutable).</summary>
    InvalidFileName = 12,
    /// <summary>Les dimensions de l'image (largeur ou hauteur en pixels) dépassent la limite autorisée (protection contre les images géantes qui saturent la mémoire).</summary>
    ImageDimensionsTooLarge = 13
}