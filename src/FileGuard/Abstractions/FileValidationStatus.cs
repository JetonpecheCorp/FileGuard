namespace FileGuard.Abstractions;

/// <summary>
/// Résultat détaillé de la vérification d'un fichier.
/// </summary>
public enum FileValidationStatus
{
    /// <summary>Le fichier est authentique, sûr et conforme aux règles choisies.</summary>
    Valid = 0,
    /// <summary>Aucun fichier n'a été envoyé ou le fichier est vide (0 octet).</summary>
    EmptyFile = 1,
    /// <summary>Le fichier dépasse la taille maximale autorisée.</summary>
    FileTooLarge = 2,
    /// <summary>L'extension du fichier est absente ou non autorisée.</summary>
    ExtensionNotAllowed = 3,
    /// <summary>Le contenu réel du fichier ne correspond pas à son extension (fichier renommé ou falsifié).</summary>
    InvalidSignature = 4,
    /// <summary>Le fichier est corrompu, incomplet ou sa structure interne est invalide.</summary>
    InvalidContentStructure = 5,
    /// <summary>Un contenu dangereux a été détecté (code caché dans un SVG ou un PDF, macro dans un document Office ou OpenDocument).</summary>
    DangerousContentDetected = 6,
    /// <summary>Une déclaration externe dangereuse a été détectée dans un fichier XML ou SVG.</summary>
    ExternalEntityDetected = 7,
    /// <summary>Le fichier compressé est anormalement volumineux une fois décompressé et risquerait de saturer le serveur.</summary>
    ZipBomb = 8,
    /// <summary>Une cellule du fichier CSV commence par une formule potentiellement dangereuse (=, +, -, @).</summary>
    FormulaInjectionDetected = 9,
    /// <summary>La règle de validation demandée est introuvable ou aucune règle par défaut n'a été configurée.</summary>
    PolicyNotFound = 10,
    /// <summary>Impossible de lire le fichier (flux fermé ou illisible).</summary>
    UnreadableStream = 11,
    /// <summary>Le nom du fichier est invalide ou dangereux (caractères interdits, trop long, chemin de dossier ou double extension trompeuse).</summary>
    InvalidFileName = 12,
    /// <summary>La largeur ou la hauteur de l'image en pixels dépasse la limite autorisée.</summary>
    ImageDimensionsTooLarge = 13,
    /// <summary>Le fichier est chiffré ou protégé par mot de passe (ZIP ou PDF), empêchant son inspection de sécurité.</summary>
    EncryptedFileNotAllowed = 14,
    /// <summary>Le lot d'upload dépasse le nombre maximal de fichiers ou la taille totale cumulée autorisée.</summary>
    BatchLimitExceeded = 15
}
