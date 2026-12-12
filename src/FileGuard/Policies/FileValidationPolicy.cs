using FileGuard.Abstractions;

namespace FileGuard.Policies;

/// <summary>
/// Représente une politique de validation immuable pour les fichiers uploadés.
/// </summary>
public sealed class FileValidationPolicy
{
    /// <summary>Longueur maximale par défaut autorisée pour un nom de fichier (255 caractères).</summary>
    public const int DefaultMaxFileNameLength = 255;

    /// <summary>Formats d'image autorisés par cette politique.</summary>
    public ImageFormat AllowedImages { get; }
    /// <summary>Formats vidéo autorisés par cette politique.</summary>
    public VideoFormat AllowedVideos { get; }
    /// <summary>Formats de document autorisés par cette politique.</summary>
    public DocumentFormat AllowedDocuments { get; }
    /// <summary>Formats audio autorisés par cette politique.</summary>
    public AudioFormat AllowedAudios { get; }
    /// <summary>Formats d'archive génériques autorisés par cette politique.</summary>
    public ArchiveFormat AllowedArchives { get; }
    /// <summary>Taille maximale autorisée pour un fichier, ou <see langword="null"/> si illimitée.</summary>
    public FileSize? MaxFileSize { get; }
    /// <summary>Nombre maximal d'entrées autorisées dans une archive (Office, OpenDocument, ZIP), ou <see langword="null"/> pour la valeur par défaut.</summary>
    public int? MaxArchiveEntries { get; }
    /// <summary>Taille décompressée maximale autorisée pour une archive (Office, OpenDocument, ZIP), ou <see langword="null"/> pour la valeur par défaut.</summary>
    public FileSize? MaxArchiveUncompressedSize { get; }
    /// <summary>Indique si la validation stricte du nom de fichier (anti-Path Traversal, caractères interdits, double extension exécutable) est activée (<see langword="false"/> par défaut).</summary>
    public bool ValidateFileName { get; }
    /// <summary>Longueur maximale autorisée pour le nom de fichier lorsque <see cref="ValidateFileName"/> est activé.</summary>
    public int MaxFileNameLength { get; }
    /// <summary>Validateur asynchrone personnalisé (ex. scan antivirus) exécuté après les contrôles intégrés, ou <see langword="null"/>.</summary>
    public CustomFileValidator? CustomValidator { get; }
    /// <summary>Indique si le fichier doit être nettoyé automatiquement des éléments dangereux ou cachés (scripts, macros, formules, données EXIF) lorsque la méthode utilisée renvoie un flux (<see langword="false"/> par défaut).</summary>
    public bool SanitizeContent { get; }
    /// <summary>Largeur maximale autorisée en pixels pour une image, ou <see langword="null"/> si illimitée.</summary>
    public int? MaxImageWidth { get; }
    /// <summary>Hauteur maximale autorisée en pixels pour une image, ou <see langword="null"/> si illimitée.</summary>
    public int? MaxImageHeight { get; }
    internal IReadOnlyList<CustomFormatRule> CustomRules { get; }

    internal FileValidationPolicy(
        ImageFormat allowedImages,
        VideoFormat allowedVideos,
        DocumentFormat allowedDocuments,
        FileSize? maxFileSize,
        int? maxArchiveEntries = null,
        FileSize? maxArchiveUncompressedSize = null,
        AudioFormat allowedAudios = AudioFormat.None,
        IReadOnlyList<CustomFormatRule>? customRules = null,
        ArchiveFormat allowedArchives = ArchiveFormat.None,
        bool validateFileName = false,
        int maxFileNameLength = DefaultMaxFileNameLength,
        CustomFileValidator? customValidator = null,
        bool sanitizeContent = false,
        int? maxImageWidth = null,
        int? maxImageHeight = null)
    {
        AllowedImages = allowedImages;
        AllowedVideos = allowedVideos;
        AllowedDocuments = allowedDocuments;
        AllowedAudios = allowedAudios;
        AllowedArchives = allowedArchives;
        MaxFileSize = maxFileSize;
        MaxArchiveEntries = maxArchiveEntries;
        MaxArchiveUncompressedSize = maxArchiveUncompressedSize;
        ValidateFileName = validateFileName;
        MaxFileNameLength = maxFileNameLength;
        CustomValidator = customValidator;
        SanitizeContent = sanitizeContent;
        MaxImageWidth = maxImageWidth;
        MaxImageHeight = maxImageHeight;
        CustomRules = customRules ?? [];
    }

    /// <summary>
    /// Crée un nouveau builder fluide pour configurer une politique autonome.
    /// </summary>
    public static FilePolicyBuilder Create() => new();
}
