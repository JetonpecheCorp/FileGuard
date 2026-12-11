using FileGuard.Abstractions;

namespace FileGuard.Policies;

/// <summary>
/// Représente une politique de validation immuable pour les fichiers uploadés.
/// </summary>
public sealed class FileValidationPolicy
{
    /// <summary>Formats d'image autorisés par cette politique.</summary>
    public ImageFormat AllowedImages { get; }
    /// <summary>Formats vidéo autorisés par cette politique.</summary>
    public VideoFormat AllowedVideos { get; }
    /// <summary>Formats de document autorisés par cette politique.</summary>
    public DocumentFormat AllowedDocuments { get; }
    /// <summary>Formats audio autorisés par cette politique.</summary>
    public AudioFormat AllowedAudios { get; }
    /// <summary>Taille maximale autorisée pour un fichier, ou <see langword="null"/> si illimitée.</summary>
    public FileSize? MaxFileSize { get; }
    /// <summary>Nombre maximal d'entrées autorisées dans une archive Office, ou <see langword="null"/> pour la valeur par défaut.</summary>
    public int? MaxArchiveEntries { get; }
    /// <summary>Taille décompressée maximale autorisée pour une archive Office, ou <see langword="null"/> pour la valeur par défaut.</summary>
    public FileSize? MaxArchiveUncompressedSize { get; }
    internal IReadOnlyList<CustomFormatRule> CustomRules { get; }

    internal FileValidationPolicy(
        ImageFormat allowedImages,
        VideoFormat allowedVideos,
        DocumentFormat allowedDocuments,
        FileSize? maxFileSize,
        int? maxArchiveEntries = null,
        FileSize? maxArchiveUncompressedSize = null,
        AudioFormat allowedAudios = AudioFormat.None,
        IReadOnlyList<CustomFormatRule>? customRules = null)
    {
        AllowedImages = allowedImages;
        AllowedVideos = allowedVideos;
        AllowedDocuments = allowedDocuments;
        AllowedAudios = allowedAudios;
        MaxFileSize = maxFileSize;
        MaxArchiveEntries = maxArchiveEntries;
        MaxArchiveUncompressedSize = maxArchiveUncompressedSize;
        CustomRules = customRules ?? [];
    }

    /// <summary>
    /// Crée un nouveau builder fluide pour configurer une politique autonome.
    /// </summary>
    public static FilePolicyBuilder Create() => new();
}