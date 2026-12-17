using FileGuard.Abstractions;

namespace FileGuard.Policies;

/// <summary>
/// Politiques de validation prêtes à l'emploi combinant les meilleures pratiques de sécurité
/// pour les cas d'usage les plus courants.
/// </summary>
public static class FileGuardPresets
{
    private static readonly FileValidationPolicy WebImagesPolicy = FileValidationPolicy.Create()
        .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp | ImageFormat.Avif | ImageFormat.Gif)
        .MaxSize(FileSize.FromMegabytes(5))
        .WithMaxImageDimensions(4096, 4096)
        .WithFileNameValidation()
        .WithSanitization()
        .Build();

    private static readonly FileValidationPolicy StrictAvatarsPolicy = FileValidationPolicy.Create()
        .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp | ImageFormat.Avif)
        .MaxSize(FileSize.FromMegabytes(2))
        .WithMaxImageDimensions(2048, 2048)
        .WithFileNameValidation(maxLength: 120)
        .WithSanitization()
        .WithRandomFileName(useGuidV7: true)
        .Build();

    private static readonly FileValidationPolicy OfficeDocumentsPolicy = FileValidationPolicy.Create()
        .AllowDocuments(
            DocumentFormat.Pdf | DocumentFormat.Docx | DocumentFormat.Xlsx | DocumentFormat.Pptx
            | DocumentFormat.Odt | DocumentFormat.Ods | DocumentFormat.Odp | DocumentFormat.Csv)
        .MaxSize(FileSize.FromMegabytes(25))
        .WithFileNameValidation()
        .WithSanitization()
        .Build();

    private static readonly FileValidationPolicy ImportsPolicy = FileValidationPolicy.Create()
        .AllowDocuments(DocumentFormat.Csv | DocumentFormat.Xlsx)
        .MaxSize(FileSize.FromMegabytes(25))
        .WithArchiveLimits(maxEntries: 10_000, maxUncompressedSize: FileSize.FromMegabytes(150))
        .WithFileNameValidation()
        .WithSanitization()
        .Build();

    private static readonly FileValidationPolicy MediaUploadsPolicy = FileValidationPolicy.Create()
        .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp | ImageFormat.Avif | ImageFormat.Gif)
        .AllowAudios(AudioFormat.Mp3 | AudioFormat.Wav | AudioFormat.Ogg | AudioFormat.Flac | AudioFormat.M4a | AudioFormat.Aac | AudioFormat.Opus)
        .AllowVideos(VideoFormat.Mp4 | VideoFormat.Mov | VideoFormat.Webm)
        .MaxSize(FileSize.FromMegabytes(100))
        .WithFileNameValidation()
        .Build();

    /// <summary>
    /// Règle prête à l'emploi pour les images web (JPG, PNG, WebP, AVIF, GIF) jusqu'à 5 Mo,
    /// avec vérification du nom, limite de taille en pixels et suppression automatique des informations cachées (GPS, appareil photo).
    /// </summary>
    public static FileValidationPolicy WebImages() => WebImagesPolicy;

    /// <summary>
    /// Règle prête à l'emploi pour les photos de profil (JPG, PNG, WebP, AVIF) jusqu'à 2 Mo,
    /// avec nettoyage automatique des informations cachées et renommage aléatoire sûr.
    /// </summary>
    public static FileValidationPolicy StrictAvatars() => StrictAvatarsPolicy;

    /// <summary>
    /// Règle prête à l'emploi pour les documents bureautiques (PDF, Word, Excel, PowerPoint, LibreOffice, CSV) jusqu'à 25 Mo,
    /// avec suppression automatique des macros, liens suspects et formules dangereuses.
    /// </summary>
    public static FileValidationPolicy OfficeDocuments() => OfficeDocumentsPolicy;

    /// <summary>
    /// Règle prête à l'emploi pour les imports de tableaux (CSV et Excel .xlsx) jusqu'à 25 Mo,
    /// avec vérification du nom et nettoyage automatique des formules dangereuses, macros et liens suspects.
    /// </summary>
    public static FileValidationPolicy Imports() => ImportsPolicy;

    /// <summary>
    /// Règle prête à l'emploi pour les fichiers multimédias (images, audio et vidéo) jusqu'à 100 Mo,
    /// avec vérification du nom de fichier.
    /// </summary>
    public static FileValidationPolicy MediaUploads() => MediaUploadsPolicy;
}
