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

    private static readonly FileValidationPolicy MediaUploadsPolicy = FileValidationPolicy.Create()
        .AllowImages(ImageFormat.Jpg | ImageFormat.Png | ImageFormat.Webp | ImageFormat.Avif | ImageFormat.Gif)
        .AllowAudios(AudioFormat.Mp3 | AudioFormat.Wav | AudioFormat.Ogg | AudioFormat.Flac | AudioFormat.M4a | AudioFormat.Aac | AudioFormat.Opus)
        .AllowVideos(VideoFormat.Mp4 | VideoFormat.Mov | VideoFormat.Webm)
        .MaxSize(FileSize.FromMegabytes(100))
        .WithFileNameValidation()
        .Build();

    /// <summary>
    /// Images web courantes (JPG, PNG, WebP, AVIF, GIF) jusqu'à 5 Mo, max 4096x4096 px,
    /// avec validation du nom de fichier et nettoyage automatique des métadonnées EXIF/GPS.
    /// </summary>
    public static FileValidationPolicy WebImages() => WebImagesPolicy;

    /// <summary>
    /// Avatars stricts (JPG, PNG, WebP, AVIF) jusqu'à 2 Mo, max 2048x2048 px,
    /// avec validation du nom de fichier, nettoyage EXIF/GPS et génération de nom aléatoire sûr (GUID v7).
    /// </summary>
    public static FileValidationPolicy StrictAvatars() => StrictAvatarsPolicy;

    /// <summary>
    /// Documents bureautiques (PDF, DOCX, XLSX, PPTX, ODT, ODS, ODP, CSV) jusqu'à 25 Mo,
    /// avec validation du nom de fichier et nettoyage automatique des macros, liens externes et formules CSV.
    /// </summary>
    public static FileValidationPolicy OfficeDocuments() => OfficeDocumentsPolicy;

    /// <summary>
    /// Fichiers multimédias (images web, audio et vidéo MP4/MOV/WebM) jusqu'à 100 Mo,
    /// avec validation stricte du nom de fichier.
    /// </summary>
    public static FileValidationPolicy MediaUploads() => MediaUploadsPolicy;
}
