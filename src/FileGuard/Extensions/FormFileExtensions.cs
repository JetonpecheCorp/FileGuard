using FileGuard.Abstractions;
using FileGuard.Internal;
using FileGuard.Policies;
using Microsoft.AspNetCore.Http;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes d'extension pour valider des fichiers uploadés (<see cref="IFormFile"/>).
/// </summary>
public static class FormFileExtensions
{
    // =========================================================================
    // CACHE STATIQUE DES POLITIQUES UNITAIRES (ZÉRO ALLOCATION QUAND maxSize == null)
    // =========================================================================

    private static readonly FileValidationPolicy AllImagesPolicy = new(ImageFormat.All, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy JpgPolicy = new(ImageFormat.Jpg, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy PngPolicy = new(ImageFormat.Png, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy WebpPolicy = new(ImageFormat.Webp, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy GifPolicy = new(ImageFormat.Gif, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy BmpPolicy = new(ImageFormat.Bmp, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy SvgPolicy = new(ImageFormat.Svg, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy IcoPolicy = new(ImageFormat.Ico, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy HeicPolicy = new(ImageFormat.Heic, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy AvifPolicy = new(ImageFormat.Avif, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy TiffPolicy = new(ImageFormat.Tiff, VideoFormat.None, DocumentFormat.None, null);

    private static readonly FileValidationPolicy AllVideosPolicy = new(ImageFormat.None, VideoFormat.All, DocumentFormat.None, null);
    private static readonly FileValidationPolicy Mp4Policy = new(ImageFormat.None, VideoFormat.Mp4, DocumentFormat.None, null);
    private static readonly FileValidationPolicy MovPolicy = new(ImageFormat.None, VideoFormat.Mov, DocumentFormat.None, null);
    private static readonly FileValidationPolicy WebmPolicy = new(ImageFormat.None, VideoFormat.Webm, DocumentFormat.None, null);
    private static readonly FileValidationPolicy AviPolicy = new(ImageFormat.None, VideoFormat.Avi, DocumentFormat.None, null);
    private static readonly FileValidationPolicy MkvPolicy = new(ImageFormat.None, VideoFormat.Mkv, DocumentFormat.None, null);

    private static readonly FileValidationPolicy AllDocumentsPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.All, null);
    private static readonly FileValidationPolicy PdfPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Pdf, null);
    private static readonly FileValidationPolicy DocxPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Docx, null);
    private static readonly FileValidationPolicy XlsxPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Xlsx, null);
    private static readonly FileValidationPolicy PptxPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Pptx, null);
    private static readonly FileValidationPolicy CsvPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Csv, null);
    private static readonly FileValidationPolicy TxtPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Txt, null);
    private static readonly FileValidationPolicy JsonPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Json, null);
    private static readonly FileValidationPolicy XmlPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Xml, null);
    private static readonly FileValidationPolicy RtfPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Rtf, null);
    private static readonly FileValidationPolicy OdtPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Odt, null);
    private static readonly FileValidationPolicy OdsPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Ods, null);
    private static readonly FileValidationPolicy OdpPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Odp, null);

    private static readonly FileValidationPolicy AllAudiosPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.All);
    private static readonly FileValidationPolicy Mp3Policy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Mp3);
    private static readonly FileValidationPolicy WavPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Wav);
    private static readonly FileValidationPolicy OggPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Ogg);
    private static readonly FileValidationPolicy FlacPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Flac);
    private static readonly FileValidationPolicy M4aPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.M4a);
    private static readonly FileValidationPolicy AacPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Aac);
    private static readonly FileValidationPolicy OpusPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Opus);

    private static readonly FileValidationPolicy AllArchivesPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedArchives: ArchiveFormat.All);
    private static readonly FileValidationPolicy ZipPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedArchives: ArchiveFormat.Zip);
    private static readonly FileValidationPolicy GzipPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedArchives: ArchiveFormat.Gzip);
    private static readonly FileValidationPolicy TarPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedArchives: ArchiveFormat.Tar);

    // =========================================================================
    // 1. VALIDATION PAR RÈGLE (BUILDER / POLICIES) -> Retourne FileValidationStatus
    // =========================================================================

    /// <summary>
    /// Valide le fichier selon une politique nommée enregistrée via AddFileGuard.
    /// </summary>
    public static FileValidationStatus ValidateWithPolicy(this IFormFile? file, string policyName)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return FileValidationStatus.PolicyNotFound;

        return FileValidationEngine.Validate(file, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone le fichier selon une politique nommée enregistrée via AddFileGuard.
    /// </summary>
    public static ValueTask<FileValidationStatus> ValidateWithPolicyAsync(
        this IFormFile? file,
        string policyName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return ValueTask.FromResult(FileValidationStatus.PolicyNotFound);

        return FileValidationEngine.ValidateAsync(file, policy, cancellationToken);
    }

    /// <summary>
    /// Valide le fichier selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static FileValidationStatus ValidateWithPolicy(this IFormFile? file, FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return FileValidationEngine.Validate(file, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone le fichier selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static ValueTask<FileValidationStatus> ValidateWithPolicyAsync(
        this IFormFile? file,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return FileValidationEngine.ValidateAsync(file, policy, cancellationToken);
    }

    /// <summary>
    /// Valide le fichier selon la politique par défaut enregistrée via AddDefaultPolicy.
    /// </summary>
    public static FileValidationStatus ValidateWithPolicy(this IFormFile? file)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return FileValidationStatus.PolicyNotFound;

        return FileValidationEngine.Validate(file, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone le fichier selon la politique par défaut enregistrée via AddDefaultPolicy.
    /// </summary>
    public static ValueTask<FileValidationStatus> ValidateWithPolicyAsync(
        this IFormFile? file,
        CancellationToken cancellationToken = default)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return ValueTask.FromResult(FileValidationStatus.PolicyNotFound);

        return FileValidationEngine.ValidateAsync(file, policy, cancellationToken);
    }

    /// <summary>
    /// Vérifie que le nom du fichier est sûr (pas de chemin de dossier, pas de caractères interdits,
    /// pas de double extension trompeuse comme <c>malware.exe.png</c> et longueur raisonnable).
    /// </summary>
    /// <param name="file">Le fichier envoyé à vérifier.</param>
    /// <param name="maxLength">Nombre maximal de caractères autorisés (255 par défaut).</param>
    public static bool HasValidFileName(this IFormFile? file, int maxLength = 255)
    {
        if (file is null || maxLength <= 0)
            return false;

        return SecurityScanner.IsValidFileName(file.FileName.AsSpan(), maxLength);
    }

    // =========================================================================
    // 2. VALIDATION DIRECTE PAR CATÉGORIE (ENUM FLAGS) -> Retourne bool
    // =========================================================================

    /// <summary>Vérifie de manière synchrone que le fichier est une image valide parmi les formats spécifiés.</summary>
    public static bool IsImage(this IFormFile? file, ImageFormat formats = ImageFormat.All, FileSize? maxSize = null)
        => FileValidationEngine.Validate(file, ResolveImagePolicy(formats, maxSize)) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière asynchrone que le fichier est une image valide parmi les formats spécifiés.</summary>
    public static async ValueTask<bool> IsImageAsync(this IFormFile? file, ImageFormat formats = ImageFormat.All, FileSize? maxSize = null, CancellationToken cancellationToken = default)
        => await FileValidationEngine.ValidateAsync(file, ResolveImagePolicy(formats, maxSize), cancellationToken) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière synchrone que le fichier est une vidéo valide parmi les formats spécifiés.</summary>
    public static bool IsVideo(this IFormFile? file, VideoFormat formats = VideoFormat.All, FileSize? maxSize = null)
        => FileValidationEngine.Validate(file, ResolveVideoPolicy(formats, maxSize)) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière asynchrone que le fichier est une vidéo valide parmi les formats spécifiés.</summary>
    public static async ValueTask<bool> IsVideoAsync(this IFormFile? file, VideoFormat formats = VideoFormat.All, FileSize? maxSize = null, CancellationToken cancellationToken = default)
        => await FileValidationEngine.ValidateAsync(file, ResolveVideoPolicy(formats, maxSize), cancellationToken) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière synchrone que le fichier est un document valide parmi les formats spécifiés.</summary>
    public static bool IsDocument(this IFormFile? file, DocumentFormat formats = DocumentFormat.All, FileSize? maxSize = null)
        => FileValidationEngine.Validate(file, ResolveDocumentPolicy(formats, maxSize)) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière asynchrone que le fichier est un document valide parmi les formats spécifiés.</summary>
    public static async ValueTask<bool> IsDocumentAsync(this IFormFile? file, DocumentFormat formats = DocumentFormat.All, FileSize? maxSize = null, CancellationToken cancellationToken = default)
        => await FileValidationEngine.ValidateAsync(file, ResolveDocumentPolicy(formats, maxSize), cancellationToken) == FileValidationStatus.Valid;

    // =========================================================================
    // 3. MÉTHODES UNITAIRES DIRECTES (IMAGES)
    // =========================================================================

    /// <summary>Vérifie de manière synchrone que le fichier est une image JPEG valide.</summary>
    public static bool IsJpg(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Jpg, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image JPEG valide.</summary>
    public static ValueTask<bool> IsJpgAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Jpg, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une image PNG valide.</summary>
    public static bool IsPng(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Png, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image PNG valide.</summary>
    public static ValueTask<bool> IsPngAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Png, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une image WebP valide.</summary>
    public static bool IsWebp(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Webp, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image WebP valide.</summary>
    public static ValueTask<bool> IsWebpAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Webp, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une image GIF valide.</summary>
    public static bool IsGif(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Gif, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image GIF valide.</summary>
    public static ValueTask<bool> IsGifAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Gif, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une image BMP valide.</summary>
    public static bool IsBmp(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Bmp, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image BMP valide.</summary>
    public static ValueTask<bool> IsBmpAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Bmp, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une image SVG valide et exempte de scripts ou d'entités externes (XXE).</summary>
    public static bool IsSvg(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Svg, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image SVG valide et exempte de scripts ou d'entités externes (XXE).</summary>
    public static ValueTask<bool> IsSvgAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Svg, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une icône ICO valide.</summary>
    public static bool IsIco(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Ico, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une icône ICO valide.</summary>
    public static ValueTask<bool> IsIcoAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Ico, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une image HEIC valide.</summary>
    public static bool IsHeic(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Heic, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image HEIC valide.</summary>
    public static ValueTask<bool> IsHeicAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Heic, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une image AVIF valide.</summary>
    public static bool IsAvif(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Avif, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image AVIF valide.</summary>
    public static ValueTask<bool> IsAvifAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Avif, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une image TIFF valide.</summary>
    public static bool IsTiff(this IFormFile? file, FileSize? maxSize = null) => file.IsImage(ImageFormat.Tiff, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une image TIFF valide.</summary>
    public static ValueTask<bool> IsTiffAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsImageAsync(ImageFormat.Tiff, maxSize, ct);

    // =========================================================================
    // 4. MÉTHODES UNITAIRES DIRECTES (VIDÉOS)
    // =========================================================================

    /// <summary>Vérifie de manière synchrone que le fichier est une vidéo MP4 valide.</summary>
    public static bool IsMp4(this IFormFile? file, FileSize? maxSize = null) => file.IsVideo(VideoFormat.Mp4, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une vidéo MP4 valide.</summary>
    public static ValueTask<bool> IsMp4Async(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsVideoAsync(VideoFormat.Mp4, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une vidéo MOV (QuickTime) valide.</summary>
    public static bool IsMov(this IFormFile? file, FileSize? maxSize = null) => file.IsVideo(VideoFormat.Mov, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une vidéo MOV (QuickTime) valide.</summary>
    public static ValueTask<bool> IsMovAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsVideoAsync(VideoFormat.Mov, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une vidéo WebM valide.</summary>
    public static bool IsWebm(this IFormFile? file, FileSize? maxSize = null) => file.IsVideo(VideoFormat.Webm, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une vidéo WebM valide.</summary>
    public static ValueTask<bool> IsWebmAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsVideoAsync(VideoFormat.Webm, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une vidéo AVI valide.</summary>
    public static bool IsAvi(this IFormFile? file, FileSize? maxSize = null) => file.IsVideo(VideoFormat.Avi, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une vidéo AVI valide.</summary>
    public static ValueTask<bool> IsAviAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsVideoAsync(VideoFormat.Avi, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une vidéo MKV (Matroska) valide.</summary>
    public static bool IsMkv(this IFormFile? file, FileSize? maxSize = null) => file.IsVideo(VideoFormat.Mkv, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une vidéo MKV (Matroska) valide.</summary>
    public static ValueTask<bool> IsMkvAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsVideoAsync(VideoFormat.Mkv, maxSize, ct);

    // =========================================================================
    // 5. MÉTHODES UNITAIRES DIRECTES (DOCUMENTS)
    // =========================================================================

    /// <summary>Vérifie de manière synchrone que le fichier est un document PDF valide et exempt de JavaScript embarqué.</summary>
    public static bool IsPdf(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Pdf, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un document PDF valide et exempt de JavaScript embarqué.</summary>
    public static ValueTask<bool> IsPdfAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Pdf, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un document Word (.docx) valide et conforme OpenXML.</summary>
    public static bool IsDocx(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Docx, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un document Word (.docx) valide et conforme OpenXML.</summary>
    public static ValueTask<bool> IsDocxAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Docx, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un classeur Excel (.xlsx) valide et conforme OpenXML.</summary>
    public static bool IsXlsx(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Xlsx, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un classeur Excel (.xlsx) valide et conforme OpenXML.</summary>
    public static ValueTask<bool> IsXlsxAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Xlsx, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une présentation PowerPoint (.pptx) valide et conforme OpenXML.</summary>
    public static bool IsPptx(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Pptx, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une présentation PowerPoint (.pptx) valide et conforme OpenXML.</summary>
    public static ValueTask<bool> IsPptxAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Pptx, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un CSV valide et exempt d'injection de formules.</summary>
    public static bool IsCsv(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Csv, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un CSV valide et exempt d'injection de formules.</summary>
    public static ValueTask<bool> IsCsvAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Csv, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un fichier texte brut (.txt) valide.</summary>
    public static bool IsTxt(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Txt, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un fichier texte brut (.txt) valide.</summary>
    public static ValueTask<bool> IsTxtAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Txt, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un document JSON valide.</summary>
    public static bool IsJson(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Json, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un document JSON valide.</summary>
    public static ValueTask<bool> IsJsonAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Json, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un document XML valide et exempt d'entités externes (XXE).</summary>
    public static bool IsXml(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Xml, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un document XML valide et exempt d'entités externes (XXE).</summary>
    public static ValueTask<bool> IsXmlAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Xml, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un document RTF valide.</summary>
    public static bool IsRtf(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Rtf, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un document RTF valide.</summary>
    public static ValueTask<bool> IsRtfAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Rtf, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un document OpenDocument Texte (.odt) valide.</summary>
    public static bool IsOdt(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Odt, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un document OpenDocument Texte (.odt) valide.</summary>
    public static ValueTask<bool> IsOdtAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Odt, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un classeur OpenDocument (.ods) valide.</summary>
    public static bool IsOds(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Ods, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un classeur OpenDocument (.ods) valide.</summary>
    public static ValueTask<bool> IsOdsAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Ods, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une présentation OpenDocument (.odp) valide.</summary>
    public static bool IsOdp(this IFormFile? file, FileSize? maxSize = null) => file.IsDocument(DocumentFormat.Odp, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une présentation OpenDocument (.odp) valide.</summary>
    public static ValueTask<bool> IsOdpAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsDocumentAsync(DocumentFormat.Odp, maxSize, ct);

    // =========================================================================
    // 6. VALIDATION DIRECTE AUDIO -> Retourne bool
    // =========================================================================

    /// <summary>Vérifie de manière synchrone que le fichier est un fichier audio valide parmi les formats spécifiés.</summary>
    public static bool IsAudio(this IFormFile? file, AudioFormat formats = AudioFormat.All, FileSize? maxSize = null)
        => FileValidationEngine.Validate(file, ResolveAudioPolicy(formats, maxSize)) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière asynchrone que le fichier est un fichier audio valide parmi les formats spécifiés.</summary>
    public static async ValueTask<bool> IsAudioAsync(this IFormFile? file, AudioFormat formats = AudioFormat.All, FileSize? maxSize = null, CancellationToken cancellationToken = default)
        => await FileValidationEngine.ValidateAsync(file, ResolveAudioPolicy(formats, maxSize), cancellationToken) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière synchrone que le fichier est un fichier audio MP3 valide.</summary>
    public static bool IsMp3(this IFormFile? file, FileSize? maxSize = null) => file.IsAudio(AudioFormat.Mp3, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un fichier audio MP3 valide.</summary>
    public static ValueTask<bool> IsMp3Async(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsAudioAsync(AudioFormat.Mp3, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un fichier audio WAV valide.</summary>
    public static bool IsWav(this IFormFile? file, FileSize? maxSize = null) => file.IsAudio(AudioFormat.Wav, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un fichier audio WAV valide.</summary>
    public static ValueTask<bool> IsWavAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsAudioAsync(AudioFormat.Wav, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un fichier audio OGG valide.</summary>
    public static bool IsOgg(this IFormFile? file, FileSize? maxSize = null) => file.IsAudio(AudioFormat.Ogg, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un fichier audio OGG valide.</summary>
    public static ValueTask<bool> IsOggAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsAudioAsync(AudioFormat.Ogg, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un fichier audio FLAC valide.</summary>
    public static bool IsFlac(this IFormFile? file, FileSize? maxSize = null) => file.IsAudio(AudioFormat.Flac, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un fichier audio FLAC valide.</summary>
    public static ValueTask<bool> IsFlacAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsAudioAsync(AudioFormat.Flac, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un fichier audio M4A valide.</summary>
    public static bool IsM4a(this IFormFile? file, FileSize? maxSize = null) => file.IsAudio(AudioFormat.M4a, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un fichier audio M4A valide.</summary>
    public static ValueTask<bool> IsM4aAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsAudioAsync(AudioFormat.M4a, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un vrai fichier audio AAC (.aac).</summary>
    public static bool IsAac(this IFormFile? file, FileSize? maxSize = null) => file.IsAudio(AudioFormat.Aac, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un vrai fichier audio AAC (.aac).</summary>
    public static ValueTask<bool> IsAacAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsAudioAsync(AudioFormat.Aac, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un vrai fichier audio Opus (.opus).</summary>
    public static bool IsOpus(this IFormFile? file, FileSize? maxSize = null) => file.IsAudio(AudioFormat.Opus, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un vrai fichier audio Opus (.opus).</summary>
    public static ValueTask<bool> IsOpusAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsAudioAsync(AudioFormat.Opus, maxSize, ct);

    // =========================================================================
    // 7. VALIDATION DIRECTE ARCHIVES -> Retourne bool
    // =========================================================================

    /// <summary>Vérifie de manière synchrone que le fichier est une vraie archive parmi les formats choisis.</summary>
    public static bool IsArchive(this IFormFile? file, ArchiveFormat formats = ArchiveFormat.All, FileSize? maxSize = null)
        => FileValidationEngine.Validate(file, ResolveArchivePolicy(formats, maxSize)) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière asynchrone que le fichier est une vraie archive parmi les formats choisis.</summary>
    public static async ValueTask<bool> IsArchiveAsync(this IFormFile? file, ArchiveFormat formats = ArchiveFormat.All, FileSize? maxSize = null, CancellationToken cancellationToken = default)
        => await FileValidationEngine.ValidateAsync(file, ResolveArchivePolicy(formats, maxSize), cancellationToken) == FileValidationStatus.Valid;

    /// <summary>Vérifie de manière synchrone que le fichier est une vraie archive ZIP sûre (non piégée et non surdimensionnée).</summary>
    public static bool IsZip(this IFormFile? file, FileSize? maxSize = null) => file.IsArchive(ArchiveFormat.Zip, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une vraie archive ZIP sûre (non piégée et non surdimensionnée).</summary>
    public static ValueTask<bool> IsZipAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsArchiveAsync(ArchiveFormat.Zip, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est un vrai fichier compressé GZIP (.gz).</summary>
    public static bool IsGzip(this IFormFile? file, FileSize? maxSize = null) => file.IsArchive(ArchiveFormat.Gzip, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est un vrai fichier compressé GZIP (.gz).</summary>
    public static ValueTask<bool> IsGzipAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsArchiveAsync(ArchiveFormat.Gzip, maxSize, ct);

    /// <summary>Vérifie de manière synchrone que le fichier est une vraie archive TAR (.tar).</summary>
    public static bool IsTar(this IFormFile? file, FileSize? maxSize = null) => file.IsArchive(ArchiveFormat.Tar, maxSize);
    /// <summary>Vérifie de manière asynchrone que le fichier est une vraie archive TAR (.tar).</summary>
    public static ValueTask<bool> IsTarAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default) => file.IsArchiveAsync(ArchiveFormat.Tar, maxSize, ct);

    // =========================================================================
    // 8. NETTOYAGE ET VALIDATION (SANITIZATION) -> Retourne un flux propre
    // =========================================================================

    /// <summary>
    /// Vérifie le fichier selon la politique par défaut, nettoie automatiquement tout contenu dangereux ou caché
    /// (scripts dans les images SVG, macros dans Word/Excel/PowerPoint, formules dans les CSV, données cachées comme le GPS dans les photos JPEG/PNG)
    /// et vous renvoie le fichier propre prêt à être enregistré.
    /// </summary>
    public static StreamValidationResult SanitizeAndValidate(this IFormFile? file)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null);

        return FileValidationEngine.ValidateAndSanitize(file, policy);
    }

    /// <summary>
    /// Vérifie de manière asynchrone le fichier selon la politique par défaut, nettoie automatiquement tout contenu dangereux ou caché
    /// (scripts, macros, formules, localisation GPS) et vous renvoie le fichier propre prêt à être enregistré.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateAsync(
        this IFormFile? file,
        CancellationToken cancellationToken = default)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null));

        return FileValidationEngine.ValidateAndSanitizeAsync(file, policy, cancellationToken);
    }

    /// <summary>
    /// Vérifie le fichier selon une politique nommée, nettoie automatiquement tout contenu dangereux ou caché
    /// (scripts, macros, formules, données cachées dans les photos) et vous renvoie le fichier propre prêt à être enregistré.
    /// </summary>
    public static StreamValidationResult SanitizeAndValidate(this IFormFile? file, string policyName)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null);

        return FileValidationEngine.ValidateAndSanitize(file, policy);
    }

    /// <summary>
    /// Vérifie de manière asynchrone le fichier selon une politique nommée, nettoie automatiquement tout contenu dangereux ou caché
    /// (scripts, macros, formules, données cachées dans les photos) et vous renvoie le fichier propre prêt à être enregistré.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateAsync(
        this IFormFile? file,
        string policyName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, Stream.Null));

        return FileValidationEngine.ValidateAndSanitizeAsync(file, policy, cancellationToken);
    }

    /// <summary>
    /// Vérifie le fichier selon une politique autonome, nettoie automatiquement tout contenu dangereux ou caché
    /// et vous renvoie le fichier propre prêt à être enregistré.
    /// </summary>
    public static StreamValidationResult SanitizeAndValidate(this IFormFile? file, FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return FileValidationEngine.ValidateAndSanitize(file, policy);
    }

    /// <summary>
    /// Vérifie de manière asynchrone le fichier selon une politique autonome, nettoie automatiquement tout contenu dangereux ou caché
    /// et vous renvoie le fichier propre prêt à être enregistré.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateAsync(
        this IFormFile? file,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return FileValidationEngine.ValidateAndSanitizeAsync(file, policy, cancellationToken);
    }

    // --- One-shot synchrone avec out Stream? ---

    /// <summary>
    /// Vérifie que le fichier est une vraie image parmi les formats choisis, supprime ses éléments dangereux ou cachés
    /// (scripts sur SVG, localisation GPS et données d'appareil photo sur JPEG/PNG) et renvoie le flux nettoyé dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsImage(this IFormFile? file, out Stream? sanitizedStream, ImageFormat formats = ImageFormat.All, FileSize? maxSize = null)
        => TrySanitizeSync(file, ResolveImagePolicy(formats, maxSize), out sanitizedStream);

    /// <summary>
    /// Vérifie que le fichier est un vrai document parmi les formats choisis, supprime ses éléments dangereux
    /// (macros Word/Excel/PowerPoint, formules piégées dans les CSV, failles dans les XML) et renvoie le flux nettoyé dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsDocument(this IFormFile? file, out Stream? sanitizedStream, DocumentFormat formats = DocumentFormat.All, FileSize? maxSize = null)
        => TrySanitizeSync(file, ResolveDocumentPolicy(formats, maxSize), out sanitizedStream);

    /// <summary>
    /// Vérifie que le fichier est une vraie photo JPEG, retire automatiquement ses informations cachées
    /// (comme la localisation GPS ou le modèle d'appareil photo) sans toucher à la qualité de l'image, et renvoie le flux propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsJpg(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsImage(out sanitizedStream, ImageFormat.Jpg, maxSize);

    /// <summary>
    /// Vérifie que le fichier est une vraie image PNG, retire automatiquement ses informations cachées (textes et données EXIF)
    /// sans toucher à l'image, et renvoie le flux propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsPng(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsImage(out sanitizedStream, ImageFormat.Png, maxSize);

    /// <summary>
    /// Vérifie que le fichier est une vraie image WebP, retire automatiquement ses informations cachées (EXIF et XMP)
    /// sans toucher à la qualité de l'image, et renvoie le flux propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsWebp(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsImage(out sanitizedStream, ImageFormat.Webp, maxSize);

    /// <summary>
    /// Vérifie que le fichier est une vraie image SVG, supprime automatiquement tout code caché ou dangereux (scripts, liens piégés)
    /// et renvoie le dessin SVG propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsSvg(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsImage(out sanitizedStream, ImageFormat.Svg, maxSize);

    /// <summary>
    /// Vérifie que le fichier est un vrai tableau CSV, neutralise automatiquement toute formule dangereuse
    /// (pour éviter qu'Excel n'exécute une commande à l'ouverture) et renvoie le CSV propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsCsv(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsDocument(out sanitizedStream, DocumentFormat.Csv, maxSize);

    /// <summary>
    /// Vérifie que le fichier est un vrai document XML, supprime automatiquement les déclarations dangereuses pouvant lire des fichiers sur votre serveur
    /// et renvoie le document XML propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsXml(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsDocument(out sanitizedStream, DocumentFormat.Xml, maxSize);

    /// <summary>
    /// Vérifie que le fichier est un vrai document Word (.docx), retire automatiquement les macros et liens externes suspects
    /// et renvoie le document Word propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsDocx(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsDocument(out sanitizedStream, DocumentFormat.Docx, maxSize);

    /// <summary>
    /// Vérifie que le fichier est un vrai classeur Excel (.xlsx), retire automatiquement les macros et liens externes suspects
    /// et renvoie le classeur Excel propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsXlsx(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsDocument(out sanitizedStream, DocumentFormat.Xlsx, maxSize);

    /// <summary>
    /// Vérifie que le fichier est une vraie présentation PowerPoint (.pptx), retire automatiquement les macros et liens externes suspects
    /// et renvoie la présentation propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsPptx(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsDocument(out sanitizedStream, DocumentFormat.Pptx, maxSize);

    /// <summary>
    /// Vérifie que le fichier est un vrai document OpenDocument Texte (.odt), retire automatiquement les macros et scripts embarqués
    /// et renvoie le document propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsOdt(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsDocument(out sanitizedStream, DocumentFormat.Odt, maxSize);

    /// <summary>
    /// Vérifie que le fichier est un vrai classeur OpenDocument (.ods), retire automatiquement les macros et scripts embarqués
    /// et renvoie le classeur propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsOds(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsDocument(out sanitizedStream, DocumentFormat.Ods, maxSize);

    /// <summary>
    /// Vérifie que le fichier est une vraie présentation OpenDocument (.odp), retire automatiquement les macros et scripts embarqués
    /// et renvoie la présentation propre dans <paramref name="sanitizedStream"/>.
    /// </summary>
    public static bool IsOdp(this IFormFile? file, out Stream? sanitizedStream, FileSize? maxSize = null)
        => file.IsDocument(out sanitizedStream, DocumentFormat.Odp, maxSize);

    // --- One-shot asynchrone (SanitizeAndValidate*Async) ---

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est une vraie image parmi les formats choisis,
    /// supprime ses éléments dangereux ou cachés (scripts sur SVG, localisation GPS et données cachées sur JPEG/PNG)
    /// et vous renvoie le résultat accompagné du fichier propre prêt à être enregistré.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateImageAsync(
        this IFormFile? file,
        ImageFormat formats = ImageFormat.All,
        FileSize? maxSize = null,
        CancellationToken ct = default)
        => FileValidationEngine.ValidateAndSanitizeAsync(file, ResolveImagePolicy(formats, maxSize), ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est un vrai document parmi les formats choisis,
    /// supprime ses éléments dangereux (macros Word/Excel/PowerPoint, formules piégées dans les CSV, failles dans les XML)
    /// et vous renvoie le résultat accompagné du fichier propre prêt à être enregistré.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateDocumentAsync(
        this IFormFile? file,
        DocumentFormat formats = DocumentFormat.All,
        FileSize? maxSize = null,
        CancellationToken ct = default)
        => FileValidationEngine.ValidateAndSanitizeAsync(file, ResolveDocumentPolicy(formats, maxSize), ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est une vraie photo JPEG, retire automatiquement ses informations cachées
    /// (localisation GPS, modèle d'appareil photo, commentaires) sans altérer l'image, et vous renvoie le fichier propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateJpgAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateImageAsync(ImageFormat.Jpg, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est une vraie image PNG, retire automatiquement ses informations cachées
    /// (textes et données EXIF) sans altérer l'image, et vous renvoie le fichier propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidatePngAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateImageAsync(ImageFormat.Png, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est une vraie image WebP, retire automatiquement ses informations cachées
    /// (EXIF et XMP) sans altérer l'image, et vous renvoie le fichier propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateWebpAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateImageAsync(ImageFormat.Webp, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est une vraie image SVG, supprime automatiquement tout code caché ou dangereux
    /// (scripts, événements ou liens piégés) et vous renvoie le dessin SVG propre prêt à être affiché en toute sécurité.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateSvgAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateImageAsync(ImageFormat.Svg, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est un vrai tableau CSV, neutralise automatiquement toute formule dangereuse
    /// pouvant s'exécuter à l'ouverture dans Excel, et vous renvoie le CSV propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateCsvAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateDocumentAsync(DocumentFormat.Csv, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est un vrai document XML, supprime automatiquement les déclarations dangereuses
    /// et vous renvoie le document XML propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateXmlAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateDocumentAsync(DocumentFormat.Xml, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est un vrai document Word (.docx), retire automatiquement les macros et liens externes suspects,
    /// et vous renvoie le document Word propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateDocxAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateDocumentAsync(DocumentFormat.Docx, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est un vrai classeur Excel (.xlsx), retire automatiquement les macros et liens externes suspects,
    /// et vous renvoie le classeur Excel propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateXlsxAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateDocumentAsync(DocumentFormat.Xlsx, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est une vraie présentation PowerPoint (.pptx), retire automatiquement les macros et liens externes suspects,
    /// et vous renvoie la présentation propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidatePptxAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateDocumentAsync(DocumentFormat.Pptx, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est un vrai document OpenDocument Texte (.odt), retire automatiquement les macros et scripts embarqués,
    /// et vous renvoie le document propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateOdtAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateDocumentAsync(DocumentFormat.Odt, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est un vrai classeur OpenDocument (.ods), retire automatiquement les macros et scripts embarqués,
    /// et vous renvoie le classeur propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateOdsAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateDocumentAsync(DocumentFormat.Ods, maxSize, ct);

    /// <summary>
    /// Vérifie de manière asynchrone que le fichier est une vraie présentation OpenDocument (.odp), retire automatiquement les macros et scripts embarqués,
    /// et vous renvoie la présentation propre.
    /// </summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateOdpAsync(this IFormFile? file, FileSize? maxSize = null, CancellationToken ct = default)
        => file.SanitizeAndValidateDocumentAsync(DocumentFormat.Odp, maxSize, ct);

    private static bool TrySanitizeSync(IFormFile? file, FileValidationPolicy policy, out Stream? sanitizedStream)
    {
        var result = FileValidationEngine.ValidateAndSanitize(file, policy);
        if (result.IsValid)
        {
            sanitizedStream = result.Stream;
            return true;
        }

        sanitizedStream = null;
        return false;
    }

    // =========================================================================
    // HELPERS INTERNES DE RÉSOLUTION DU CACHE
    // =========================================================================

    private static FileValidationPolicy ResolveImagePolicy(ImageFormat formats, FileSize? maxSize)
    {
        if (maxSize is null)
        {
            return formats switch
            {
                ImageFormat.All => AllImagesPolicy,
                ImageFormat.Jpg => JpgPolicy,
                ImageFormat.Png => PngPolicy,
                ImageFormat.Webp => WebpPolicy,
                ImageFormat.Gif => GifPolicy,
                ImageFormat.Bmp => BmpPolicy,
                ImageFormat.Svg => SvgPolicy,
                ImageFormat.Ico => IcoPolicy,
                ImageFormat.Heic => HeicPolicy,
                ImageFormat.Avif => AvifPolicy,
                ImageFormat.Tiff => TiffPolicy,
                _ => new FileValidationPolicy(formats, VideoFormat.None, DocumentFormat.None, null)
            };
        }

        return new FileValidationPolicy(formats, VideoFormat.None, DocumentFormat.None, maxSize);
    }

    private static FileValidationPolicy ResolveVideoPolicy(VideoFormat formats, FileSize? maxSize)
    {
        if (maxSize is null)
        {
            return formats switch
            {
                VideoFormat.All => AllVideosPolicy,
                VideoFormat.Mp4 => Mp4Policy,
                VideoFormat.Mov => MovPolicy,
                VideoFormat.Webm => WebmPolicy,
                VideoFormat.Avi => AviPolicy,
                VideoFormat.Mkv => MkvPolicy,
                _ => new FileValidationPolicy(ImageFormat.None, formats, DocumentFormat.None, null)
            };
        }

        return new FileValidationPolicy(ImageFormat.None, formats, DocumentFormat.None, maxSize);
    }

    private static FileValidationPolicy ResolveDocumentPolicy(DocumentFormat formats, FileSize? maxSize)
    {
        if (maxSize is null)
        {
            return formats switch
            {
                DocumentFormat.All => AllDocumentsPolicy,
                DocumentFormat.Pdf => PdfPolicy,
                DocumentFormat.Docx => DocxPolicy,
                DocumentFormat.Xlsx => XlsxPolicy,
                DocumentFormat.Pptx => PptxPolicy,
                DocumentFormat.Csv => CsvPolicy,
                DocumentFormat.Txt => TxtPolicy,
                DocumentFormat.Json => JsonPolicy,
                DocumentFormat.Xml => XmlPolicy,
                DocumentFormat.Rtf => RtfPolicy,
                DocumentFormat.Odt => OdtPolicy,
                DocumentFormat.Ods => OdsPolicy,
                DocumentFormat.Odp => OdpPolicy,
                _ => new FileValidationPolicy(ImageFormat.None, VideoFormat.None, formats, null)
            };
        }

        return new FileValidationPolicy(ImageFormat.None, VideoFormat.None, formats, maxSize);
    }

    private static FileValidationPolicy ResolveAudioPolicy(AudioFormat formats, FileSize? maxSize)
    {
        if (maxSize is null)
        {
            return formats switch
            {
                AudioFormat.All => AllAudiosPolicy,
                AudioFormat.Mp3 => Mp3Policy,
                AudioFormat.Wav => WavPolicy,
                AudioFormat.Ogg => OggPolicy,
                AudioFormat.Flac => FlacPolicy,
                AudioFormat.M4a => M4aPolicy,
                AudioFormat.Aac => AacPolicy,
                AudioFormat.Opus => OpusPolicy,
                _ => new FileValidationPolicy(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: formats)
            };
        }

        return new FileValidationPolicy(ImageFormat.None, VideoFormat.None, DocumentFormat.None, maxSize, allowedAudios: formats);
    }

    /// <summary>
    /// Génère un nom de fichier aléatoire sûr prêt pour le stockage (disque, S3, Azure Blob),
    /// basé sur un <c>Guid</c> aléatoire (<c>Guid.NewGuid()</c> par défaut, ou <c>Guid.CreateVersion7()</c> si <paramref name="useGuidV7"/> vaut <see langword="true"/>)
    /// suivi uniquement de la dernière extension nettoyée (lettres et chiffres ASCII en minuscules, sans chemin ni double extension).
    /// </summary>
    /// <param name="file">Le fichier uploadé dont on souhaite dériver un nom de stockage sûr.</param>
    /// <param name="useGuidV7">Utilise <c>Guid.CreateVersion7()</c> (ordonné chronologiquement) au lieu de <c>Guid.NewGuid()</c> (<see langword="false"/> par défaut).</param>
    /// <returns>Un nom de fichier aléatoire sûr (ex. <c>0193a2f14b2c7e8d9a1b2c3d4e5f6a7b.png</c>).</returns>
    public static string ToRandomFileName(this IFormFile? file, bool useGuidV7 = false)
        => FileValidationEngine.GenerateRandomFileName(file?.FileName, useGuidV7);

    private static FileValidationPolicy ResolveArchivePolicy(ArchiveFormat formats, FileSize? maxSize)
    {
        if (maxSize is null)
        {
            return formats switch
            {
                ArchiveFormat.All => AllArchivesPolicy,
                ArchiveFormat.Zip => ZipPolicy,
                ArchiveFormat.Gzip => GzipPolicy,
                ArchiveFormat.Tar => TarPolicy,
                _ => new FileValidationPolicy(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedArchives: formats)
            };
        }

        return new FileValidationPolicy(ImageFormat.None, VideoFormat.None, DocumentFormat.None, maxSize, allowedArchives: formats);
    }
}
