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

    private static readonly FileValidationPolicy AllAudiosPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.All);
    private static readonly FileValidationPolicy Mp3Policy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Mp3);
    private static readonly FileValidationPolicy WavPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Wav);
    private static readonly FileValidationPolicy OggPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Ogg);
    private static readonly FileValidationPolicy FlacPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.Flac);
    private static readonly FileValidationPolicy M4aPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: AudioFormat.M4a);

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
                _ => new FileValidationPolicy(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedAudios: formats)
            };
        }

        return new FileValidationPolicy(ImageFormat.None, VideoFormat.None, DocumentFormat.None, maxSize, allowedAudios: formats);
    }
}
