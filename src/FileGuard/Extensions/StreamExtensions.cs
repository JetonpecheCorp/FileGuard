using FileGuard.Abstractions;
using FileGuard.Internal;
using FileGuard.Policies;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes d'extension pour valider des flux <see cref="Stream"/> bruts (navigables ou non-navigables).
/// </summary>
public static class StreamExtensions
{
    /// <summary>
    /// Valide un flux brut (navigable ou réseau non-navigable) selon la politique par défaut
    /// et retourne le résultat accompagné du flux complet rejouable.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this Stream? stream, string fileName)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, stream ?? Stream.Null);

        return FileValidationEngine.ValidateStream(stream, fileName, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone un flux brut selon la politique par défaut.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this Stream? stream,
        string fileName,
        CancellationToken cancellationToken = default)
    {
        if (!FilePolicyRegistry.TryGetDefaultPolicy(out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, stream ?? Stream.Null));

        return FileValidationEngine.ValidateStreamAsync(stream, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide un flux brut selon une politique nommée enregistrée via AddFileGuard.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this Stream? stream, string fileName, string policyName)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return new StreamValidationResult(FileValidationStatus.PolicyNotFound, stream ?? Stream.Null);

        return FileValidationEngine.ValidateStream(stream, fileName, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone un flux brut selon une politique nommée.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this Stream? stream,
        string fileName,
        string policyName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyName) || !FilePolicyRegistry.TryGetPolicy(policyName, out var policy) || policy is null)
            return ValueTask.FromResult(new StreamValidationResult(FileValidationStatus.PolicyNotFound, stream ?? Stream.Null));

        return FileValidationEngine.ValidateStreamAsync(stream, fileName, policy, cancellationToken);
    }

    /// <summary>
    /// Valide un flux brut selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static StreamValidationResult ValidateWithPolicy(this Stream? stream, string fileName, FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return FileValidationEngine.ValidateStream(stream, fileName, policy);
    }

    /// <summary>
    /// Valide de manière asynchrone un flux brut selon une instance autonome de <see cref="FileValidationPolicy"/>.
    /// </summary>
    public static ValueTask<StreamValidationResult> ValidateWithPolicyAsync(
        this Stream? stream,
        string fileName,
        FileValidationPolicy policy,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        return FileValidationEngine.ValidateStreamAsync(stream, fileName, policy, cancellationToken);
    }

    // =========================================================================
    // CACHE STATIQUE DES POLITIQUES STREAM (ZÉRO ALLOCATION QUAND maxSize == null)
    // =========================================================================

    private static readonly FileValidationPolicy PngPolicy = new(ImageFormat.Png, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy JpgPolicy = new(ImageFormat.Jpg, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy WebpPolicy = new(ImageFormat.Webp, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy SvgPolicy = new(ImageFormat.Svg, VideoFormat.None, DocumentFormat.None, null);
    private static readonly FileValidationPolicy PdfPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Pdf, null);
    private static readonly FileValidationPolicy CsvPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Csv, null);
    private static readonly FileValidationPolicy ZipPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.None, null, allowedArchives: ArchiveFormat.Zip);

    private static readonly FileValidationPolicy SanitizeSvgPolicy = new(ImageFormat.Svg, VideoFormat.None, DocumentFormat.None, null, sanitizeContent: true);
    private static readonly FileValidationPolicy SanitizeJpgPolicy = new(ImageFormat.Jpg, VideoFormat.None, DocumentFormat.None, null, sanitizeContent: true);
    private static readonly FileValidationPolicy SanitizePngPolicy = new(ImageFormat.Png, VideoFormat.None, DocumentFormat.None, null, sanitizeContent: true);
    private static readonly FileValidationPolicy SanitizeWebpPolicy = new(ImageFormat.Webp, VideoFormat.None, DocumentFormat.None, null, sanitizeContent: true);
    private static readonly FileValidationPolicy SanitizeCsvPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Csv, null, sanitizeContent: true);
    private static readonly FileValidationPolicy SanitizeXmlPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Xml, null, sanitizeContent: true);
    private static readonly FileValidationPolicy SanitizeDocxPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Docx, null, sanitizeContent: true);
    private static readonly FileValidationPolicy SanitizeOdtPolicy = new(ImageFormat.None, VideoFormat.None, DocumentFormat.Odt, null, sanitizeContent: true);

    // =========================================================================
    // MÉTHODES ONE-SHOT SUR STREAM (NAVIGABLES OU NON-NAVIGABLES)
    // =========================================================================

    /// <summary>Vérifie de manière asynchrone que le flux est une vraie image PNG et le renvoie prêt à être lu depuis le début.</summary>
    public static ValueTask<StreamValidationResult> IsPngAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.png", maxSize is null ? PngPolicy : CreateImagePolicy(ImageFormat.Png, maxSize, sanitize: false), ct);

    /// <summary>Vérifie de manière asynchrone que le flux est une vraie photo JPEG complète et le renvoie prêt à être lu depuis le début.</summary>
    public static ValueTask<StreamValidationResult> IsJpgAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.jpg", maxSize is null ? JpgPolicy : CreateImagePolicy(ImageFormat.Jpg, maxSize, sanitize: false), ct);

    /// <summary>Vérifie de manière asynchrone que le flux est une vraie image WebP et le renvoie prêt à être lu depuis le début.</summary>
    public static ValueTask<StreamValidationResult> IsWebpAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.webp", maxSize is null ? WebpPolicy : CreateImagePolicy(ImageFormat.Webp, maxSize, sanitize: false), ct);

    /// <summary>Vérifie de manière asynchrone que le flux est une vraie image SVG sans code dangereux et le renvoie prêt à être lu depuis le début.</summary>
    public static ValueTask<StreamValidationResult> IsSvgAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.svg", maxSize is null ? SvgPolicy : CreateImagePolicy(ImageFormat.Svg, maxSize, sanitize: false), ct);

    /// <summary>Vérifie de manière asynchrone que le flux est un vrai document PDF sans code caché et le renvoie prêt à être lu depuis le début.</summary>
    public static ValueTask<StreamValidationResult> IsPdfAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.pdf", maxSize is null ? PdfPolicy : CreateDocumentPolicy(DocumentFormat.Pdf, maxSize, sanitize: false), ct);

    /// <summary>Vérifie de manière asynchrone que le flux est un vrai tableau CSV sans formules dangereuses et le renvoie prêt à être lu depuis le début.</summary>
    public static ValueTask<StreamValidationResult> IsCsvAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.csv", maxSize is null ? CsvPolicy : CreateDocumentPolicy(DocumentFormat.Csv, maxSize, sanitize: false), ct);

    /// <summary>Vérifie de manière asynchrone que le flux est une vraie archive ZIP sûre et le renvoie prêt à être lu depuis le début.</summary>
    public static ValueTask<StreamValidationResult> IsZipAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.zip", maxSize is null ? ZipPolicy : new FileValidationPolicy(ImageFormat.None, VideoFormat.None, DocumentFormat.None, maxSize, allowedArchives: ArchiveFormat.Zip), ct);

    /// <summary>Vérifie et nettoie automatiquement un flux SVG (retire scripts, événements et failles) puis renvoie le flux propre.</summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateSvgAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.svg", maxSize is null ? SanitizeSvgPolicy : CreateImagePolicy(ImageFormat.Svg, maxSize, sanitize: true), ct);

    /// <summary>Vérifie et nettoie automatiquement une photo JPEG (retire localisation GPS, EXIF et commentaires) puis renvoie le flux propre.</summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateJpgAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.jpg", maxSize is null ? SanitizeJpgPolicy : CreateImagePolicy(ImageFormat.Jpg, maxSize, sanitize: true), ct);

    /// <summary>Vérifie et nettoie automatiquement une image PNG (retire données cachées EXIF et textes) puis renvoie le flux propre.</summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidatePngAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.png", maxSize is null ? SanitizePngPolicy : CreateImagePolicy(ImageFormat.Png, maxSize, sanitize: true), ct);

    /// <summary>Vérifie et nettoie automatiquement une image WebP (retire EXIF et XMP) puis renvoie le flux propre.</summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateWebpAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.webp", maxSize is null ? SanitizeWebpPolicy : CreateImagePolicy(ImageFormat.Webp, maxSize, sanitize: true), ct);

    /// <summary>Vérifie et nettoie automatiquement un tableau CSV (neutralise les formules dangereuses) puis renvoie le flux propre.</summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateCsvAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.csv", maxSize is null ? SanitizeCsvPolicy : CreateDocumentPolicy(DocumentFormat.Csv, maxSize, sanitize: true), ct);

    /// <summary>Vérifie et nettoie automatiquement un document XML (supprime les déclarations dangereuses) puis renvoie le flux propre.</summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateXmlAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.xml", maxSize is null ? SanitizeXmlPolicy : CreateDocumentPolicy(DocumentFormat.Xml, maxSize, sanitize: true), ct);

    /// <summary>Vérifie et nettoie automatiquement un document Word (.docx) en retirant les macros et liens externes suspects.</summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateDocxAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.docx", maxSize is null ? SanitizeDocxPolicy : CreateDocumentPolicy(DocumentFormat.Docx, maxSize, sanitize: true), ct);

    /// <summary>Vérifie et nettoie automatiquement un document OpenDocument (.odt) en retirant les macros et scripts embarqués.</summary>
    public static ValueTask<StreamValidationResult> SanitizeAndValidateOdtAsync(this Stream? stream, FileSize? maxSize = null, CancellationToken ct = default)
        => FileValidationEngine.ValidateStreamAsync(stream, "file.odt", maxSize is null ? SanitizeOdtPolicy : CreateDocumentPolicy(DocumentFormat.Odt, maxSize, sanitize: true), ct);

    private static FileValidationPolicy CreateImagePolicy(ImageFormat format, FileSize? maxSize, bool sanitize)
        => new(format, VideoFormat.None, DocumentFormat.None, maxSize, sanitizeContent: sanitize);

    private static FileValidationPolicy CreateDocumentPolicy(DocumentFormat format, FileSize? maxSize, bool sanitize)
        => new(ImageFormat.None, VideoFormat.None, format, maxSize, sanitizeContent: sanitize);
}

