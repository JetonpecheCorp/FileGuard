using FileGuard.Abstractions;

namespace FileGuard.Policies;

/// <summary>
/// Builder fluide permettant de configurer une <see cref="FileValidationPolicy"/>.
/// </summary>
public sealed class FilePolicyBuilder
{
    private ImageFormat _allowedImages = ImageFormat.None;
    private VideoFormat _allowedVideos = VideoFormat.None;
    private DocumentFormat _allowedDocuments = DocumentFormat.None;
    private AudioFormat _allowedAudios = AudioFormat.None;
    private FileSize? _maxFileSize;
    private int? _maxArchiveEntries;
    private FileSize? _maxArchiveUncompressedSize;
    private List<CustomFormatRule>? _customRules;

    /// <summary>
    /// Autorise un ou plusieurs formats d'image.
    /// </summary>
    public FilePolicyBuilder AllowImages(ImageFormat formats = ImageFormat.All)
    {
        _allowedImages |= formats;
        return this;
    }

    /// <summary>
    /// Autorise un ou plusieurs formats vidéo.
    /// </summary>
    public FilePolicyBuilder AllowVideos(VideoFormat formats = VideoFormat.All)
    {
        _allowedVideos |= formats;
        return this;
    }

    /// <summary>
    /// Autorise un ou plusieurs formats de document.
    /// </summary>
    public FilePolicyBuilder AllowDocuments(DocumentFormat formats = DocumentFormat.All)
    {
        _allowedDocuments |= formats;
        return this;
    }

    /// <summary>
    /// Autorise un ou plusieurs formats audio.
    /// </summary>
    public FilePolicyBuilder AllowAudios(AudioFormat formats = AudioFormat.All)
    {
        _allowedAudios |= formats;
        return this;
    }

    /// <summary>
    /// Autorise un format binaire personnalisé ou propriétaire via son extension et ses magic bytes.
    /// </summary>
    public FilePolicyBuilder AllowCustomFormat(
        string extension,
        byte[] magicBytes,
        int offset = 0,
        byte[]? mask = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(extension);
        ArgumentNullException.ThrowIfNull(magicBytes);

        if (magicBytes.Length == 0)
            throw new ArgumentException("La signature binaire ne peut pas être vide.", nameof(magicBytes));

        if (mask is not null && mask.Length != magicBytes.Length)
            throw new ArgumentException("Le masque doit avoir exactement la même longueur que magicBytes.", nameof(mask));

        ArgumentOutOfRangeException.ThrowIfNegative(offset);

        _customRules ??= [];
        _customRules.Add(new CustomFormatRule(extension, magicBytes, offset, mask));
        return this;
    }

    /// <summary>
    /// Définit la taille maximale autorisée pour le fichier (accepte FileSize ou un long en octets).
    /// </summary>
    public FilePolicyBuilder MaxSize(FileSize maxSize)
    {
        _maxFileSize = maxSize;
        return this;
    }

    /// <summary>
    /// Personnalise les limites anti-ZIP bomb pour les archives Office (DOCX, XLSX, PPTX).
    /// </summary>
    /// <param name="maxEntries">Nombre maximal d'entrées autorisées dans l'archive (5 000 par défaut).</param>
    /// <param name="maxUncompressedSize">Taille totale décompressée maximale autorisée (100 Mio par défaut).</param>
    public FilePolicyBuilder WithArchiveLimits(int? maxEntries = null, FileSize? maxUncompressedSize = null)
    {
        if (maxEntries.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries.Value);
            _maxArchiveEntries = maxEntries.Value;
        }

        if (maxUncompressedSize.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxUncompressedSize.Value.Bytes);
            _maxArchiveUncompressedSize = maxUncompressedSize.Value;
        }

        return this;
    }

    /// <summary>
    /// Construit l'instance immuable de la politique de validation.
    /// </summary>
    public FileValidationPolicy Build()
    {
        return new FileValidationPolicy(
            _allowedImages,
            _allowedVideos,
            _allowedDocuments,
            _maxFileSize,
            _maxArchiveEntries,
            _maxArchiveUncompressedSize,
            _allowedAudios,
            _customRules);
    }
}
