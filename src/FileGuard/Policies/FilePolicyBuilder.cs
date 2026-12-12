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
    private ArchiveFormat _allowedArchives = ArchiveFormat.None;
    private FileSize? _maxFileSize;
    private int? _maxArchiveEntries;
    private FileSize? _maxArchiveUncompressedSize;
    private bool _validateFileName;
    private int _maxFileNameLength = FileValidationPolicy.DefaultMaxFileNameLength;
    private CustomFileValidator? _customValidator;
    private bool _sanitizeContent;
    private int? _maxImageWidth;
    private int? _maxImageHeight;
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
    /// Autorise un ou plusieurs formats d'archive génériques (ZIP, GZIP, TAR).
    /// </summary>
    public FilePolicyBuilder AllowArchives(ArchiveFormat formats = ArchiveFormat.All)
    {
        _allowedArchives |= formats;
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
    /// Personnalise les limites anti-ZIP bomb pour les archives (Office, OpenDocument, ZIP).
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
    /// Active la validation stricte du nom de fichier (anti-Path Traversal, caractères interdits,
    /// double extension exécutable et longueur maximale) pour <c>IFormFile</c> ainsi que pour les flux <c>Stream</c> (y compris <c>CanSeek == false</c>).
    /// Désactivée par défaut.
    /// </summary>
    /// <param name="maxLength">Nombre maximal de caractères autorisés dans le nom de fichier (255 par défaut).</param>
    public FilePolicyBuilder WithFileNameValidation(int maxLength = FileValidationPolicy.DefaultMaxFileNameLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxLength);
        _validateFileName = true;
        _maxFileNameLength = maxLength;
        return this;
    }

    /// <summary>
    /// Enregistre un validateur asynchrone personnalisé (ex. scan antivirus ClamAV ou contrôle métier sur le flux)
    /// exécuté après tous les contrôles intégrés de FileGuard.
    /// </summary>
    /// <param name="validator">Le délégué asynchrone appelé si les validations intégrées ont réussi.</param>
    public FilePolicyBuilder WithCustomValidator(CustomFileValidator validator)
    {
        ArgumentNullException.ThrowIfNull(validator);
        _customValidator = validator;
        return this;
    }

    /// <summary>
    /// Active le nettoyage automatique des fichiers compatibles (suppression des scripts dans les images SVG,
    /// des entités externes dans les fichiers XML, neutralisation des formules dans les CSV, suppression des macros
    /// dans les fichiers Office et retrait des informations cachées comme la position GPS dans les photos JPEG/PNG).
    /// Les fichiers PDF piégés restent bloqués pour éviter de les abîmer.
    /// </summary>
    public FilePolicyBuilder WithSanitization()
    {
        _sanitizeContent = true;
        return this;
    }

    /// <summary>
    /// Définit la largeur et la hauteur maximales autorisées en pixels pour les images (PNG, JPEG, WebP, GIF, BMP).
    /// Protège votre serveur contre les « bombes d'image » (un petit fichier qui déclare des dizaines de milliers de pixels
    /// et ferait exploser la mémoire lors d'un redimensionnement).
    /// </summary>
    /// <param name="maxWidth">Largeur maximale autorisée en pixels.</param>
    /// <param name="maxHeight">Hauteur maximale autorisée en pixels.</param>
    public FilePolicyBuilder WithMaxImageDimensions(int maxWidth, int maxHeight)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxWidth);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxHeight);
        _maxImageWidth = maxWidth;
        _maxImageHeight = maxHeight;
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
            _customRules,
            _allowedArchives,
            _validateFileName,
            _maxFileNameLength,
            _customValidator,
            _sanitizeContent,
            _maxImageWidth,
            _maxImageHeight);
    }
}
