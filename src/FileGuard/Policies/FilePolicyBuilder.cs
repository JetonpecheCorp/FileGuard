using FileGuard.Abstractions;

namespace FileGuard.Policies;

/// <summary>
/// Builder fluide permettant de configurer une <see cref="FileValidationPolicy"/>.
/// </summary>
public sealed class FilePolicyBuilder
{
    internal FilePolicyBuilder() { }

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
    private bool _computeSha256;
    private bool _generateRandomFileName;
    private bool _useGuidV7;
    private BatchValidationMode _batchMode = BatchValidationMode.StopOnFirstFailure;
    private int? _maxBatchFiles;
    private FileSize? _maxBatchTotalSize;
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

    /// <summary>Autorise un format de fichier personnalisé à partir de son extension et de ses premiers octets caractéristiques.</summary>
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
    /// Personnalise les limites de sécurité pour les archives (Word, Excel, PowerPoint, OpenDocument, ZIP)
    /// afin d'éviter qu'un petit fichier compressé ne sature le serveur.
    /// </summary>
    /// <param name="maxEntries">Nombre maximal de fichiers autorisés à l'intérieur de l'archive (5 000 par défaut).</param>
    /// <param name="maxUncompressedSize">Taille totale maximale une fois décompressée (100 Mio par défaut).</param>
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
    /// Active la vérification stricte du nom de fichier (bloque les chemins de dossiers, caractères interdits,
    /// doubles extensions trompeuses et noms trop longs). Désactivée par défaut.
    /// </summary>
    /// <param name="maxLength">Nombre maximal de caractères autorisés dans le nom du fichier (255 par défaut).</param>
    public FilePolicyBuilder WithFileNameValidation(int maxLength = 255)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxLength);
        _validateFileName = true;
        _maxFileNameLength = maxLength;
        return this;
    }

    /// <summary>
    /// Ajoute votre propre vérification asynchrone (par exemple un antivirus comme ClamAV)
    /// qui s'exécutera automatiquement si tous les contrôles de FileGuard ont réussi.
    /// </summary>
    /// <param name="validator">Votre fonction de vérification personnalisée.</param>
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
    /// Active le calcul automatique de l'empreinte unique SHA-256 du fichier (utile pour éviter les doublons
    /// ou tracer les fichiers envoyés dans vos journaux d'audit) dans <see cref="StreamValidationResult.Sha256Hash"/>.
    /// </summary>
    public FilePolicyBuilder WithSha256Hash()
    {
        _computeSha256 = true;
        return this;
    }

    /// <summary>
    /// Active la génération automatique d'un nom de fichier aléatoire sûr prêt pour le stockage
    /// (<c>Guid.NewGuid()</c> par défaut, ou <c>Guid.CreateVersion7()</c> si <paramref name="useGuidV7"/> vaut <see langword="true"/>),
    /// disponible via <see cref="StreamValidationResult.RandomFileName"/> et <c>HttpContext.GetRandomFileName()</c>.
    /// </summary>
    /// <param name="useGuidV7">Utilise <c>Guid.CreateVersion7()</c> (ordonné chronologiquement) au lieu de <c>Guid.NewGuid()</c> (<see langword="false"/> par défaut).</param>
    public FilePolicyBuilder WithRandomFileName(bool useGuidV7 = false)
    {
        _generateRandomFileName = true;
        _useGuidV7 = useGuidV7;
        return this;
    }

    /// <summary>
    /// Définit le comportement lors de l'envoi de plusieurs fichiers en même temps :
    /// s'arrêter au premier fichier invalide (par défaut) ou tous les vérifier pour renvoyer la liste complète des erreurs.
    /// </summary>
    /// <param name="mode">Le mode de validation par lot à appliquer.</param>
    public FilePolicyBuilder WithBatchValidationMode(BatchValidationMode mode)
    {
        _batchMode = mode;
        return this;
    }

    /// <summary>
    /// Définit les limites globales lors d'un envoi de plusieurs fichiers en même temps
    /// (nombre maximal de fichiers et/ou taille totale cumulée maximale du lot).
    /// </summary>
    /// <param name="maxFiles">Nombre maximal de fichiers autorisés dans un même lot (optionnel).</param>
    /// <param name="maxTotalSize">Taille totale cumulée maximale autorisée pour le lot (optionnel).</param>
    public FilePolicyBuilder WithBatchLimits(int? maxFiles = null, FileSize? maxTotalSize = null)
    {
        if (maxFiles.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxFiles.Value);
            _maxBatchFiles = maxFiles.Value;
        }

        if (maxTotalSize.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxTotalSize.Value.Bytes);
            _maxBatchTotalSize = maxTotalSize.Value;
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
            _customRules,
            _allowedArchives,
            _validateFileName,
            _maxFileNameLength,
            _customValidator,
            _sanitizeContent,
            _maxImageWidth,
            _maxImageHeight,
            _computeSha256,
            _batchMode,
            _generateRandomFileName,
            _useGuidV7,
            _maxBatchFiles,
            _maxBatchTotalSize);
    }
}
