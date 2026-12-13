using System.Collections.Frozen;
using FileGuard.Abstractions;
using FileGuard.Internal;

namespace FileGuard.Policies;

/// <summary>
/// Représente une politique de validation immuable pour les fichiers uploadés.
/// </summary>
public sealed class FileValidationPolicy
{
    internal const int DefaultMaxFileNameLength = 255;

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
    internal CustomFileValidator? CustomValidator { get; }
    /// <summary>Indique si le fichier doit être nettoyé automatiquement des éléments dangereux ou cachés (scripts, macros, formules, données EXIF) lorsque la méthode utilisée renvoie un flux (<see langword="false"/> par défaut).</summary>
    public bool SanitizeContent { get; }
    /// <summary>Largeur maximale autorisée en pixels pour une image, ou <see langword="null"/> si illimitée.</summary>
    public int? MaxImageWidth { get; }
    /// <summary>Hauteur maximale autorisée en pixels pour une image, ou <see langword="null"/> si illimitée.</summary>
    public int? MaxImageHeight { get; }
    /// <summary>Indique si l'empreinte unique SHA-256 du fichier doit être calculée automatiquement lors de la validation (<see langword="false"/> par défaut).</summary>
    public bool ComputeSha256 { get; }
    /// <summary>Mode utilisé par défaut lors de l'envoi de plusieurs fichiers en même temps (<see cref="BatchValidationMode.StopOnFirstFailure"/> par défaut).</summary>
    public BatchValidationMode BatchMode { get; }
    internal IReadOnlyList<CustomFormatRule> CustomRules { get; }
    internal FrozenDictionary<string, FormatDefinition>? CompiledCustomFormats { get; }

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
        int? maxImageHeight = null,
        bool computeSha256 = false,
        BatchValidationMode batchMode = BatchValidationMode.StopOnFirstFailure)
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
        ComputeSha256 = computeSha256;
        BatchMode = batchMode;
        CustomRules = customRules ?? [];
        CompiledCustomFormats = CustomRules.Count > 0 ? CompileCustomFormats(CustomRules) : null;
    }

    private static FrozenDictionary<string, FormatDefinition> CompileCustomFormats(IReadOnlyList<CustomFormatRule> rules)
    {
        var grouped = new Dictionary<string, List<MagicSignature>>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < rules.Count; i++)
        {
            var rule = rules[i];
            if (!grouped.TryGetValue(rule.NormalizedExtension, out var list))
            {
                list = [];
                grouped[rule.NormalizedExtension] = list;
            }
            list.Add(rule.Signature);
        }

        var compiled = new Dictionary<string, FormatDefinition>(grouped.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (ext, sigs) in grouped)
        {
            int maxRequired = 64;
            for (int i = 0; i < sigs.Count; i++)
            {
                int needed = sigs[i].Offset + sigs[i].Pattern.Length;
                if (needed > maxRequired)
                    maxRequired = needed;
            }

            compiled[ext] = new FormatDefinition
            {
                Kind = InspectionKind.BinarySignatureOnly,
                RequiredHeaderSize = maxRequired,
                Signatures = [.. sigs]
            };
        }

        return compiled.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Crée un nouveau builder fluide pour configurer une politique autonome.
    /// </summary>
    public static FilePolicyBuilder Create() => new();
}
