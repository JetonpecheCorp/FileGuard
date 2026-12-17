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

    internal ImageFormat AllowedImages { get; }
    internal VideoFormat AllowedVideos { get; }
    internal DocumentFormat AllowedDocuments { get; }
    internal AudioFormat AllowedAudios { get; }
    internal ArchiveFormat AllowedArchives { get; }
    internal FileSize? MaxFileSize { get; }
    internal int? MaxArchiveEntries { get; }
    internal FileSize? MaxArchiveUncompressedSize { get; }
    internal bool ValidateFileName { get; }
    internal int MaxFileNameLength { get; }
    internal CustomFileValidator? CustomValidator { get; }
    internal bool SanitizeContent { get; }
    internal int? MaxImageWidth { get; }
    internal int? MaxImageHeight { get; }
    internal bool ComputeSha256 { get; }
    internal bool GenerateRandomFileName { get; }
    internal bool UseGuidV7 { get; }
    internal BatchValidationMode BatchMode { get; }
    internal int? MaxBatchFiles { get; }
    internal FileSize? MaxBatchTotalSize { get; }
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
        BatchValidationMode batchMode = BatchValidationMode.StopOnFirstFailure,
        bool generateRandomFileName = false,
        bool useGuidV7 = false,
        int? maxBatchFiles = null,
        FileSize? maxBatchTotalSize = null)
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
        GenerateRandomFileName = generateRandomFileName;
        UseGuidV7 = useGuidV7;
        BatchMode = batchMode;
        MaxBatchFiles = maxBatchFiles;
        MaxBatchTotalSize = maxBatchTotalSize;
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
