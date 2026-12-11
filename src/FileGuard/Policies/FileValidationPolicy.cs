using FileGuard.Abstractions;

namespace FileGuard.Policies;

/// <summary>
/// Représente une politique de validation immuable pour les fichiers uploadés.
/// </summary>
public sealed class FileValidationPolicy
{
    public ImageFormat AllowedImages { get; }
    public VideoFormat AllowedVideos { get; }
    public DocumentFormat AllowedDocuments { get; }
    public AudioFormat AllowedAudios { get; }
    public FileSize? MaxFileSize { get; }
    public int? MaxArchiveEntries { get; }
    public FileSize? MaxArchiveUncompressedSize { get; }
    internal IReadOnlyList<CustomFormatRule> CustomRules { get; }

    internal FileValidationPolicy(
        ImageFormat allowedImages,
        VideoFormat allowedVideos,
        DocumentFormat allowedDocuments,
        FileSize? maxFileSize,
        int? maxArchiveEntries = null,
        FileSize? maxArchiveUncompressedSize = null,
        AudioFormat allowedAudios = AudioFormat.None,
        IReadOnlyList<CustomFormatRule>? customRules = null)
    {
        AllowedImages = allowedImages;
        AllowedVideos = allowedVideos;
        AllowedDocuments = allowedDocuments;
        AllowedAudios = allowedAudios;
        MaxFileSize = maxFileSize;
        MaxArchiveEntries = maxArchiveEntries;
        MaxArchiveUncompressedSize = maxArchiveUncompressedSize;
        CustomRules = customRules ?? [];
    }

    public static FilePolicyBuilder Create() => new();
}