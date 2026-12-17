using FileGuard.Abstractions;
using Microsoft.Extensions.Configuration;

namespace FileGuard.Policies;

/// <summary>
/// Options de configuration globale des politiques de validation de fichiers.
/// </summary>
public sealed class FileGuardOptions
{
    internal FileGuardOptions() { }

    internal Dictionary<string, FileValidationPolicy> Policies { get; } = new(StringComparer.OrdinalIgnoreCase);
    internal FileValidationPolicy? DefaultPolicy { get; private set; }
    internal bool ProblemDetailsEnabled { get; private set; }

    /// <summary>
    /// Active les réponses d'erreur au format standard ASP.NET Core (ProblemDetails)
    /// pour toutes les routes protégées par <c>.AddFileGuard()</c>.
    /// </summary>
    /// <param name="enabled"><see langword="true"/> pour activer les réponses d'erreur standard.</param>
    public FileGuardOptions UseProblemDetails(bool enabled = true)
    {
        ProblemDetailsEnabled = enabled;
        return this;
    }

    /// <summary>
    /// Définit la politique de validation par défaut utilisée lorsque ValidateWithPolicy() est appelé sans nom.
    /// </summary>
    public FileGuardOptions AddDefaultPolicy(Action<FilePolicyBuilder> configurePolicy)
    {
        ArgumentNullException.ThrowIfNull(configurePolicy);

        var builder = new FilePolicyBuilder();
        configurePolicy(builder);
        DefaultPolicy = builder.Build();

        return this;
    }

    /// <summary>
    /// Définit directement une instance de politique pré-construite comme politique par défaut.
    /// </summary>
    public FileGuardOptions AddDefaultPolicy(FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        DefaultPolicy = policy;
        return this;
    }

    /// <summary>
    /// Enregistre une politique de validation nommée via le builder.
    /// </summary>
    public FileGuardOptions AddPolicy(string name, Action<FilePolicyBuilder> configurePolicy)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(configurePolicy);

        var builder = new FilePolicyBuilder();
        configurePolicy(builder);
        Policies[name] = builder.Build();

        return this;
    }

    /// <summary>
    /// Enregistre directement une instance de politique pré-construite sous un nom donné.
    /// </summary>
    public FileGuardOptions AddPolicy(string name, FileValidationPolicy policy)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(policy);

        Policies[name] = policy;
        return this;
    }

    /// <summary>
    /// Charge vos règles de validation depuis votre fichier de configuration (ex. <c>appsettings.json</c>).
    /// </summary>
    /// <param name="section">Section de configuration contenant vos règles de fichiers.</param>
    public FileGuardOptions AddPoliciesFromConfiguration(IConfigurationSection section)
    {
        ArgumentNullException.ThrowIfNull(section);

        if (TryGetBool(section, "UseProblemDetails", out bool useProblemDetails))
            ProblemDetailsEnabled = useProblemDetails;

        var defaultSection = section.GetSection("DefaultPolicy");
        if (defaultSection.Exists())
        {
            DefaultPolicy = ParsePolicySection(defaultSection);
        }

        var policiesSection = section.GetSection("Policies");
        if (policiesSection.Exists())
        {
            foreach (var child in policiesSection.GetChildren())
            {
                if (!string.IsNullOrWhiteSpace(child.Key))
                {
                    Policies[child.Key] = ParsePolicySection(child);
                }
            }
        }

        return this;
    }

    private static FileValidationPolicy ParsePolicySection(IConfigurationSection section)
    {
        var builder = new FilePolicyBuilder();

        var images = ParseImageFormats(section.GetSection("Images"));
        if (images != ImageFormat.None)
            builder.AllowImages(images);

        var videos = ParseVideoFormats(section.GetSection("Videos"));
        if (videos != VideoFormat.None)
            builder.AllowVideos(videos);

        var documents = ParseDocumentFormats(section.GetSection("Documents"));
        if (documents != DocumentFormat.None)
            builder.AllowDocuments(documents);

        var audios = ParseAudioFormats(section.GetSection("Audios"));
        if (audios != AudioFormat.None)
            builder.AllowAudios(audios);

        var archives = ParseArchiveFormats(section.GetSection("Archives"));
        if (archives != ArchiveFormat.None)
            builder.AllowArchives(archives);

        if (TryGetLong(section, "MaxSizeBytes", out long maxBytes) && maxBytes > 0)
            builder.MaxSize(FileSize.FromBytes(maxBytes));
        else if (TryGetLong(section, "MaxSizeKilobytes", out long maxKb) && maxKb > 0)
            builder.MaxSize(FileSize.FromKilobytes(maxKb));
        else if (TryGetLong(section, "MaxSizeMegabytes", out long maxMb) && maxMb > 0)
            builder.MaxSize(FileSize.FromMegabytes(maxMb));
        else if (TryGetLong(section, "MaxSizeMebibytes", out long maxMib) && maxMib > 0)
            builder.MaxSize(FileSize.FromMebibytes(maxMib));

        int? maxEntries = TryGetInt(section, "MaxArchiveEntries", out int entries) && entries > 0 ? entries : null;
        FileSize? maxUncompressed = null;
        if (TryGetLong(section, "MaxArchiveUncompressedBytes", out long maxUncBytes) && maxUncBytes > 0)
            maxUncompressed = FileSize.FromBytes(maxUncBytes);
        else if (TryGetLong(section, "MaxArchiveUncompressedMegabytes", out long maxUncMb) && maxUncMb > 0)
            maxUncompressed = FileSize.FromMegabytes(maxUncMb);

        if (maxEntries.HasValue || maxUncompressed.HasValue)
            builder.WithArchiveLimits(maxEntries, maxUncompressed);

        if (TryGetInt(section, "MaxFileNameLength", out int maxFileNameLength) && maxFileNameLength > 0)
            builder.WithFileNameValidation(maxFileNameLength);
        else if (TryGetBool(section, "ValidateFileName", out bool validateFileName) && validateFileName)
            builder.WithFileNameValidation();

        if (TryGetBool(section, "SanitizeContent", out bool sanitizeContent) && sanitizeContent)
            builder.WithSanitization();

        if (TryGetInt(section, "MaxImageWidth", out int maxImgW) && maxImgW > 0
            && TryGetInt(section, "MaxImageHeight", out int maxImgH) && maxImgH > 0)
        {
            builder.WithMaxImageDimensions(maxImgW, maxImgH);
        }

        if (TryGetBool(section, "ComputeSha256", out bool computeSha256) && computeSha256)
            builder.WithSha256Hash();

        if (TryGetBool(section, "GenerateRandomFileName", out bool genRandomName) && genRandomName)
        {
            bool useGuidV7 = TryGetBool(section, "UseGuidV7", out bool v7) && v7;
            builder.WithRandomFileName(useGuidV7);
        }

        string? batchModeRaw = section["BatchMode"];
        if (string.Equals(batchModeRaw, "ValidateAll", StringComparison.OrdinalIgnoreCase))
            builder.WithBatchValidationMode(BatchValidationMode.ValidateAll);

        int? maxBatchFiles = TryGetInt(section, "MaxBatchFiles", out int batchFiles) && batchFiles > 0 ? batchFiles : null;
        FileSize? maxBatchTotal = null;
        if (TryGetLong(section, "MaxBatchTotalSizeBytes", out long batchBytes) && batchBytes > 0)
            maxBatchTotal = FileSize.FromBytes(batchBytes);
        else if (TryGetLong(section, "MaxBatchTotalSizeMegabytes", out long batchMb) && batchMb > 0)
            maxBatchTotal = FileSize.FromMegabytes(batchMb);

        if (maxBatchFiles.HasValue || maxBatchTotal.HasValue)
            builder.WithBatchLimits(maxBatchFiles, maxBatchTotal);

        return builder.Build();
    }

    private static ImageFormat ParseImageFormats(IConfigurationSection section)
    {
        var result = ImageFormat.None;
        foreach (string token in EnumerateTokens(section))
        {
            result |= ParseImageToken(token);
        }
        return result;
    }

    private static VideoFormat ParseVideoFormats(IConfigurationSection section)
    {
        var result = VideoFormat.None;
        foreach (string token in EnumerateTokens(section))
        {
            result |= ParseVideoToken(token);
        }
        return result;
    }

    private static DocumentFormat ParseDocumentFormats(IConfigurationSection section)
    {
        var result = DocumentFormat.None;
        foreach (string token in EnumerateTokens(section))
        {
            result |= ParseDocumentToken(token);
        }
        return result;
    }

    private static AudioFormat ParseAudioFormats(IConfigurationSection section)
    {
        var result = AudioFormat.None;
        foreach (string token in EnumerateTokens(section))
        {
            result |= ParseAudioToken(token);
        }
        return result;
    }

    private static ArchiveFormat ParseArchiveFormats(IConfigurationSection section)
    {
        var result = ArchiveFormat.None;
        foreach (string token in EnumerateTokens(section))
        {
            result |= ParseArchiveToken(token);
        }
        return result;
    }

    private static IEnumerable<string> EnumerateTokens(IConfigurationSection section)
    {
        if (!section.Exists())
            yield break;

        if (!string.IsNullOrWhiteSpace(section.Value))
        {
            foreach (string part in section.Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                yield return part;
        }

        foreach (var child in section.GetChildren())
        {
            if (!string.IsNullOrWhiteSpace(child.Value))
                yield return child.Value.Trim();
        }
    }

    private static ImageFormat ParseImageToken(string token) => token.ToLowerInvariant() switch
    {
        "jpg" or "jpeg" => ImageFormat.Jpg,
        "png" => ImageFormat.Png,
        "webp" => ImageFormat.Webp,
        "gif" => ImageFormat.Gif,
        "bmp" => ImageFormat.Bmp,
        "svg" => ImageFormat.Svg,
        "ico" => ImageFormat.Ico,
        "heic" or "heif" => ImageFormat.Heic,
        "avif" => ImageFormat.Avif,
        "tiff" or "tif" => ImageFormat.Tiff,
        "all" => ImageFormat.All,
        _ => ImageFormat.None
    };

    private static VideoFormat ParseVideoToken(string token) => token.ToLowerInvariant() switch
    {
        "mp4" => VideoFormat.Mp4,
        "mov" => VideoFormat.Mov,
        "webm" => VideoFormat.Webm,
        "avi" => VideoFormat.Avi,
        "mkv" => VideoFormat.Mkv,
        "all" => VideoFormat.All,
        _ => VideoFormat.None
    };

    private static DocumentFormat ParseDocumentToken(string token) => token.ToLowerInvariant() switch
    {
        "pdf" => DocumentFormat.Pdf,
        "docx" => DocumentFormat.Docx,
        "xlsx" => DocumentFormat.Xlsx,
        "pptx" => DocumentFormat.Pptx,
        "csv" => DocumentFormat.Csv,
        "txt" => DocumentFormat.Txt,
        "json" => DocumentFormat.Json,
        "xml" => DocumentFormat.Xml,
        "rtf" => DocumentFormat.Rtf,
        "odt" => DocumentFormat.Odt,
        "ods" => DocumentFormat.Ods,
        "odp" => DocumentFormat.Odp,
        "all" => DocumentFormat.All,
        _ => DocumentFormat.None
    };

    private static AudioFormat ParseAudioToken(string token) => token.ToLowerInvariant() switch
    {
        "mp3" => AudioFormat.Mp3,
        "wav" => AudioFormat.Wav,
        "ogg" => AudioFormat.Ogg,
        "flac" => AudioFormat.Flac,
        "m4a" => AudioFormat.M4a,
        "aac" => AudioFormat.Aac,
        "opus" => AudioFormat.Opus,
        "all" => AudioFormat.All,
        _ => AudioFormat.None
    };

    private static ArchiveFormat ParseArchiveToken(string token) => token.ToLowerInvariant() switch
    {
        "zip" => ArchiveFormat.Zip,
        "gzip" or "gz" => ArchiveFormat.Gzip,
        "tar" => ArchiveFormat.Tar,
        "all" => ArchiveFormat.All,
        _ => ArchiveFormat.None
    };

    private static bool TryGetLong(IConfigurationSection section, string key, out long value)
    {
        string? raw = section[key];
        return long.TryParse(raw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out value);
    }

    private static bool TryGetInt(IConfigurationSection section, string key, out int value)
    {
        string? raw = section[key];
        return int.TryParse(raw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out value);
    }

    private static bool TryGetBool(IConfigurationSection section, string key, out bool value)
    {
        string? raw = section[key];
        return bool.TryParse(raw, out value);
    }
}
