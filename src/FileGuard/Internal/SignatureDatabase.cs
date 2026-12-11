using FileGuard.Abstractions;
using FileGuard.Policies;

namespace FileGuard.Internal;

internal enum InspectionKind
{
    BinarySignatureOnly = 0,
    OfficeDocx = 1,
    OfficeXlsx = 2,
    OfficePptx = 3,
    PlainText = 4,
    Csv = 5,
    Json = 6,
    Xml = 7,
    Svg = 8,
    Pdf = 9,
    Jpeg = 10
}

internal readonly struct MagicSignature(byte[] pattern, int offset = 0, byte[]? mask = null)
{
    public readonly byte[] Pattern = pattern;
    public readonly byte[]? Mask = mask;
    public readonly int Offset = offset;

    public bool Matches(ReadOnlySpan<byte> header)
    {
        if (header.Length < Offset + Pattern.Length)
            return false;

        var slice = header.Slice(Offset, Pattern.Length);
        if (Mask is null)
            return slice.SequenceEqual(Pattern);

        for (int i = 0; i < Pattern.Length; i++)
        {
            if ((slice[i] & Mask[i]) != (Pattern[i] & Mask[i]))
                return false;
        }
        return true;
    }
}

internal sealed class FormatDefinition
{
    public required InspectionKind Kind { get; init; }
    public required MagicSignature[] Signatures { get; init; }
}

internal static class SignatureDatabase
{
    private static readonly byte[] ZipHeader = [0x50, 0x4B, 0x03, 0x04];

    // Définitions des signatures statiques
    private static readonly FormatDefinition JpgDef = new()
    {
        Kind = InspectionKind.Jpeg,
        Signatures = [new MagicSignature([0xFF, 0xD8, 0xFF])]
    };

    private static readonly FormatDefinition PngDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures = [new MagicSignature([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])]
    };

    private static readonly FormatDefinition WebpDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature(
                pattern: [0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50],
                mask: [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF])
        ]
    };

    private static readonly FormatDefinition GifDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature("GIF87a"u8.ToArray()),
            new MagicSignature("GIF89a"u8.ToArray())
        ]
    };

    private static readonly FormatDefinition BmpDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures = [new MagicSignature([0x42, 0x4D])]
    };

    private static readonly FormatDefinition IcoDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures = [new MagicSignature([0x00, 0x00, 0x01, 0x00])]
    };

    private static readonly FormatDefinition HeicDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature("ftypheic"u8.ToArray(), offset: 4),
            new MagicSignature("ftypheix"u8.ToArray(), offset: 4),
            new MagicSignature("ftypmif1"u8.ToArray(), offset: 4)
        ]
    };

    private static readonly FormatDefinition SvgDef = new()
    {
        Kind = InspectionKind.Svg,
        Signatures = []
    };

    private static readonly FormatDefinition Mp4Def = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature("ftypisom"u8.ToArray(), offset: 4),
            new MagicSignature("ftypmp42"u8.ToArray(), offset: 4),
            new MagicSignature("ftypMSNV"u8.ToArray(), offset: 4),
            new MagicSignature("ftypM4V "u8.ToArray(), offset: 4),
            new MagicSignature("ftyp"u8.ToArray(), offset: 4)
        ]
    };

    private static readonly FormatDefinition MovDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures = [new MagicSignature("ftypqt  "u8.ToArray(), offset: 4)]
    };

    private static readonly FormatDefinition WebmMkvDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures = [new MagicSignature([0x1A, 0x45, 0xDF, 0xA3])]
    };

    private static readonly FormatDefinition AviDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature(
                pattern: [0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00, 0x41, 0x56, 0x49, 0x20],
                mask: [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF])
        ]
    };

    private static readonly FormatDefinition PdfDef = new()
    {
        Kind = InspectionKind.Pdf,
        Signatures = [new MagicSignature("%PDF-"u8.ToArray())]
    };

    private static readonly FormatDefinition CsvDef = new()
    {
        Kind = InspectionKind.Csv,
        Signatures = []
    };

    private static readonly FormatDefinition DocxDef = new()
    {
        Kind = InspectionKind.OfficeDocx,
        Signatures = [new MagicSignature(ZipHeader)]
    };

    private static readonly FormatDefinition XlsxDef = new()
    {
        Kind = InspectionKind.OfficeXlsx,
        Signatures = [new MagicSignature(ZipHeader)]
    };

    private static readonly FormatDefinition PptxDef = new()
    {
        Kind = InspectionKind.OfficePptx,
        Signatures = [new MagicSignature(ZipHeader)]
    };

    private static readonly FormatDefinition PlainTextDef = new()
    {
        Kind = InspectionKind.PlainText,
        Signatures = []
    };

    private static readonly FormatDefinition JsonDef = new()
    {
        Kind = InspectionKind.Json,
        Signatures = []
    };

    private static readonly FormatDefinition XmlDef = new()
    {
        Kind = InspectionKind.Xml,
        Signatures = []
    };

    private static readonly FormatDefinition Mp3Def = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature("ID3"u8.ToArray()),       // MP3 avec métadonnées ID3v2
            new MagicSignature([0xFF, 0xFB]),            // MP3 MPEG-1 Layer 3 sans ID3
            new MagicSignature([0xFF, 0xF3]),            // MP3 MPEG-2 Layer 3
            new MagicSignature([0xFF, 0xF2])             // MP3 MPEG-2.5 Layer 3
        ]
    };

    private static readonly FormatDefinition WavDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature(
                pattern: [0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00, 0x57, 0x41, 0x56, 0x45],
                mask: [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF])
        ]
    };

    private static readonly FormatDefinition OggDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures = [new MagicSignature("OggS"u8.ToArray())]
    };

    private static readonly FormatDefinition FlacDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures = [new MagicSignature("fLaC"u8.ToArray())]
    };

    private static readonly FormatDefinition M4aDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature("ftypM4A "u8.ToArray(), offset: 4),
            new MagicSignature("ftypM4B "u8.ToArray(), offset: 4)
        ]
    };

    /// <summary>
    /// Résout la définition de format autorisée pour une extension donnée selon la politique.
    /// En mode strict, l'extension du fichier doit correspondre à un flag actif dans la politique.
    /// </summary>
    public static FormatDefinition? ResolveAllowedFormat(ReadOnlySpan<char> extension, FileValidationPolicy policy)
    {
        if (extension.IsEmpty || extension.Length > 16)
            return null;

        Span<char> lowerExt = stackalloc char[extension.Length];
        int written = extension.ToLowerInvariant(lowerExt);
        ReadOnlySpan<char> normalized = lowerExt[..written];

        // 1. Vérification des formats personnalisés définis dans la politique
        if (policy.CustomRules.Count > 0)
        {
            List<MagicSignature>? matchingCustomSigs = null;
            for (int i = 0; i < policy.CustomRules.Count; i++)
            {
                var rule = policy.CustomRules[i];
                if (normalized.SequenceEqual(rule.NormalizedExtension.AsSpan()))
                {
                    matchingCustomSigs ??= [];
                    matchingCustomSigs.Add(rule.Signature);
                }
            }

            if (matchingCustomSigs is not null)
            {
                return new FormatDefinition
                {
                    Kind = InspectionKind.BinarySignatureOnly,
                    Signatures = [.. matchingCustomSigs]
                };
            }
        }

        return normalized switch
        {
            // Images
            "jpg" or "jpeg" => policy.AllowedImages.HasFlag(ImageFormat.Jpg) ? JpgDef : null,
            "png"           => policy.AllowedImages.HasFlag(ImageFormat.Png) ? PngDef : null,
            "webp"          => policy.AllowedImages.HasFlag(ImageFormat.Webp) ? WebpDef : null,
            "gif"           => policy.AllowedImages.HasFlag(ImageFormat.Gif) ? GifDef : null,
            "bmp"           => policy.AllowedImages.HasFlag(ImageFormat.Bmp) ? BmpDef : null,
            "svg"           => policy.AllowedImages.HasFlag(ImageFormat.Svg) ? SvgDef : null,
            "ico"           => policy.AllowedImages.HasFlag(ImageFormat.Ico) ? IcoDef : null,
            "heic"          => policy.AllowedImages.HasFlag(ImageFormat.Heic) ? HeicDef : null,

            // Vidéos
            "mp4"           => policy.AllowedVideos.HasFlag(VideoFormat.Mp4) ? Mp4Def : null,
            "mov"           => policy.AllowedVideos.HasFlag(VideoFormat.Mov) ? MovDef : null,
            "webm"          => policy.AllowedVideos.HasFlag(VideoFormat.Webm) ? WebmMkvDef : null,
            "avi"           => policy.AllowedVideos.HasFlag(VideoFormat.Avi) ? AviDef : null,
            "mkv"           => policy.AllowedVideos.HasFlag(VideoFormat.Mkv) ? WebmMkvDef : null,

            // Documents
            "pdf"          => policy.AllowedDocuments.HasFlag(DocumentFormat.Pdf) ? PdfDef : null,
            "csv"           => policy.AllowedDocuments.HasFlag(DocumentFormat.Csv) ? CsvDef : null,
            "docx"          => policy.AllowedDocuments.HasFlag(DocumentFormat.Docx) ? DocxDef : null,
            "xlsx"          => policy.AllowedDocuments.HasFlag(DocumentFormat.Xlsx) ? XlsxDef : null,
            "pptx"          => policy.AllowedDocuments.HasFlag(DocumentFormat.Pptx) ? PptxDef : null,
            "txt"           => policy.AllowedDocuments.HasFlag(DocumentFormat.Txt) ? PlainTextDef : null,
            "json"          => policy.AllowedDocuments.HasFlag(DocumentFormat.Json) ? JsonDef : null,
            "xml"           => policy.AllowedDocuments.HasFlag(DocumentFormat.Xml) ? XmlDef : null,

            // Audios
            "mp3"           => policy.AllowedAudios.HasFlag(AudioFormat.Mp3) ? Mp3Def : null,
            "wav"           => policy.AllowedAudios.HasFlag(AudioFormat.Wav) ? WavDef : null,
            "ogg"           => policy.AllowedAudios.HasFlag(AudioFormat.Ogg) ? OggDef : null,
            "flac"          => policy.AllowedAudios.HasFlag(AudioFormat.Flac) ? FlacDef : null,
            "m4a"           => policy.AllowedAudios.HasFlag(AudioFormat.M4a) ? M4aDef : null,

            _ => null
        };
    }
}

