using System.Runtime.CompilerServices;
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
    Jpeg = 10,
    OpenDocumentOdt = 11,
    OpenDocumentOds = 12,
    OpenDocumentOdp = 13,
    ArchiveZip = 14,
    Png = 15,
    Webp = 16,
    ArchiveGzip = 17,
    ArchiveTar = 18
}

internal readonly struct MagicSignature(byte[] pattern, int offset = 0, byte[]? mask = null)
{
    public readonly byte[] Pattern = pattern;
    public readonly byte[]? Mask = mask;
    public readonly int Offset = offset;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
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
    public int RequiredHeaderSize { get; init; } = 64;
}

internal static class SignatureDatabase
{
    private static readonly byte[] ZipHeader = [0x50, 0x4B, 0x03, 0x04];
    private static readonly byte[] ZipEmptyHeader = [0x50, 0x4B, 0x05, 0x06];

    // Définitions des signatures statiques
    private static readonly FormatDefinition JpgDef = new()
    {
        Kind = InspectionKind.Jpeg,
        Signatures = [new MagicSignature([0xFF, 0xD8, 0xFF])]
    };

    private static readonly FormatDefinition PngDef = new()
    {
        Kind = InspectionKind.Png,
        Signatures = [new MagicSignature([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])]
    };

    private static readonly FormatDefinition WebpDef = new()
    {
        Kind = InspectionKind.Webp,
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

    private static readonly FormatDefinition AvifDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature("ftypavif"u8.ToArray(), offset: 4),
            new MagicSignature("ftypavis"u8.ToArray(), offset: 4)
        ]
    };

    private static readonly FormatDefinition TiffDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature([0x49, 0x49, 0x2A, 0x00]), // Little-endian (II*)
            new MagicSignature([0x4D, 0x4D, 0x00, 0x2A])  // Big-endian (MM*)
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

    private static readonly FormatDefinition RtfDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures = [new MagicSignature("{\\rtf"u8.ToArray())]
    };

    private static readonly FormatDefinition OdtDef = new()
    {
        Kind = InspectionKind.OpenDocumentOdt,
        Signatures = [new MagicSignature(ZipHeader)]
    };

    private static readonly FormatDefinition OdsDef = new()
    {
        Kind = InspectionKind.OpenDocumentOds,
        Signatures = [new MagicSignature(ZipHeader)]
    };

    private static readonly FormatDefinition OdpDef = new()
    {
        Kind = InspectionKind.OpenDocumentOdp,
        Signatures = [new MagicSignature(ZipHeader)]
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

    private static readonly FormatDefinition AacDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature([0xFF, 0xF1]), // ADTS MPEG-4
            new MagicSignature([0xFF, 0xF9])  // ADTS MPEG-2
        ]
    };

    // Ogg Opus (RFC 7845) : "OggS" à l'offset 0 et "OpusHead" à l'offset 28
    private static readonly FormatDefinition OpusDef = new()
    {
        Kind = InspectionKind.BinarySignatureOnly,
        Signatures =
        [
            new MagicSignature(
                pattern:
                [
                    0x4F, 0x67, 0x67, 0x53, // OggS
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0x4F, 0x70, 0x75, 0x73, 0x48, 0x65, 0x61, 0x64 // OpusHead
                ],
                mask:
                [
                    0xFF, 0xFF, 0xFF, 0xFF,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
                ])
        ]
    };

    private static readonly FormatDefinition ZipDef = new()
    {
        Kind = InspectionKind.ArchiveZip,
        Signatures =
        [
            new MagicSignature(ZipHeader),
            new MagicSignature(ZipEmptyHeader)
        ]
    };

    private static readonly FormatDefinition GzipDef = new()
    {
        Kind = InspectionKind.ArchiveGzip,
        Signatures = [new MagicSignature([0x1F, 0x8B])]
    };

    private static readonly FormatDefinition TarDef = new()
    {
        Kind = InspectionKind.ArchiveTar,
        RequiredHeaderSize = 264,
        Signatures = [new MagicSignature("ustar"u8.ToArray(), offset: 257)]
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

        // 1. Vérification des formats personnalisés pré-compilés (O(1), zéro allocation)
        if (policy.CompiledCustomFormats is not null)
        {
            var lookup = policy.CompiledCustomFormats.GetAlternateLookup<ReadOnlySpan<char>>();
            if (lookup.TryGetValue(normalized, out var customDef))
                return customDef;
        }

        return normalized switch
        {
            // Images
            "jpg" or "jpeg"  => (policy.AllowedImages & ImageFormat.Jpg) != 0 ? JpgDef : null,
            "png"            => (policy.AllowedImages & ImageFormat.Png) != 0 ? PngDef : null,
            "webp"           => (policy.AllowedImages & ImageFormat.Webp) != 0 ? WebpDef : null,
            "gif"            => (policy.AllowedImages & ImageFormat.Gif) != 0 ? GifDef : null,
            "bmp"            => (policy.AllowedImages & ImageFormat.Bmp) != 0 ? BmpDef : null,
            "svg"            => (policy.AllowedImages & ImageFormat.Svg) != 0 ? SvgDef : null,
            "ico"            => (policy.AllowedImages & ImageFormat.Ico) != 0 ? IcoDef : null,
            "heic" or "heif" => (policy.AllowedImages & ImageFormat.Heic) != 0 ? HeicDef : null,
            "avif"           => (policy.AllowedImages & ImageFormat.Avif) != 0 ? AvifDef : null,
            "tif" or "tiff"  => (policy.AllowedImages & ImageFormat.Tiff) != 0 ? TiffDef : null,

            // Vidéos
            "mp4"            => (policy.AllowedVideos & VideoFormat.Mp4) != 0 ? Mp4Def : null,
            "mov"            => (policy.AllowedVideos & VideoFormat.Mov) != 0 ? MovDef : null,
            "webm"           => (policy.AllowedVideos & VideoFormat.Webm) != 0 ? WebmMkvDef : null,
            "avi"            => (policy.AllowedVideos & VideoFormat.Avi) != 0 ? AviDef : null,
            "mkv"            => (policy.AllowedVideos & VideoFormat.Mkv) != 0 ? WebmMkvDef : null,

            // Documents
            "pdf"            => (policy.AllowedDocuments & DocumentFormat.Pdf) != 0 ? PdfDef : null,
            "csv"            => (policy.AllowedDocuments & DocumentFormat.Csv) != 0 ? CsvDef : null,
            "docx"           => (policy.AllowedDocuments & DocumentFormat.Docx) != 0 ? DocxDef : null,
            "xlsx"           => (policy.AllowedDocuments & DocumentFormat.Xlsx) != 0 ? XlsxDef : null,
            "pptx"           => (policy.AllowedDocuments & DocumentFormat.Pptx) != 0 ? PptxDef : null,
            "txt"            => (policy.AllowedDocuments & DocumentFormat.Txt) != 0 ? PlainTextDef : null,
            "json"           => (policy.AllowedDocuments & DocumentFormat.Json) != 0 ? JsonDef : null,
            "xml"            => (policy.AllowedDocuments & DocumentFormat.Xml) != 0 ? XmlDef : null,
            "rtf"            => (policy.AllowedDocuments & DocumentFormat.Rtf) != 0 ? RtfDef : null,
            "odt"            => (policy.AllowedDocuments & DocumentFormat.Odt) != 0 ? OdtDef : null,
            "ods"            => (policy.AllowedDocuments & DocumentFormat.Ods) != 0 ? OdsDef : null,
            "odp"            => (policy.AllowedDocuments & DocumentFormat.Odp) != 0 ? OdpDef : null,

            // Audios
            "mp3"            => (policy.AllowedAudios & AudioFormat.Mp3) != 0 ? Mp3Def : null,
            "wav"            => (policy.AllowedAudios & AudioFormat.Wav) != 0 ? WavDef : null,
            "ogg"            => (policy.AllowedAudios & AudioFormat.Ogg) != 0 ? OggDef : null,
            "flac"           => (policy.AllowedAudios & AudioFormat.Flac) != 0 ? FlacDef : null,
            "m4a"            => (policy.AllowedAudios & AudioFormat.M4a) != 0 ? M4aDef : null,
            "aac"            => (policy.AllowedAudios & AudioFormat.Aac) != 0 ? AacDef : null,
            "opus"           => (policy.AllowedAudios & AudioFormat.Opus) != 0 ? OpusDef : null,

            // Archives génériques
            "zip"            => (policy.AllowedArchives & ArchiveFormat.Zip) != 0 ? ZipDef : null,
            "gz" or "gzip"   => (policy.AllowedArchives & ArchiveFormat.Gzip) != 0 ? GzipDef : null,
            "tar"            => (policy.AllowedArchives & ArchiveFormat.Tar) != 0 ? TarDef : null,

            _ => null
        };
    }
}
