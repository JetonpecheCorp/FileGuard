using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using FileGuard.Abstractions;

namespace FileGuard.Internal;

internal static class SecurityScanner
{
    // Motifs XXE (insensibles à la casse, accélérés par SIMD)
    private static readonly SearchValues<string> XxePatterns = SearchValues.Create(
        ["<!DOCTYPE", "<!ENTITY"],
        StringComparison.OrdinalIgnoreCase);

    // Motifs JS / XSS dans les SVG (insensibles à la casse, accélérés par SIMD)
    private static readonly SearchValues<string> SvgDangerousPatterns = SearchValues.Create(
        [
            "<script",
            "javascript:",
            "vbscript:",
            "data:text/html",
            "data:image/svg+xml",
            "<foreignobject",
            "<animate",
            "<set",
            "formaction="
        ],
        StringComparison.OrdinalIgnoreCase);

    private const int MaxDecompressedPdfStreamBytes = 10 * 1_048_576; // 10 Mio max par flux PDF décompressé
    private const long MaxTotalDecompressedPdfBytes = 50 * 1_048_576L; // 50 Mio max cumulés sur tous les flux d'un PDF
    private const int MaxPdfCompressedStreams = 100; // 100 flux compressés max par PDF (anti-DoS multi-flux)

    // Motifs PDF dangereux (actions automatiques, JS embarqué, lancement d'exécutables)
    private static readonly SearchValues<byte> PdfSlashMarker = SearchValues.Create([(byte)'/']);

    // Caractères interdits dans un nom de fichier (contrôle 0x00-0x1F, 0x7F, séparateurs de chemin, caractères réservés)
    private static readonly SearchValues<char> InvalidFileNameChars = SearchValues.Create(
        "\0\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x7F/\\<>:\"|?*");

    /// <summary>
    /// Valide un nom de fichier en zéro allocation (anti-Path Traversal, caractères de contrôle/interdits,
    /// longueur maximale et blocage des doubles extensions exécutables de type <c>malware.exe.png</c>).
    /// </summary>
    public static bool IsValidFileName(ReadOnlySpan<char> fileName, int maxLength)
    {
        if (fileName.IsEmpty || fileName.Length > maxLength)
            return false;

        // Rejeter les espaces en début/fin ou un point final (contournement de normalisation Windows)
        if (char.IsWhiteSpace(fileName[0]) || char.IsWhiteSpace(fileName[^1]) || fileName[^1] == '.')
            return false;

        // Scan vectoriel SIMD des caractères de contrôle, séparateurs de chemin et caractères interdits
        if (fileName.ContainsAny(InvalidFileNameChars))
            return false;

        // Bloquer toute séquence ".." (Path Traversal)
        if (fileName.Contains("..", StringComparison.Ordinal))
            return false;

        // Détecter les doubles extensions exécutables/scripts suspectes (ex: payload.exe.png, shell.php.jpg)
        int lastDot = fileName.LastIndexOf('.');
        if (lastDot > 0)
        {
            ReadOnlySpan<char> nameWithoutExt = fileName[..lastDot];
            int prevDot = nameWithoutExt.LastIndexOf('.');
            if (prevDot >= 0 && prevDot + 1 < nameWithoutExt.Length)
            {
                ReadOnlySpan<char> innerExt = nameWithoutExt[(prevDot + 1)..];
                if (IsDangerousExecutableExtension(innerExt))
                    return false;
            }
        }

        return true;
    }

    private static bool IsDangerousExecutableExtension(ReadOnlySpan<char> ext)
    {
        if (ext.Length is < 2 or > 5)
            return false;

        Span<char> lower = stackalloc char[ext.Length];
        int written = ext.ToLowerInvariant(lower);
        return lower[..written] switch
        {
            "exe" or "dll" or "bat" or "cmd" or "com" or "scr" or "pif"
                or "ps1" or "vbs" or "vbe" or "js" or "jse" or "wsf" or "wsh"
                or "msi" or "msp" or "sh" or "php" or "phtml" or "asp" or "aspx"
                or "jsp" or "jspx" or "cgi" or "hta" => true,
            _ => false
        };
    }

    public static FileValidationStatus ValidateTextBasedContent(
        ReadOnlySpan<byte> fileBytes,
        InspectionKind kind)
    {
        if (fileBytes.IsEmpty)
            return FileValidationStatus.EmptyFile;

        // 1. Rejeter tout octet nul (0x00) : signe d'un fichier binaire déguisé en texte
        if (fileBytes.Contains((byte)0x00))
            return FileValidationStatus.InvalidContentStructure;

        // Ignorer l'éventuel BOM UTF-8 (EF BB BF)
        if (fileBytes.Length >= 3 && fileBytes[0] == 0xEF && fileBytes[1] == 0xBB && fileBytes[2] == 0xBF)
        {
            fileBytes = fileBytes[3..];
        }

        var trimmed = TrimLeadingWhitespace(fileBytes);
        if (trimmed.IsEmpty)
            return FileValidationStatus.EmptyFile;

        if (kind == InspectionKind.PlainText)
            return FileValidationStatus.Valid;

        if (kind == InspectionKind.Csv)
            return ValidateCsvContent(fileBytes);

        if (kind == InspectionKind.Json)
        {
            byte first = trimmed[0];
            if (first is not ((byte)'{' or (byte)'['))
                return FileValidationStatus.InvalidContentStructure;

            try
            {
                var reader = new Utf8JsonReader(fileBytes);
                while (reader.Read()) { }
                return FileValidationStatus.Valid;
            }
            catch (JsonException)
            {
                return FileValidationStatus.InvalidContentStructure;
            }
        }

        int maxCharCount = Encoding.UTF8.GetMaxCharCount(trimmed.Length);
        char[]? rentedChars = null;
        Span<char> charBuffer = maxCharCount <= 4096
            ? stackalloc char[maxCharCount]
            : (rentedChars = ArrayPool<char>.Shared.Rent(maxCharCount));

        try
        {
            int charCount = Encoding.UTF8.GetChars(trimmed, charBuffer);
            ReadOnlySpan<char> textSpan = charBuffer[..charCount];

            if (kind == InspectionKind.Xml)
            {
                if (!textSpan.StartsWith("<", StringComparison.Ordinal))
                    return FileValidationStatus.InvalidContentStructure;

                return textSpan.ContainsAny(XxePatterns)
                    ? FileValidationStatus.ExternalEntityDetected
                    : FileValidationStatus.Valid;
            }

            if (kind == InspectionKind.Svg)
            {
                bool hasValidStart =
                    textSpan.StartsWith("<svg", StringComparison.OrdinalIgnoreCase) ||
                    textSpan.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase) ||
                    textSpan.StartsWith("<!--", StringComparison.Ordinal);

                if (!hasValidStart || !textSpan.Contains("<svg", StringComparison.OrdinalIgnoreCase))
                    return FileValidationStatus.InvalidContentStructure;

                ReadOnlySpan<char> scanSpan = textSpan;
                char[]? normalizedRented = null;
                if (textSpan.Contains("&#", StringComparison.Ordinal))
                {
                    normalizedRented = ArrayPool<char>.Shared.Rent(textSpan.Length);
                    int normalizedLen = DecodeNumericXmlEntities(textSpan, normalizedRented);
                    scanSpan = normalizedRented.AsSpan(0, normalizedLen);
                }

                try
                {
                    if (scanSpan.ContainsAny(XxePatterns))
                        return FileValidationStatus.ExternalEntityDetected;

                    if (scanSpan.ContainsAny(SvgDangerousPatterns) || ContainsDomEventAttribute(scanSpan))
                        return FileValidationStatus.DangerousContentDetected;

                    return FileValidationStatus.Valid;
                }
                finally
                {
                    if (normalizedRented is not null)
                        ArrayPool<char>.Shared.Return(normalizedRented);
                }
            }

            return FileValidationStatus.InvalidContentStructure;
        }
        catch
        {
            return FileValidationStatus.InvalidContentStructure;
        }
        finally
        {
            if (rentedChars is not null)
                ArrayPool<char>.Shared.Return(rentedChars);
        }
    }

    /// <summary>
    /// Lit la largeur et la hauteur en pixels depuis l'en-tête binaire d'une image (PNG, GIF, BMP, WebP, JPEG)
    /// en zéro allocation pour bloquer les « bombes d'image » (pixel flood).
    /// </summary>
    public static bool TryReadImageDimensions(ReadOnlySpan<byte> data, out int width, out int height)
    {
        width = 0;
        height = 0;

        if (data.Length < 10)
            return false;

        // PNG : signature 8 octets + IHDR (4 len + 4 "IHDR" + 4 width BE + 4 height BE)
        if (data.Length >= 24 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47
            && data.Slice(12, 4).SequenceEqual("IHDR"u8))
        {
            uint w = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(16, 4));
            uint h = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(20, 4));
            if (w == 0 || h == 0 || w > int.MaxValue || h > int.MaxValue)
                return false;
            width = (int)w;
            height = (int)h;
            return true;
        }

        // GIF87a / GIF89a : width LE @ 6, height LE @ 8
        if (data[0] == (byte)'G' && data[1] == (byte)'I' && data[2] == (byte)'F')
        {
            width = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(6, 2));
            height = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(8, 2));
            return width > 0 && height > 0;
        }

        // BMP : "BM", DIB header width LE @ 18, height LE @ 22 (peut être négatif pour top-down)
        if (data.Length >= 26 && data[0] == 0x42 && data[1] == 0x4D)
        {
            int w = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(18, 4));
            int h = BinaryPrimitives.ReadInt32LittleEndian(data.Slice(22, 4));
            if (w <= 0 || h == 0 || h == int.MinValue)
                return false;
            width = w;
            height = Math.Abs(h);
            return true;
        }

        // WebP : "RIFF" + 4 + "WEBP" + chunk ("VP8X", "VP8 ", "VP8L")
        if (data.Length >= 30 && data[..4].SequenceEqual("RIFF"u8) && data.Slice(8, 4).SequenceEqual("WEBP"u8))
        {
            ReadOnlySpan<byte> chunk = data.Slice(12, 4);
            if (chunk.SequenceEqual("VP8X"u8))
            {
                width = 1 + (data[24] | (data[25] << 8) | (data[26] << 16));
                height = 1 + (data[27] | (data[28] << 8) | (data[29] << 16));
                return width > 0 && height > 0;
            }
            if (chunk.SequenceEqual("VP8 "u8))
            {
                width = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(26, 2)) & 0x3FFF;
                height = BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(28, 2)) & 0x3FFF;
                return width > 0 && height > 0;
            }
            if (chunk.SequenceEqual("VP8L"u8) && data.Length >= 25 && data[20] == 0x2F)
            {
                uint bits = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(21, 4));
                width = (int)(bits & 0x3FFF) + 1;
                height = (int)((bits >> 14) & 0x3FFF) + 1;
                return width > 0 && height > 0;
            }
            return false;
        }

        // JPEG : parcourir les marqueurs jusqu'à SOF0/SOF1/SOF2 (0xC0, 0xC1, 0xC2)
        if (data[0] == 0xFF && data[1] == 0xD8)
        {
            int pos = 2;
            while (pos + 4 < data.Length)
            {
                if (data[pos] != 0xFF)
                    return false;

                while (pos < data.Length && data[pos] == 0xFF)
                    pos++;

                if (pos >= data.Length)
                    return false;

                byte marker = data[pos++];
                if (marker is 0xD9 or 0xDA) // EOI ou SOS : pas de SOF trouvé avant les pixels
                    return false;

                if (marker is >= 0xD0 and <= 0xD7 or 0x01)
                    continue;

                if (pos + 2 > data.Length)
                    return false;

                int segLen = (data[pos] << 8) | data[pos + 1];
                if (segLen < 2)
                    return false;

                if (marker is 0xC0 or 0xC1 or 0xC2 && pos + 7 <= data.Length)
                {
                    height = (data[pos + 3] << 8) | data[pos + 4];
                    width = (data[pos + 5] << 8) | data[pos + 6];
                    return width > 0 && height > 0;
                }

                if (pos + segLen > data.Length)
                    return false;

                pos += segLen;
            }
        }

        // TIFF : Little-endian ("II*\0") ou Big-endian ("MM\0*") -> tags IFD 0x0100 (Width) et 0x0101 (Height)
        if (data.Length >= 16 && ((data[0] == 0x49 && data[1] == 0x49 && data[2] == 0x2A && data[3] == 0x00)
            || (data[0] == 0x4D && data[1] == 0x4D && data[2] == 0x00 && data[3] == 0x2A)))
        {
            return TryReadTiffDimensions(data, isLittleEndian: data[0] == 0x49, out width, out height);
        }

        // AVIF / HEIC (ISO Base Media "ftyp") : box "ispe" (Image Spatial Extents) -> 4 version/flags + 4 width BE + 4 height BE
        if (data.Length >= 24 && data.Slice(4, 4).SequenceEqual("ftyp"u8))
        {
            int ispeIdx = data.IndexOf("ispe"u8);
            if (ispeIdx >= 4 && ispeIdx + 16 <= data.Length)
            {
                uint w = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(ispeIdx + 8, 4));
                uint h = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(ispeIdx + 12, 4));
                if (w > 0 && h > 0 && w <= int.MaxValue && h <= int.MaxValue)
                {
                    width = (int)w;
                    height = (int)h;
                    return true;
                }
            }
        }

        return false;
    }

    private static bool TryReadTiffDimensions(ReadOnlySpan<byte> data, bool isLittleEndian, out int width, out int height)
    {
        width = 0;
        height = 0;

        uint ifdOffset = isLittleEndian
            ? BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(4, 4))
            : BinaryPrimitives.ReadUInt32BigEndian(data.Slice(4, 4));

        if (ifdOffset > (uint)(data.Length - 2))
            return false;

        int pos = (int)ifdOffset;
        ushort entryCount = isLittleEndian
            ? BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos, 2))
            : BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));

        pos += 2;
        int maxEntries = Math.Min((int)entryCount, 64);

        for (int i = 0; i < maxEntries && pos + 12 <= data.Length; i++, pos += 12)
        {
            ushort tag = isLittleEndian
                ? BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos, 2))
                : BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));

            if (tag is not (0x0100 or 0x0101))
                continue;

            ushort type = isLittleEndian
                ? BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos + 2, 2))
                : BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 2, 2));

            uint value = type switch
            {
                3 => isLittleEndian
                    ? BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(pos + 8, 2))
                    : BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 8, 2)),
                4 => isLittleEndian
                    ? BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(pos + 8, 4))
                    : BinaryPrimitives.ReadUInt32BigEndian(data.Slice(pos + 8, 4)),
                _ => 0
            };

            if (value == 0 || value > int.MaxValue)
                return false;

            if (tag == 0x0100)
                width = (int)value;
            else
                height = (int)value;

            if (width > 0 && height > 0)
                return true;
        }

        return width > 0 && height > 0;
    }

    /// <summary>
    /// Vérifie qu'un fichier JPEG se termine bien par le marqueur EOI (FF D9), en ignorant d'éventuels octets nuls de padding.
    /// </summary>
    public static FileValidationStatus ValidateJpegTrailer(ReadOnlySpan<byte> tailBytes)
    {
        // Ignorer les éventuels zéros de bourrage en fin de fichier
        int end = tailBytes.Length - 1;
        while (end >= 1 && tailBytes[end] == 0x00)
        {
            end--;
        }

        if (end < 1 || tailBytes[end - 1] != 0xFF || tailBytes[end] != 0xD9)
            return FileValidationStatus.InvalidContentStructure;

        return FileValidationStatus.Valid;
    }

    /// <summary>
    /// Vérifie qu'un fichier PNG ne contient pas de données polyglottes non nulles après le chunk IEND.
    /// </summary>
    public static FileValidationStatus ValidatePngTrailer(ReadOnlySpan<byte> tailBytes)
    {
        int iendIdx = tailBytes.LastIndexOf("IEND"u8);
        if (iendIdx < 0)
            return FileValidationStatus.Valid;

        int afterIend = iendIdx + 8; // 4 octets "IEND" + 4 octets CRC32
        if (afterIend >= tailBytes.Length)
            return FileValidationStatus.Valid;

        for (int i = afterIend; i < tailBytes.Length; i++)
        {
            if (tailBytes[i] != 0x00)
                return FileValidationStatus.InvalidContentStructure;
        }

        return FileValidationStatus.Valid;
    }

    /// <summary>
    /// Vérifie le marqueur %%EOF en fin de PDF et scanne l'intégralité du flux (y compris les noms hex-échappés et flux FlateDecode).
    /// </summary>
    public static FileValidationStatus ValidatePdfContent(ReadOnlySpan<byte> pdfBytes)
    {
        // 1. Vérifier la présence de %%EOF dans les 1024 derniers octets (spécification PDF)
        ReadOnlySpan<byte> tail = pdfBytes.Length > 1024 ? pdfBytes[^1024..] : pdfBytes;
        if (tail.IndexOf("%%EOF"u8) < 0)
            return FileValidationStatus.InvalidContentStructure;

        // 2. Scan haute vitesse sur les '/' (avec décodage des échappements #XX)
        var tokenStatus = ScanPdfTokens(pdfBytes);
        if (tokenStatus != FileValidationStatus.Valid)
            return tokenStatus;

        // 3. Inspection des flux compressés (/FlateDecode) pour détecter du JS obfusqué
        return ScanCompressedPdfStreams(pdfBytes);
    }

    private static FileValidationStatus ScanPdfTokens(ReadOnlySpan<byte> pdfBytes)
    {
        Span<byte> decodedName = stackalloc byte[16];
        ReadOnlySpan<byte> remaining = pdfBytes;

        while (!remaining.IsEmpty)
        {
            int slashIndex = remaining.IndexOfAny(PdfSlashMarker);
            if (slashIndex < 0)
                break;

            ReadOnlySpan<byte> tokenStart = remaining[(slashIndex + 1)..];
            if (!tokenStart.IsEmpty)
            {
                byte first = tokenStart[0];
                // Fast-path : seuls ces octets peuvent démarrer un mot-clé dangereux/chiffré (ou un échappement #XX)
                if (first is (byte)'J' or (byte)'O' or (byte)'A' or (byte)'L' or (byte)'R' or (byte)'E' or (byte)'S' or (byte)'#')
                {
                    int prefixLen = Math.Min(16, tokenStart.Length);
                    ReadOnlySpan<byte> prefix = tokenStart[..prefixLen];

                    if (prefix.Contains((byte)'#'))
                    {
                        int decodedLen = DecodePdfNamePrefix(tokenStart, decodedName);
                        var status = ClassifyPdfToken(decodedName[..decodedLen]);
                        if (status != FileValidationStatus.Valid)
                            return status;
                    }
                    else
                    {
                        var status = ClassifyPdfToken(prefix);
                        if (status != FileValidationStatus.Valid)
                            return status;
                    }
                }
            }

            remaining = tokenStart;
        }

        return FileValidationStatus.Valid;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static FileValidationStatus ClassifyPdfToken(ReadOnlySpan<byte> candidate)
    {
        if (candidate.StartsWith("Encrypt"u8) && IsPdfDelimiter(candidate, 7))
            return FileValidationStatus.EncryptedFileNotAllowed;

        return StartsWithPdfDangerousToken(candidate)
            ? FileValidationStatus.DangerousContentDetected
            : FileValidationStatus.Valid;
    }

    private static int DecodePdfNamePrefix(ReadOnlySpan<byte> span, Span<byte> destination)
    {
        int outIdx = 0;
        int i = 0;
        while (i < span.Length && outIdx < destination.Length)
        {
            byte b = span[i];
            if (b == (byte)'#' && i + 2 < span.Length
                && TryParseHexDigit(span[i + 1], out int hi)
                && TryParseHexDigit(span[i + 2], out int lo))
            {
                destination[outIdx++] = (byte)((hi << 4) | lo);
                i += 3;
            }
            else
            {
                destination[outIdx++] = b;
                i++;
            }
        }
        return outIdx;
    }

    private static bool TryParseHexDigit(byte b, out int value)
    {
        if (b is >= (byte)'0' and <= (byte)'9') { value = b - '0'; return true; }
        if (b is >= (byte)'A' and <= (byte)'F') { value = b - 'A' + 10; return true; }
        if (b is >= (byte)'a' and <= (byte)'f') { value = b - 'a' + 10; return true; }
        value = 0;
        return false;
    }

    private static FileValidationStatus ScanCompressedPdfStreams(ReadOnlySpan<byte> pdfBytes)
    {
        ReadOnlySpan<byte> streamKeyword = "stream"u8;
        ReadOnlySpan<byte> endstreamKeyword = "endstream"u8;
        int searchOffset = 0;
        int compressedStreamCount = 0;
        long totalDecompressedBytes = 0;

        while (searchOffset < pdfBytes.Length)
        {
            int idx = pdfBytes[searchOffset..].IndexOf(streamKeyword);
            if (idx < 0)
                break;

            int absoluteIdx = searchOffset + idx;
            int afterKeyword = absoluteIdx + streamKeyword.Length;

            // Vérifier que 'stream' est suivi d'un saut de ligne (\r\n ou \n)
            int dataStart;
            if (afterKeyword + 1 < pdfBytes.Length && pdfBytes[afterKeyword] == (byte)'\r' && pdfBytes[afterKeyword + 1] == (byte)'\n')
            {
                dataStart = afterKeyword + 2;
            }
            else if (afterKeyword < pdfBytes.Length && pdfBytes[afterKeyword] == (byte)'\n')
            {
                dataStart = afterKeyword + 1;
            }
            else
            {
                searchOffset = afterKeyword;
                continue;
            }

            // Vérifier que ce n'est pas 'endstream'
            if (absoluteIdx >= 3 && pdfBytes.Slice(absoluteIdx - 3, 3).SequenceEqual("end"u8))
            {
                searchOffset = afterKeyword;
                continue;
            }

            int endIdx = pdfBytes[dataStart..].IndexOf(endstreamKeyword);
            if (endIdx < 0)
                break;

            ReadOnlySpan<byte> streamData = pdfBytes.Slice(dataStart, endIdx);
            int dictStart = Math.Max(0, absoluteIdx - 512);
            ReadOnlySpan<byte> dictRegion = pdfBytes.Slice(dictStart, absoluteIdx - dictStart);

            bool isFlate = dictRegion.IndexOf("/FlateDecode"u8) >= 0
                || (streamData.Length >= 2 && streamData[0] == 0x78 && streamData[1] is 0x01 or 0x5E or 0x9C or 0xDA);

            if (isFlate && !streamData.IsEmpty)
            {
                if (++compressedStreamCount > MaxPdfCompressedStreams)
                    return FileValidationStatus.ZipBomb;

                var status = DecompressAndScanPdfStream(streamData, ref totalDecompressedBytes);
                if (status != FileValidationStatus.Valid)
                    return status;
            }

            searchOffset = dataStart + endIdx + endstreamKeyword.Length;
        }

        return FileValidationStatus.Valid;
    }

    private static FileValidationStatus DecompressAndScanPdfStream(
        ReadOnlySpan<byte> compressedData,
        ref long totalDecompressedBytes)
    {
        byte[]? inputCopy = ArrayPool<byte>.Shared.Rent(compressedData.Length);
        byte[]? outputBuffer = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            compressedData.CopyTo(inputCopy);
            using var msIn = new MemoryStream(inputCopy, 0, compressedData.Length, writable: false);
            using var zlib = new ZLibStream(msIn, CompressionMode.Decompress);
            using var msOut = new MemoryStream(Math.Min(compressedData.Length * 4, 65536));

            int read;
            while ((read = zlib.Read(outputBuffer, 0, outputBuffer.Length)) > 0)
            {
                if (msOut.Length + read > MaxDecompressedPdfStreamBytes)
                    return FileValidationStatus.ZipBomb;

                totalDecompressedBytes += read;
                if (totalDecompressedBytes > MaxTotalDecompressedPdfBytes)
                    return FileValidationStatus.ZipBomb;

                msOut.Write(outputBuffer, 0, read);
            }

            if (msOut.TryGetBuffer(out var seg) && seg.Array is not null)
            {
                var tokenStatus = ScanPdfTokens(seg.Array.AsSpan(seg.Offset, seg.Count));
                if (tokenStatus != FileValidationStatus.Valid)
                    return tokenStatus;
            }
        }
        catch
        {
            // Flux non-zlib ou paramètres Predictor/DecodeParms spécifiques : on ignore sans faux positif
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(inputCopy);
            ArrayPool<byte>.Shared.Return(outputBuffer);
        }

        return FileValidationStatus.Valid;
    }

    private static bool StartsWithPdfDangerousToken(ReadOnlySpan<byte> span)
    {
        // Vérifie que le mot-clé est suivi d'un délimiteur PDF (espace, '/', '(', '[', '<', retour ligne)
        if (span.StartsWith("JavaScript"u8) && IsPdfDelimiter(span, 10))
            return true;

        if (span.StartsWith("JS"u8) && IsPdfDelimiter(span, 2))
            return true;

        if (span.StartsWith("OpenAction"u8) && IsPdfDelimiter(span, 10))
            return true;

        if (span.StartsWith("AA"u8) && IsPdfDelimiter(span, 2))
            return true;

        if (span.StartsWith("Launch"u8) && IsPdfDelimiter(span, 6))
            return true;

        if (span.StartsWith("RichMedia"u8) && IsPdfDelimiter(span, 9))
            return true;

        if (span.StartsWith("EmbeddedFile"u8) && IsPdfDelimiter(span, 12))
            return true;

        if (span.StartsWith("SubmitForm"u8) && IsPdfDelimiter(span, 10))
            return true;

        return false;
    }

    private static bool IsPdfDelimiter(ReadOnlySpan<byte> span, int index)
    {
        if (index >= span.Length)
            return true;

        byte b = span[index];
        return b is (byte)' ' or (byte)'\r' or (byte)'\n' or (byte)'\t'
            or (byte)'/' or (byte)'(' or (byte)'[' or (byte)'<' or (byte)'>';
    }

    /// <summary>
    /// Détecte les injections de formules CSV (=, +, -, @ en début de cellule).
    /// </summary>
    private static FileValidationStatus ValidateCsvContent(ReadOnlySpan<byte> csvBytes)
    {
        bool atCellStart = true;

        for (int i = 0; i < csvBytes.Length; i++)
        {
            byte b = csvBytes[i];

            if (atCellStart)
            {
                // Ignorer les espaces et guillemets ouvrants en début de cellule
                if (b is (byte)' ' or (byte)'\t' or (byte)'"')
                    continue;

                // Cellule vide suivie d'un séparateur ou fin de ligne
                if (b is (byte)',' or (byte)';' or (byte)'\r' or (byte)'\n')
                    continue;

                if (b is (byte)'=' or (byte)'+' or (byte)'-' or (byte)'@')
                    return FileValidationStatus.FormulaInjectionDetected;

                atCellStart = false;
            }
            else if (b is (byte)',' or (byte)';' or (byte)'\t' or (byte)'\r' or (byte)'\n')
            {
                atCellStart = true;
            }
        }

        return FileValidationStatus.Valid;
    }

    private static ReadOnlySpan<byte> TrimLeadingWhitespace(ReadOnlySpan<byte> span)
    {
        int i = 0;
        while (i < span.Length && (span[i] == (byte)' ' || span[i] == (byte)'\t' || span[i] == (byte)'\r' || span[i] == (byte)'\n'))
        {
            i++;
        }
        return span[i..];
    }

    private static bool ContainsDomEventAttribute(ReadOnlySpan<char> text)
    {
        int i = 0;
        while (i < text.Length)
        {
            // Recherche vectorisée (SIMD) de "on" au lieu de s'arrêter sur chaque '='
            int onIdx = text[i..].IndexOf("on", StringComparison.OrdinalIgnoreCase);
            if (onIdx < 0)
                break;

            int absOn = i + onIdx;
            if (absOn == 0 || char.IsWhiteSpace(text[absOn - 1]) || text[absOn - 1] == '/')
            {
                int pos = absOn + 2;
                int letterCount = 0;
                while (pos < text.Length && char.IsAsciiLetter(text[pos]))
                {
                    letterCount++;
                    pos++;
                }

                if (letterCount >= 2)
                {
                    while (pos < text.Length && char.IsWhiteSpace(text[pos]))
                        pos++;

                    if (pos < text.Length && text[pos] == '=')
                        return true;
                }
            }

            i = absOn + 2;
        }

        return false;
    }

    private static int DecodeNumericXmlEntities(ReadOnlySpan<char> source, Span<char> destination)
    {
        int outIdx = 0;
        int i = 0;
        while (i < source.Length)
        {
            if (source[i] == '&' && i + 3 < source.Length && source[i + 1] == '#')
            {
                int semi = source[i..Math.Min(source.Length, i + 12)].IndexOf(';');
                if (semi > 2)
                {
                    ReadOnlySpan<char> numSpan = source.Slice(i + 2, semi - 2);
                    int codePoint = -1;
                    if (numSpan[0] is 'x' or 'X')
                    {
                        if (int.TryParse(numSpan[1..], System.Globalization.NumberStyles.HexNumber, null, out int hexVal))
                            codePoint = hexVal;
                    }
                    else if (int.TryParse(numSpan, System.Globalization.NumberStyles.Integer, null, out int decVal))
                    {
                        codePoint = decVal;
                    }

                    if (codePoint is >= 1 and <= 0xFFFF)
                    {
                        destination[outIdx++] = (char)codePoint;
                        i += semi + 1;
                        continue;
                    }
                }
            }

            destination[outIdx++] = source[i++];
        }

        return outIdx;
    }
}
