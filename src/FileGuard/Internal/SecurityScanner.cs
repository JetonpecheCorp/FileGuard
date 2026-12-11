using System.Buffers;
using System.IO.Compression;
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

    // Motifs PDF dangereux (actions automatiques, JS embarqué, lancement d'exécutables)
    private static readonly SearchValues<byte> PdfSlashMarker = SearchValues.Create([(byte)'/']);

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
    /// Vérifie le marqueur %%EOF en fin de PDF et scanne l'intégralité du flux (y compris les noms hex-échappés et flux FlateDecode).
    /// </summary>
    public static FileValidationStatus ValidatePdfContent(ReadOnlySpan<byte> pdfBytes)
    {
        // 1. Vérifier la présence de %%EOF dans les 1024 derniers octets (spécification PDF)
        ReadOnlySpan<byte> tail = pdfBytes.Length > 1024 ? pdfBytes[^1024..] : pdfBytes;
        if (tail.IndexOf("%%EOF"u8) < 0)
            return FileValidationStatus.InvalidContentStructure;

        // 2. Scan haute vitesse sur les '/' (avec décodage des échappements #XX)
        if (ContainsPdfDangerousToken(pdfBytes))
            return FileValidationStatus.DangerousContentDetected;

        // 3. Inspection des flux compressés (/FlateDecode) pour détecter du JS obfusqué
        return ScanCompressedPdfStreams(pdfBytes);
    }

    private static bool ContainsPdfDangerousToken(ReadOnlySpan<byte> pdfBytes)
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
                // Fast-path : seuls ces octets peuvent démarrer un mot-clé dangereux (ou un échappement #XX)
                if (first is (byte)'J' or (byte)'O' or (byte)'A' or (byte)'L' or (byte)'R' or (byte)'E' or (byte)'S' or (byte)'#')
                {
                    int prefixLen = Math.Min(16, tokenStart.Length);
                    ReadOnlySpan<byte> prefix = tokenStart[..prefixLen];

                    if (prefix.Contains((byte)'#'))
                    {
                        int decodedLen = DecodePdfNamePrefix(tokenStart, decodedName);
                        if (StartsWithPdfDangerousToken(decodedName[..decodedLen]))
                            return true;
                    }
                    else if (StartsWithPdfDangerousToken(prefix))
                    {
                        return true;
                    }
                }
            }

            remaining = tokenStart;
        }

        return false;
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
                dataStart = afterKeyword + 2;
            else if (afterKeyword < pdfBytes.Length && pdfBytes[afterKeyword] == (byte)'\n')
                dataStart = afterKeyword + 1;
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
                var status = DecompressAndScanPdfStream(streamData);
                if (status != FileValidationStatus.Valid)
                    return status;
            }

            searchOffset = dataStart + endIdx + endstreamKeyword.Length;
        }

        return FileValidationStatus.Valid;
    }

    private static FileValidationStatus DecompressAndScanPdfStream(ReadOnlySpan<byte> compressedData)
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

                msOut.Write(outputBuffer, 0, read);
            }

            if (msOut.TryGetBuffer(out var seg) && seg.Array is not null)
            {
                if (ContainsPdfDangerousToken(seg.Array.AsSpan(seg.Offset, seg.Count)))
                    return FileValidationStatus.DangerousContentDetected;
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
