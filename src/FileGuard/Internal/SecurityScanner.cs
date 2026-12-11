using System.Buffers;
using System.Text;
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
            "<foreignobject",
            "onload=",
            "onerror=",
            "onclick=",
            "onmouseover=",
            "onfocus=",
            "onbegin="
        ],
        StringComparison.OrdinalIgnoreCase);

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
            return (first == (byte)'{' || first == (byte)'[')
                ? FileValidationStatus.Valid
                : FileValidationStatus.InvalidContentStructure;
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

                if (textSpan.ContainsAny(XxePatterns))
                    return FileValidationStatus.ExternalEntityDetected;

                if (textSpan.ContainsAny(SvgDangerousPatterns))
                    return FileValidationStatus.DangerousContentDetected;

                return FileValidationStatus.Valid;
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
    /// Vérifie le marqueur %%EOF en fin de PDF et scanne l'intégralité du flux à la recherche de JS ou d'actions automatiques.
    /// </summary>
    public static FileValidationStatus ValidatePdfContent(ReadOnlySpan<byte> pdfBytes)
    {
        // 1. Vérifier la présence de %%EOF dans les 1024 derniers octets (spécification PDF)
        ReadOnlySpan<byte> tail = pdfBytes.Length > 1024 ? pdfBytes[^1024..] : pdfBytes;
        if (tail.IndexOf("%%EOF"u8) < 0)
            return FileValidationStatus.InvalidContentStructure;

        // 2. Scan haute vitesse sur les '/' pour détecter /JS, /JavaScript, /OpenAction, /AA, /Launch
        ReadOnlySpan<byte> remaining = pdfBytes;
        while (!remaining.IsEmpty)
        {
            int slashIndex = remaining.IndexOfAny(PdfSlashMarker);
            if (slashIndex < 0)
                break;

            ReadOnlySpan<byte> tokenStart = remaining[(slashIndex + 1)..];
            if (StartsWithPdfDangerousToken(tokenStart))
                return FileValidationStatus.DangerousContentDetected;

            remaining = tokenStart;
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
}
