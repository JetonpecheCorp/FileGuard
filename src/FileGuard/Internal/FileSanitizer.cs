using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Frozen;
using System.IO.Compression;
using System.Runtime.CompilerServices;
using System.Text;
using System.Xml;

namespace FileGuard.Internal;

internal static class FileSanitizer
{
    private const int MaxXmlDepth = 128; // Protège contre les attaques par imbrication profonde XML/SVG
    private const long MaxXmlCharacters = 16_000_000L; // 16 millions de caractères max
    private const int MaxRelsEntryBytes = 1_048_576; // 1 Mio max par fichier .rels lors du nettoyage Office

    private static readonly byte[] PngSignature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    private static readonly SearchValues<string> DangerousUriPrefixes = SearchValues.Create(
        ["javascript:", "vbscript:", "data:text/html", "data:image/svg+xml"],
        StringComparison.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> DangerousSvgElements = new[]
    {
        "script", "foreignObject", "animate", "set",
        "animateTransform", "animateMotion", "iframe", "object", "embed"
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Indique si ce type de fichier dispose d'un nettoyeur dédié.
    /// </summary>
    public static bool SupportsSanitization(InspectionKind kind) => kind is
        InspectionKind.Csv or InspectionKind.Svg or InspectionKind.Xml
        or InspectionKind.Jpeg or InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx or InspectionKind.OfficePptx
        or InspectionKind.BinarySignatureOnly; // PNG détecté par signature binaire

    /// <summary>
    /// Neutralise les formules dangereuses dans un CSV en préfixant par une apostrophe (')
    /// les cellules commençant par '=', '+', '-', '@', tabulation ou retour chariot.
    /// </summary>
    public static MemoryStream SanitizeCsv(ReadOnlySpan<byte> csvBytes)
    {
        var output = new MemoryStream(csvBytes.Length + 32);

        // Conserver l'éventuel BOM UTF-8
        int offset = 0;
        if (csvBytes.Length >= 3 && csvBytes[0] == 0xEF && csvBytes[1] == 0xBB && csvBytes[2] == 0xBF)
        {
            output.Write(csvBytes[..3]);
            offset = 3;
        }

        ReadOnlySpan<byte> data = csvBytes[offset..];
        bool atCellStart = true;
        bool inQuotes = false;
        int chunkStart = 0;

        for (int i = 0; i < data.Length; i++)
        {
            byte b = data[i];

            if (atCellStart)
            {
                if (b == (byte)'"')
                {
                    inQuotes = true;
                    // Vérifier le premier caractère significatif à l'intérieur des guillemets
                    int next = i + 1;
                    while (next < data.Length && data[next] == (byte)' ')
                        next++;

                    if (next < data.Length && IsFormulaTrigger(data[next]))
                    {
                        output.Write(data[chunkStart..(i + 1)]);
                        output.WriteByte((byte)'\'');
                        chunkStart = i + 1;
                    }
                    atCellStart = false;
                    continue;
                }

                if (b == (byte)' ')
                    continue;

                if (IsFormulaTrigger(b))
                {
                    if (i > chunkStart)
                        output.Write(data[chunkStart..i]);
                    output.WriteByte((byte)'\'');
                    chunkStart = i;
                }

                atCellStart = b is (byte)',' or (byte)';' or (byte)'\n' or (byte)'\r';
                continue;
            }

            if (inQuotes)
            {
                if (b == (byte)'"')
                {
                    if (i + 1 < data.Length && data[i + 1] == (byte)'"')
                    {
                        i++; // Guillemet échappé ""
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
            }
            else if (b is (byte)',' or (byte)';' or (byte)'\n' or (byte)'\r')
            {
                atCellStart = true;
            }
        }

        if (chunkStart < data.Length)
            output.Write(data[chunkStart..]);

        output.Position = 0;
        return output;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsFormulaTrigger(byte b) =>
        b is (byte)'=' or (byte)'+' or (byte)'-' or (byte)'@' or (byte)'\t' or (byte)'\r';

    /// <summary>
    /// Reconstruit proprement un document XML sans déclarations DOCTYPE / ENTITY (XXE).
    /// Retourne <see langword="null"/> si le XML est malformé.
    /// </summary>
    public static MemoryStream? SanitizeXml(ReadOnlySpan<byte> xmlBytes)
    {
        return SanitizeXmlOrSvg(xmlBytes, isSvg: false);
    }

    /// <summary>
    /// Reconstruit proprement une image SVG sans scripts, animations dangereuses, attributs d'événement (on*=),
    /// liens javascript: ni déclarations DOCTYPE / ENTITY (XXE).
    /// Retourne <see langword="null"/> si le SVG est malformé.
    /// </summary>
    public static MemoryStream? SanitizeSvg(ReadOnlySpan<byte> svgBytes)
    {
        return SanitizeXmlOrSvg(svgBytes, isSvg: true);
    }

    private static MemoryStream? SanitizeXmlOrSvg(ReadOnlySpan<byte> rawBytes, bool isSvg)
    {
        if (rawBytes.IsEmpty || rawBytes.Contains((byte)0x00))
            return null;

        if (rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF)
            rawBytes = rawBytes[3..];

        string text = Encoding.UTF8.GetString(rawBytes);

        // Supprimer les déclarations <!DOCTYPE ...> avant de passer à XmlReader(Prohibit)
        text = StripDoctypeDeclarations(text);

        var readerSettings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = false,
            IgnoreProcessingInstructions = true,
            MaxCharactersInDocument = MaxXmlCharacters
        };

        var writerSettings = new XmlWriterSettings
        {
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            OmitXmlDeclaration = isSvg,
            Indent = false
        };

        var output = new MemoryStream(rawBytes.Length);
        try
        {
            using var stringReader = new StringReader(text);
            using var reader = XmlReader.Create(stringReader, readerSettings);
            using var writer = XmlWriter.Create(output, writerSettings);

            bool hasSvgRoot = false;
            bool hasMore = reader.Read();

            while (hasMore)
            {
                if (reader.Depth > MaxXmlDepth)
                {
                    output.Dispose();
                    return null;
                }

                switch (reader.NodeType)
                {
                    case XmlNodeType.Element:
                        if (isSvg && IsDangerousSvgElement(reader.LocalName))
                        {
                            reader.Skip();
                            hasMore = !reader.EOF;
                            continue;
                        }

                        if (isSvg && reader.LocalName.Equals("svg", StringComparison.OrdinalIgnoreCase))
                            hasSvgRoot = true;

                        bool isEmpty = reader.IsEmptyElement;
                        writer.WriteStartElement(reader.Prefix, reader.LocalName, reader.NamespaceURI);

                        if (reader.HasAttributes)
                        {
                            while (reader.MoveToNextAttribute())
                            {
                                if (isSvg && IsDangerousSvgAttribute(reader.LocalName, reader.Value))
                                    continue;

                                writer.WriteAttributeString(reader.Prefix, reader.LocalName, reader.NamespaceURI, reader.Value);
                            }
                            reader.MoveToElement();
                        }

                        if (isEmpty)
                            writer.WriteEndElement();
                        break;

                    case XmlNodeType.Text:
                        writer.WriteString(reader.Value);
                        break;

                    case XmlNodeType.CDATA:
                        writer.WriteCData(reader.Value);
                        break;

                    case XmlNodeType.Whitespace:
                    case XmlNodeType.SignificantWhitespace:
                        writer.WriteWhitespace(reader.Value);
                        break;

                    case XmlNodeType.EndElement:
                        writer.WriteFullEndElement();
                        break;
                }

                hasMore = reader.Read();
            }

            writer.Flush();

            if (isSvg && !hasSvgRoot)
            {
                output.Dispose();
                return null;
            }

            output.Position = 0;
            return output;
        }
        catch
        {
            output.Dispose();
            return null;
        }
    }

    private static string StripDoctypeDeclarations(string text)
    {
        int idx = text.IndexOf("<!DOCTYPE", StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
            return text;

        var sb = new StringBuilder(text.Length);
        int pos = 0;

        while (idx >= 0)
        {
            sb.Append(text, pos, idx - pos);

            int i = idx + 9;
            int bracketDepth = 0;
            bool inQuote = false;
            char quoteChar = '\0';

            while (i < text.Length)
            {
                char c = text[i];
                if (inQuote)
                {
                    if (c == quoteChar)
                        inQuote = false;
                }
                else if (c is '"' or '\'')
                {
                    inQuote = true;
                    quoteChar = c;
                }
                else if (c == '[')
                {
                    bracketDepth++;
                }
                else if (c == ']' && bracketDepth > 0)
                {
                    bracketDepth--;
                }
                else if (c == '>' && bracketDepth == 0)
                {
                    i++;
                    break;
                }
                i++;
            }

            pos = i;
            idx = text.IndexOf("<!DOCTYPE", pos, StringComparison.OrdinalIgnoreCase);
        }

        sb.Append(text, pos, text.Length - pos);
        return sb.ToString();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsDangerousSvgElement(string localName) => DangerousSvgElements.Contains(localName);

    private static bool IsDangerousSvgAttribute(string localName, string value)
    {
        // Tout attribut d'événement DOM (onload, onclick, onerror, onanimationstart...)
        if (localName.Length >= 3
            && (localName[0] is 'o' or 'O')
            && (localName[1] is 'n' or 'N')
            && char.IsAsciiLetter(localName[2]))
        {
            return true;
        }

        if (localName.Equals("formaction", StringComparison.OrdinalIgnoreCase))
            return true;

        // Vérifier les URI dangereuses dans les valeurs d'attributs (href, xlink:href, src, style...)
        ReadOnlySpan<char> trimmed = value.AsSpan().Trim();
        if (!trimmed.IsEmpty && trimmed.ContainsAny(DangerousUriPrefixes))
            return true;

        return false;
    }

    /// <summary>
    /// Supprime les métadonnées cachées d'une image JPEG (EXIF, GPS, XMP, commentaires) ainsi que
    /// les données ajoutées après le marqueur de fin FF D9, sans réencoder les pixels.
    /// </summary>
    public static MemoryStream? SanitizeJpeg(ReadOnlySpan<byte> jpegBytes)
    {
        if (jpegBytes.Length < 4 || jpegBytes[0] != 0xFF || jpegBytes[1] != 0xD8)
            return null;

        var output = new MemoryStream(jpegBytes.Length);
        output.Write(jpegBytes[..2]); // SOI (FF D8)

        int pos = 2;
        while (pos < jpegBytes.Length)
        {
            if (jpegBytes[pos] != 0xFF)
            {
                output.Dispose();
                return null;
            }

            // Sauter les octets de remplissage 0xFF consécutifs
            while (pos < jpegBytes.Length && jpegBytes[pos] == 0xFF)
                pos++;

            if (pos >= jpegBytes.Length)
                break;

            byte marker = jpegBytes[pos++];

            // EOI (End of Image)
            if (marker == 0xD9)
            {
                output.WriteByte(0xFF);
                output.WriteByte(0xD9);
                output.Position = 0;
                return output;
            }

            // Marqueurs autonomes sans longueur (RST0..RST7, TEM)
            if (marker is >= 0xD0 and <= 0xD7 or 0x01)
            {
                output.WriteByte(0xFF);
                output.WriteByte(marker);
                continue;
            }

            if (pos + 2 > jpegBytes.Length)
            {
                output.Dispose();
                return null;
            }

            int segmentLength = (jpegBytes[pos] << 8) | jpegBytes[pos + 1];
            if (segmentLength < 2 || pos + segmentLength > jpegBytes.Length)
            {
                output.Dispose();
                return null;
            }

            // SOS (Start of Scan) : copier le segment SOS + les données compressées jusqu'à FF D9
            if (marker == 0xDA)
            {
                output.WriteByte(0xFF);
                output.WriteByte(marker);

                // Trouver le marqueur de fin FF D9
                int eoiPos = FindJpegEoi(jpegBytes, pos + segmentLength);
                if (eoiPos < 0)
                {
                    output.Dispose();
                    return null;
                }

                output.Write(jpegBytes.Slice(pos, eoiPos - pos + 2));
                output.Position = 0;
                return output;
            }

            // Supprimer les métadonnées : APP1..APP15 (0xE1..0xEF : EXIF, GPS, XMP, IPTC...) et COM (0xFE)
            // On conserve APP0 (0xE0 : en-tête JFIF)
            bool stripSegment = marker is (>= 0xE1 and <= 0xEF) or 0xFE;
            if (!stripSegment)
            {
                output.WriteByte(0xFF);
                output.WriteByte(marker);
                output.Write(jpegBytes.Slice(pos, segmentLength));
            }

            pos += segmentLength;
        }

        output.Dispose();
        return null;
    }

    private static int FindJpegEoi(ReadOnlySpan<byte> data, int startPos)
    {
        if (startPos >= data.Length - 1)
            return -1;

        ReadOnlySpan<byte> eoi = [0xFF, 0xD9];
        int relative = data[startPos..].IndexOf(eoi);
        return relative < 0 ? -1 : startPos + relative;
    }

    /// <summary>
    /// Supprime les blocs de métadonnées texte et EXIF d'une image PNG (tEXt, zTXt, iTXt, eXIf, tIME)
    /// ainsi que d'éventuelles données après IEND, sans toucher aux pixels.
    /// </summary>
    public static MemoryStream? SanitizePng(ReadOnlySpan<byte> pngBytes)
    {
        if (pngBytes.Length < 8 || !pngBytes[..8].SequenceEqual(PngSignature))
            return null;

        var output = new MemoryStream(pngBytes.Length);
        output.Write(pngBytes[..8]);

        int pos = 8;
        bool sawIend = false;

        while (pos + 12 <= pngBytes.Length)
        {
            uint chunkDataLen = BinaryPrimitives.ReadUInt32BigEndian(pngBytes.Slice(pos, 4));
            if (chunkDataLen > int.MaxValue - 12 || pos + 12 + (int)chunkDataLen > pngBytes.Length)
            {
                output.Dispose();
                return null;
            }

            ReadOnlySpan<byte> chunkType = pngBytes.Slice(pos + 4, 4);
            int totalChunkLen = 12 + (int)chunkDataLen;

            bool isMetadataChunk =
                chunkType.SequenceEqual("tEXt"u8)
                || chunkType.SequenceEqual("zTXt"u8)
                || chunkType.SequenceEqual("iTXt"u8)
                || chunkType.SequenceEqual("eXIf"u8)
                || chunkType.SequenceEqual("tIME"u8);

            if (!isMetadataChunk)
            {
                output.Write(pngBytes.Slice(pos, totalChunkLen));
            }

            pos += totalChunkLen;

            if (chunkType.SequenceEqual("IEND"u8))
            {
                sawIend = true;
                break;
            }
        }

        if (!sawIend)
        {
            output.Dispose();
            return null;
        }

        output.Position = 0;
        return output;
    }

    /// <summary>
    /// Supprime les blocs de métadonnées EXIF et XMP d'une image WebP sans toucher aux pixels,
    /// et met à jour les drapeaux VP8X ainsi que la taille totale RIFF.
    /// </summary>
    public static MemoryStream? SanitizeWebp(ReadOnlySpan<byte> webpBytes)
    {
        if (webpBytes.Length < 12
            || !webpBytes[..4].SequenceEqual("RIFF"u8)
            || !webpBytes.Slice(8, 4).SequenceEqual("WEBP"u8))
        {
            return null;
        }

        var output = new MemoryStream(webpBytes.Length);
        output.Write("RIFF\0\0\0\0WEBP"u8);

        int pos = 12;
        bool wroteAnyImageChunk = false;

        while (pos + 8 <= webpBytes.Length)
        {
            ReadOnlySpan<byte> fourCc = webpBytes.Slice(pos, 4);
            uint chunkSize = BinaryPrimitives.ReadUInt32LittleEndian(webpBytes.Slice(pos + 4, 4));
            if (chunkSize > int.MaxValue - 9)
            {
                output.Dispose();
                return null;
            }

            int paddedSize = (int)chunkSize + ((chunkSize & 1) == 1 ? 1 : 0);
            if (pos + 8 + paddedSize > webpBytes.Length)
            {
                output.Dispose();
                return null;
            }

            bool isMetadata = fourCc.SequenceEqual("EXIF"u8) || fourCc.SequenceEqual("XMP "u8);
            if (!isMetadata)
            {
                if (fourCc.SequenceEqual("VP8X"u8) && chunkSize >= 10)
                {
                    // Copier le chunk VP8X en mettant à 0 les bits EXIF (0x08) et XMP (0x04) dans le premier octet des flags
                    output.Write(webpBytes.Slice(pos, 8));
                    output.WriteByte((byte)(webpBytes[pos + 8] & ~(0x08 | 0x04)));
                    output.Write(webpBytes.Slice(pos + 9, paddedSize - 1));
                }
                else
                {
                    output.Write(webpBytes.Slice(pos, 8 + paddedSize));
                }

                wroteAnyImageChunk = true;
            }

            pos += 8 + paddedSize;
        }

        if (!wroteAnyImageChunk || output.Length < 12)
        {
            output.Dispose();
            return null;
        }

        // Mettre à jour la taille RIFF (taille totale - 8 octets d'en-tête RIFF)
        Span<byte> riffSize = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(riffSize, (uint)(output.Length - 8));
        output.Position = 4;
        output.Write(riffSize);
        output.Position = 0;
        return output;
    }

    /// <summary>
    /// Nettoie un document OpenDocument (.odt, .ods, .odp) en retirant les macros et scripts embarqués
    /// (dossiers Basic/, Scripts/, Dialogs/) tout en conservant le contenu du document intact.
    /// </summary>
    public static MemoryStream? SanitizeOpenDocumentArchive(Stream sourceStream, long? maxUncompressedBytes = null)
    {
        long effectiveMaxUncompressed = maxUncompressedBytes ?? ContainerInspector.DefaultMaxTotalUncompressedBytes;
        long totalCopiedBytes = 0;
        var output = new MemoryStream();
        byte[] copyBuffer = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            sourceStream.Position = 0;
            using (var source = new ZipArchive(sourceStream, ZipArchiveMode.Read, leaveOpen: true))
            using (var dest = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var entry in source.Entries)
                {
                    if (ContainerInspector.IsDangerousOpenDocumentEntry(entry.FullName))
                        continue;

                    var level = entry.FullName.Equals("mimetype", StringComparison.OrdinalIgnoreCase)
                        ? CompressionLevel.NoCompression
                        : CompressionLevel.Fastest;

                    var newEntry = dest.CreateEntry(entry.FullName, level);
                    using var srcEntryStream = entry.Open();
                    using var dstEntryStream = newEntry.Open();
                    int read;
                    while ((read = srcEntryStream.Read(copyBuffer, 0, copyBuffer.Length)) > 0)
                    {
                        totalCopiedBytes += read;
                        if (totalCopiedBytes > effectiveMaxUncompressed)
                        {
                            output.Dispose();
                            return null;
                        }
                        dstEntryStream.Write(copyBuffer, 0, read);
                    }
                }
            }

            output.Position = 0;
            return output;
        }
        catch
        {
            output.Dispose();
            return null;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(copyBuffer);
        }
    }

    /// <summary>
    /// Nettoie un document Office (DOCX, XLSX, PPTX) en retirant les macros VBA, objets ActiveX
    /// et relations externes dangereuses (.rels) tout en conservant le document intact.
    /// </summary>
    public static MemoryStream? SanitizeOfficeArchive(Stream sourceStream, long? maxUncompressedBytes = null)
    {
        long effectiveMaxUncompressed = maxUncompressedBytes ?? ContainerInspector.DefaultMaxTotalUncompressedBytes;
        long totalCopiedBytes = 0;
        var output = new MemoryStream();
        byte[] copyBuffer = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            sourceStream.Position = 0;
            using (var source = new ZipArchive(sourceStream, ZipArchiveMode.Read, leaveOpen: true))
            using (var dest = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var entry in source.Entries)
                {
                    // Ignorer les macros VBA et objets ActiveX
                    if (entry.FullName.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase)
                        || entry.FullName.EndsWith("vbaData.xml", StringComparison.OrdinalIgnoreCase)
                        || (entry.FullName.Contains("activeX/", StringComparison.OrdinalIgnoreCase)
                            && entry.FullName.EndsWith(".bin", StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    var newEntry = dest.CreateEntry(entry.FullName, CompressionLevel.Fastest);

                    if (entry.FullName.EndsWith(".rels", StringComparison.OrdinalIgnoreCase))
                    {
                        using var srcRels = entry.Open();
                        using var relsMs = new MemoryStream();
                        int read;
                        while ((read = srcRels.Read(copyBuffer, 0, copyBuffer.Length)) > 0)
                        {
                            totalCopiedBytes += read;
                            if (relsMs.Length + read > MaxRelsEntryBytes || totalCopiedBytes > effectiveMaxUncompressed)
                            {
                                output.Dispose();
                                return null;
                            }
                            relsMs.Write(copyBuffer, 0, read);
                        }

                        string relsContent = Encoding.UTF8.GetString(relsMs.GetBuffer(), 0, (int)relsMs.Length);
                        string cleanedRels = StripDangerousExternalRelationships(relsContent);
                        using var entryWriter = new StreamWriter(newEntry.Open(), new UTF8Encoding(false));
                        entryWriter.Write(cleanedRels);
                    }
                    else
                    {
                        using var srcEntryStream = entry.Open();
                        using var dstEntryStream = newEntry.Open();
                        int read;
                        while ((read = srcEntryStream.Read(copyBuffer, 0, copyBuffer.Length)) > 0)
                        {
                            totalCopiedBytes += read;
                            if (totalCopiedBytes > effectiveMaxUncompressed)
                            {
                                output.Dispose();
                                return null;
                            }
                            dstEntryStream.Write(copyBuffer, 0, read);
                        }
                    }
                }
            }

            output.Position = 0;
            return output;
        }
        catch
        {
            output.Dispose();
            return null;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(copyBuffer);
        }
    }

    private static string StripDangerousExternalRelationships(string relsXml)
    {
        if (!relsXml.Contains("External", StringComparison.OrdinalIgnoreCase))
            return relsXml;

        var sb = new StringBuilder(relsXml.Length);
        int pos = 0;

        while (pos < relsXml.Length)
        {
            int relIdx = relsXml.IndexOf("<Relationship", pos, StringComparison.OrdinalIgnoreCase);
            if (relIdx < 0)
            {
                sb.Append(relsXml, pos, relsXml.Length - pos);
                break;
            }

            sb.Append(relsXml, pos, relIdx - pos);

            int tagEnd = relsXml.IndexOf('>', relIdx);
            if (tagEnd < 0)
            {
                sb.Append(relsXml, relIdx, relsXml.Length - relIdx);
                break;
            }

            string tag = relsXml.Substring(relIdx, tagEnd - relIdx + 1);
            bool isExternal = tag.Contains("TargetMode=\"External\"", StringComparison.OrdinalIgnoreCase)
                || tag.Contains("TargetMode='External'", StringComparison.OrdinalIgnoreCase);

            if (!isExternal || tag.Contains("/hyperlink", StringComparison.OrdinalIgnoreCase))
            {
                sb.Append(tag);
            }

            pos = tagEnd + 1;
        }

        return sb.ToString();
    }
}
