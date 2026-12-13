using System.Buffers;
using System.IO.Compression;
using FileGuard.Abstractions;

namespace FileGuard.Internal;

internal static class ContainerInspector
{
    internal const int DefaultMaxEntries = 5_000;
    internal const long DefaultMaxTotalUncompressedBytes = 100 * 1_048_576L; // 100 Mio
    private const double MaxCompressionRatio = 100.0;
    private const long MinSizeForRatioCheck = 1_048_576L; // 1 Mio
    private const int MaxRelsEntryBytes = 1_048_576; // 1 Mio max par fichier .rels inspecté

    private const int MaxMimeTypeBytes = 128;

    public static FileValidationStatus ValidateArchiveContainer(
        Stream stream,
        InspectionKind kind,
        int? maxEntries = null,
        long? maxTotalUncompressedBytes = null)
    {
        int effectiveMaxEntries = maxEntries ?? DefaultMaxEntries;
        long effectiveMaxUncompressed = maxTotalUncompressedBytes ?? DefaultMaxTotalUncompressedBytes;

        bool isOffice = kind is InspectionKind.OfficeDocx or InspectionKind.OfficeXlsx or InspectionKind.OfficePptx;
        bool isOpenDocument = kind is InspectionKind.OpenDocumentOdt or InspectionKind.OpenDocumentOds or InspectionKind.OpenDocumentOdp;

        try
        {
            stream.Position = 0;
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);

            if (archive.Entries.Count == 0)
            {
                return kind == InspectionKind.ArchiveZip
                    ? FileValidationStatus.Valid
                    : FileValidationStatus.InvalidContentStructure;
            }

            // 1. Nombre d'entrées anormalement élevé -> ZIP Bomb
            if (archive.Entries.Count > effectiveMaxEntries)
                return FileValidationStatus.ZipBomb;

            bool hasContentTypes = false;
            bool hasSpecificFolder = false;
            bool hasOdfMimeType = false;
            bool hasOdfContentXml = false;
            long totalUncompressedSize = 0;

            string expectedPrefix = kind switch
            {
                InspectionKind.OfficeDocx => "word/",
                InspectionKind.OfficeXlsx => "xl/",
                InspectionKind.OfficePptx => "ppt/",
                _ => string.Empty
            };

            ReadOnlySpan<byte> expectedOdfMime = kind switch
            {
                InspectionKind.OpenDocumentOdt => "application/vnd.oasis.opendocument.text"u8,
                InspectionKind.OpenDocumentOds => "application/vnd.oasis.opendocument.spreadsheet"u8,
                InspectionKind.OpenDocumentOdp => "application/vnd.oasis.opendocument.presentation"u8,
                _ => default
            };

            foreach (var entry in archive.Entries)
            {
                // Protection contre les tailles négatives (en-têtes falsifiés)
                if (entry.Length < 0 || entry.CompressedLength < 0)
                    return FileValidationStatus.InvalidContentStructure;

                // Protection Path Traversal (Zip Slip) : "..", chemins absolus ou lecteurs Windows
                if (IsPathTraversalEntry(entry.FullName))
                    return FileValidationStatus.InvalidContentStructure;

                // 2. Accumulation et contrôle de la taille décompressée totale -> ZIP Bomb
                totalUncompressedSize = checked(totalUncompressedSize + entry.Length);
                if (totalUncompressedSize > effectiveMaxUncompressed)
                    return FileValidationStatus.ZipBomb;

                // 3. Détection des ratios de compression anormaux -> ZIP Bomb
                if (entry.Length >= MinSizeForRatioCheck)
                {
                    if (entry.CompressedLength == 0 ||
                        (double)entry.Length / entry.CompressedLength > MaxCompressionRatio)
                    {
                        return FileValidationStatus.ZipBomb;
                    }
                }

                if (isOffice)
                {
                    // 4. Blocage des macros VBA et objets ActiveX embarqués
                    if (IsDangerousOfficeEntry(entry.FullName))
                        return FileValidationStatus.DangerousContentDetected;

                    // 5. Inspection des relations externes (.rels) contre l'injection de modèles distants / exfiltration
                    if (entry.FullName.EndsWith(".rels", StringComparison.OrdinalIgnoreCase) && HasDangerousExternalRelationship(entry))
                        return FileValidationStatus.DangerousContentDetected;

                    // 6. Vérification de la signature structurelle OpenXML
                    if (entry.FullName.Equals("[Content_Types].xml", StringComparison.OrdinalIgnoreCase))
                    {
                        hasContentTypes = true;
                    }
                    else if (entry.FullName.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        hasSpecificFolder = true;
                    }
                }
                else if (isOpenDocument)
                {
                    if (IsDangerousOpenDocumentEntry(entry.FullName))
                        return FileValidationStatus.DangerousContentDetected;

                    if (entry.FullName.Equals("mimetype", StringComparison.OrdinalIgnoreCase))
                    {
                        hasOdfMimeType = MatchesOdfMimeType(entry, expectedOdfMime);
                    }
                    else if (entry.FullName.Equals("content.xml", StringComparison.OrdinalIgnoreCase))
                    {
                        hasOdfContentXml = true;
                    }
                }
            }

            if (isOffice)
            {
                return (hasContentTypes && hasSpecificFolder)
                    ? FileValidationStatus.Valid
                    : FileValidationStatus.InvalidContentStructure;
            }

            if (isOpenDocument)
            {
                return (hasOdfMimeType && hasOdfContentXml)
                    ? FileValidationStatus.Valid
                    : FileValidationStatus.InvalidContentStructure;
            }

            return FileValidationStatus.Valid;
        }
        catch (OverflowException)
        {
            // Dépassement de long.MaxValue sur la taille cumulée -> ZIP Bomb
            return FileValidationStatus.ZipBomb;
        }
        catch
        {
            // Archive ZIP corrompue ou tronquée
            return FileValidationStatus.InvalidContentStructure;
        }
    }

    private static bool IsPathTraversalEntry(string fullName)
    {
        if (fullName.Length == 0)
            return false;

        if (fullName[0] is '/' or '\\')
            return true;

        if (fullName.Length >= 2 && fullName[1] == ':')
            return true;

        return fullName.Contains("..", StringComparison.Ordinal);
    }

    private static bool MatchesOdfMimeType(ZipArchiveEntry entry, ReadOnlySpan<byte> expectedMime)
    {
        if (entry.Length <= 0 || entry.Length > MaxMimeTypeBytes)
            return false;

        Span<byte> buffer = stackalloc byte[(int)entry.Length];
        using var s = entry.Open();
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int n = s.Read(buffer[totalRead..]);
            if (n <= 0)
                break;
            totalRead += n;
        }

        ReadOnlySpan<byte> content = buffer[..totalRead].Trim(" \t\r\n"u8);
        return content.SequenceEqual(expectedMime);
    }

    private static bool IsDangerousOfficeEntry(string fullName)
    {
        return fullName.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase)
            || fullName.EndsWith("vbaData.xml", StringComparison.OrdinalIgnoreCase)
            || (fullName.Contains("activeX/", StringComparison.OrdinalIgnoreCase)
                && fullName.EndsWith(".bin", StringComparison.OrdinalIgnoreCase));
    }

    internal static bool IsDangerousOpenDocumentEntry(string fullName)
    {
        return fullName.StartsWith("Basic/", StringComparison.OrdinalIgnoreCase)
            || fullName.StartsWith("Scripts/", StringComparison.OrdinalIgnoreCase)
            || fullName.StartsWith("Dialogs/", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasDangerousExternalRelationship(ZipArchiveEntry entry)
    {
        if (entry.Length <= 0 || entry.Length > MaxRelsEntryBytes)
            return false;

        int bufferSize = (int)entry.Length;
        byte[] rented = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            using var s = entry.Open();
            int totalRead = 0;
            while (totalRead < bufferSize)
            {
                int n = s.Read(rented, totalRead, bufferSize - totalRead);
                if (n <= 0)
                    break;
                totalRead += n;
            }

            ReadOnlySpan<byte> span = rented.AsSpan(0, totalRead);
            // Fast-path zéro allocation : si "External" n'apparaît nulle part, inutile de parser les balises
            if (!ContainsAsciiIgnoreCase(span, "External"u8))
                return false;

            int pos = 0;
            while (pos < span.Length)
            {
                int relIdx = IndexOfAsciiIgnoreCase(span[pos..], "<Relationship"u8);
                if (relIdx < 0)
                    break;

                int tagStart = pos + relIdx;
                int tagEndRel = span[tagStart..].IndexOf((byte)'>');
                if (tagEndRel < 0)
                    break;

                ReadOnlySpan<byte> tag = span.Slice(tagStart, tagEndRel + 1);
                bool isExternal = ContainsAsciiIgnoreCase(tag, "TargetMode=\"External\""u8)
                    || ContainsAsciiIgnoreCase(tag, "TargetMode='External'"u8);

                if (isExternal && !ContainsAsciiIgnoreCase(tag, "/hyperlink"u8))
                    return true;

                pos = tagStart + tagEndRel + 1;
            }

            return false;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static bool ContainsAsciiIgnoreCase(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
        => IndexOfAsciiIgnoreCase(haystack, needle) >= 0;

    private static int IndexOfAsciiIgnoreCase(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> needle)
    {
        if (needle.IsEmpty)
            return 0;

        byte firstLower = (byte)(needle[0] | 0x20);
        byte firstUpper = (byte)(needle[0] & ~0x20);
        int limit = haystack.Length - needle.Length;

        for (int i = 0; i <= limit; i++)
        {
            byte b = haystack[i];
            if (b != firstLower && b != firstUpper && b != needle[0])
                continue;

            bool match = true;
            for (int j = 1; j < needle.Length; j++)
            {
                byte hb = haystack[i + j];
                byte nb = needle[j];
                if (hb != nb && ((uint)(nb - 'A') <= ('Z' - 'A') || (uint)(nb - 'a') <= ('z' - 'a')) && (hb | 0x20) != (nb | 0x20))
                {
                    match = false;
                    break;
                }
                if (hb != nb && !((uint)(nb - 'A') <= ('Z' - 'A') || (uint)(nb - 'a') <= ('z' - 'a')))
                {
                    match = false;
                    break;
                }
            }

            if (match)
                return i;
        }

        return -1;
    }
}
