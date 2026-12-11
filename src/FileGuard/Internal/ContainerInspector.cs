using System.IO.Compression;
using FileGuard.Abstractions;

namespace FileGuard.Internal;

internal static class ContainerInspector
{
    internal const int DefaultMaxEntries = 5_000;
    internal const long DefaultMaxTotalUncompressedBytes = 100 * 1_048_576L; // 100 Mio
    private const double MaxCompressionRatio = 100.0;
    private const long MinSizeForRatioCheck = 1_048_576L; // 1 Mio

    public static FileValidationStatus ValidateOfficeContainer(
        Stream stream,
        InspectionKind kind,
        int? maxEntries = null,
        long? maxTotalUncompressedBytes = null)
    {
        int effectiveMaxEntries = maxEntries ?? DefaultMaxEntries;
        long effectiveMaxUncompressed = maxTotalUncompressedBytes ?? DefaultMaxTotalUncompressedBytes;

        try
        {
            stream.Position = 0;
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);

            if (archive.Entries.Count == 0)
                return FileValidationStatus.InvalidContentStructure;

            // 1. Nombre d'entrées anormalement élevé -> ZIP Bomb
            if (archive.Entries.Count > effectiveMaxEntries)
                return FileValidationStatus.ZipBomb;

            bool hasContentTypes = false;
            bool hasSpecificFolder = false;
            long totalUncompressedSize = 0;

            string expectedPrefix = kind switch
            {
                InspectionKind.OfficeDocx => "word/",
                InspectionKind.OfficeXlsx => "xl/",
                InspectionKind.OfficePptx => "ppt/",
                _ => string.Empty
            };

            foreach (var entry in archive.Entries)
            {
                // Protection contre les tailles négatives (en-têtes falsifiés)
                if (entry.Length < 0 || entry.CompressedLength < 0)
                    return FileValidationStatus.InvalidContentStructure;

                // Protection Path Traversal (Zip Slip)
                if (entry.FullName.Contains("..", StringComparison.Ordinal))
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

                // 4. Vérification de la signature structurelle OpenXML
                if (entry.FullName.Equals("[Content_Types].xml", StringComparison.OrdinalIgnoreCase))
                {
                    hasContentTypes = true;
                }
                else if (entry.FullName.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    hasSpecificFolder = true;
                }
            }

            return (hasContentTypes && hasSpecificFolder)
                ? FileValidationStatus.Valid
                : FileValidationStatus.InvalidContentStructure;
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
}
