namespace FileGuard.Abstractions;

/// <summary>
/// Formats d'archive génériques pris en charge pour la validation.
/// </summary>
[Flags]
public enum ArchiveFormat
{
    /// <summary>Aucun format d'archive autorisé.</summary>
    None = 0,
    /// <summary>Format d'archive ZIP (.zip) avec protection anti-ZIP bomb et anti-Zip Slip.</summary>
    Zip = 1 << 0,
    /// <summary>Format compressé GZIP (.gz, .gzip).</summary>
    Gzip = 1 << 1,
    /// <summary>Format d'archive TAR POSIX/ustar (.tar).</summary>
    Tar = 1 << 2,

    /// <summary>Tous les formats d'archive pris en charge.</summary>
    All = Zip | Gzip | Tar
}
