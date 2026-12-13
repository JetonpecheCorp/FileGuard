namespace FileGuard.Abstractions;

/// <summary>
/// Formats d'archive autorisés pour la vérification.
/// </summary>
[Flags]
public enum ArchiveFormat
{
    /// <summary>Aucun format d'archive autorisé.</summary>
    None = 0,
    /// <summary>Archive ZIP (.zip), vérifiée contre les fichiers piégés et les archives surdimensionnées.</summary>
    Zip = 1 << 0,
    /// <summary>Fichier compressé GZIP (.gz, .gzip).</summary>
    Gzip = 1 << 1,
    /// <summary>Archive TAR (.tar).</summary>
    Tar = 1 << 2,

    /// <summary>Tous les formats d'archive pris en charge.</summary>
    All = Zip | Gzip | Tar
}
