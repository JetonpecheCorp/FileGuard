namespace FileGuard.Abstractions;

/// <summary>
/// Formats vidéo pris en charge pour la validation.
/// </summary>
[Flags]
public enum VideoFormat
{
    /// <summary>Aucun format vidéo autorisé.</summary>
    None = 0,
    /// <summary>Format MP4 (MPEG-4 Part 14).</summary>
    Mp4 = 1 << 0,
    /// <summary>Format MOV (Apple QuickTime).</summary>
    Mov = 1 << 1,
    /// <summary>Format WebM.</summary>
    Webm = 1 << 2,
    /// <summary>Format AVI (Audio Video Interleave).</summary>
    Avi = 1 << 3,
    /// <summary>Format MKV (Matroska Video).</summary>
    Mkv = 1 << 4,

    /// <summary>Tous les formats vidéo pris en charge.</summary>
    All = Mp4 | Mov | Webm | Avi | Mkv
}
