namespace FileGuard.Abstractions;

/// <summary>
/// Formats audio autorisés pour la vérification.
/// </summary>
[Flags]
public enum AudioFormat
{
    /// <summary>Aucun format audio autorisé.</summary>
    None = 0,
    /// <summary>Fichier audio MP3 (.mp3).</summary>
    Mp3 = 1 << 0,
    /// <summary>Fichier audio WAV (.wav).</summary>
    Wav = 1 << 1,
    /// <summary>Fichier audio OGG (.ogg).</summary>
    Ogg = 1 << 2,
    /// <summary>Fichier audio FLAC sans perte (.flac).</summary>
    Flac = 1 << 3,
    /// <summary>Fichier audio M4A (.m4a).</summary>
    M4a = 1 << 4,
    /// <summary>Fichier audio AAC (.aac).</summary>
    Aac = 1 << 5,
    /// <summary>Fichier audio Opus (.opus).</summary>
    Opus = 1 << 6,

    /// <summary>Tous les formats audio pris en charge.</summary>
    All = Mp3 | Wav | Ogg | Flac | M4a | Aac | Opus
}
