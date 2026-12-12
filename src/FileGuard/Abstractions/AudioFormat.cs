namespace FileGuard.Abstractions;

/// <summary>
/// Formats audio pris en charge pour la validation.
/// </summary>
[Flags]
public enum AudioFormat
{
    /// <summary>Aucun format audio autorisé.</summary>
    None = 0,
    /// <summary>Format MP3 (MPEG Audio Layer III).</summary>
    Mp3 = 1 << 0,
    /// <summary>Format WAV (Waveform Audio File Format).</summary>
    Wav = 1 << 1,
    /// <summary>Format OGG Vorbis / Opus.</summary>
    Ogg = 1 << 2,
    /// <summary>Format FLAC (Free Lossless Audio Codec).</summary>
    Flac = 1 << 3,
    /// <summary>Format M4A (MPEG-4 Audio).</summary>
    M4a = 1 << 4,
    /// <summary>Format AAC (Advanced Audio Coding, flux ADTS).</summary>
    Aac = 1 << 5,
    /// <summary>Format Opus (conteneur Ogg Opus).</summary>
    Opus = 1 << 6,

    /// <summary>Tous les formats audio pris en charge.</summary>
    All = Mp3 | Wav | Ogg | Flac | M4a | Aac | Opus
}
