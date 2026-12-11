namespace FileGuard.Abstractions;

[Flags]
public enum AudioFormat
{
    None = 0,
    Mp3 = 1 << 0,
    Wav = 1 << 1,
    Ogg = 1 << 2,
    Flac = 1 << 3,
    M4a = 1 << 4,

    All = Mp3 | Wav | Ogg | Flac | M4a
}
