namespace FileGuard.Abstractions;

[Flags]
public enum VideoFormat
{
    None = 0,
    Mp4 = 1 << 0,
    Mov = 1 << 1,
    Webm = 1 << 2,
    Avi = 1 << 3,
    Mkv = 1 << 4,

    All = Mp4 | Mov | Webm | Avi | Mkv
}
