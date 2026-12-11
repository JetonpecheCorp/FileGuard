namespace FileGuard.Abstractions;

[Flags]
public enum ImageFormat
{
    None = 0,
    Jpg = 1 << 0,
    Png = 1 << 1,
    Webp = 1 << 2,
    Gif = 1 << 3,
    Bmp = 1 << 4,
    Svg = 1 << 5,
    Ico = 1 << 6,
    Heic = 1 << 7,

    All = Jpg | Png | Webp | Gif | Bmp | Svg | Ico | Heic
}
