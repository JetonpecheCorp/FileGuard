namespace FileGuard.Abstractions;

/// <summary>
/// Formats d'image pris en charge pour la validation.
/// </summary>
[Flags]
public enum ImageFormat
{
    /// <summary>Aucun format d'image autorisé.</summary>
    None = 0,
    /// <summary>Format JPEG / JPG.</summary>
    Jpg = 1 << 0,
    /// <summary>Format PNG (Portable Network Graphics).</summary>
    Png = 1 << 1,
    /// <summary>Format WebP.</summary>
    Webp = 1 << 2,
    /// <summary>Format GIF (Graphics Interchange Format).</summary>
    Gif = 1 << 3,
    /// <summary>Format BMP (Bitmap).</summary>
    Bmp = 1 << 4,
    /// <summary>Format vectoriel SVG (Scalable Vector Graphics).</summary>
    Svg = 1 << 5,
    /// <summary>Format ICO (Icône Windows).</summary>
    Ico = 1 << 6,
    /// <summary>Format HEIC / HEIF (High Efficiency Image Container).</summary>
    Heic = 1 << 7,
    /// <summary>Format AVIF (AV1 Image File Format).</summary>
    Avif = 1 << 8,
    /// <summary>Format TIFF (Tagged Image File Format).</summary>
    Tiff = 1 << 9,

    /// <summary>Tous les formats d'image pris en charge.</summary>
    All = Jpg | Png | Webp | Gif | Bmp | Svg | Ico | Heic | Avif | Tiff
}
