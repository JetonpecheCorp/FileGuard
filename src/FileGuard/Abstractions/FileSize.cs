namespace FileGuard.Abstractions;

/// <summary>
/// Représente une taille de fichier immuable exprimée en octets.
/// </summary>
public readonly record struct FileSize : IComparable<FileSize>
{
    public long Bytes { get; }

    public FileSize(long bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        Bytes = bytes;
    }

    public static FileSize Zero => new(0);

    // Base décimale (SI)
    public static FileSize FromBytes(long bytes) => new(bytes);
    public static FileSize FromKilobytes(double kilobytes) => new((long)(kilobytes * 1_000));
    public static FileSize FromMegabytes(double megabytes) => new((long)(megabytes * 1_000_000));
    public static FileSize FromGigabytes(double gigabytes) => new((long)(gigabytes * 1_000_000_000));

    // Base binaire (IEC)
    public static FileSize FromKibibytes(double kibibytes) => new((long)(kibibytes * 1_024));
    public static FileSize FromMebibytes(double mebibytes) => new((long)(mebibytes * 1_048_576));
    public static FileSize FromGibibytes(double gibibytes) => new((long)(gibibytes * 1_073_741_824));

    // Conversions implicites et explicites
    public static implicit operator FileSize(long bytes) => new(bytes);
    public static explicit operator long(FileSize size) => size.Bytes;

    // Opérateurs de comparaison
    public int CompareTo(FileSize other) => Bytes.CompareTo(other.Bytes);
    public static bool operator <(FileSize left, FileSize right) => left.Bytes < right.Bytes;
    public static bool operator >(FileSize left, FileSize right) => left.Bytes > right.Bytes;
    public static bool operator <=(FileSize left, FileSize right) => left.Bytes <= right.Bytes;
    public static bool operator >=(FileSize left, FileSize right) => left.Bytes >= right.Bytes;

    public override string ToString() => $"{Bytes} B";
}
