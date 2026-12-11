namespace FileGuard.Abstractions;

/// <summary>
/// Représente une règle ou limite de taille de fichier immuable exprimée en octets (utilisée notamment pour <c>MaxSize</c> et <c>maxSize</c>).
/// </summary>
public readonly record struct FileSize : IComparable<FileSize>
{
    /// <summary>
    /// Limite de taille exprimée en octets.
    /// </summary>
    public long Bytes { get; }

    /// <summary>
    /// Définit une règle de taille de fichier à partir d'un nombre exact d'octets.
    /// </summary>
    public FileSize(long bytes)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bytes);
        Bytes = bytes;
    }

    /// <summary>
    /// Représente une limite de taille nulle (0 octet).
    /// </summary>
    public static FileSize Zero => new(0);

    // Base décimale (SI)
    /// <summary>Définit une règle de taille de fichier en octets.</summary>
    public static FileSize FromBytes(long bytes) => new(bytes);
    /// <summary>Définit une règle de taille de fichier en kilo-octets (base décimale, 1 Ko = 1 000 octets).</summary>
    public static FileSize FromKilobytes(double kilobytes) => new((long)(kilobytes * 1_000));
    /// <summary>Définit une règle de taille de fichier en mégaoctets (base décimale, 1 Mo = 1 000 000 octets).</summary>
    public static FileSize FromMegabytes(double megabytes) => new((long)(megabytes * 1_000_000));
    /// <summary>Définit une règle de taille de fichier en gigaoctets (base décimale, 1 Go = 1 000 000 000 octets).</summary>
    public static FileSize FromGigabytes(double gigabytes) => new((long)(gigabytes * 1_000_000_000));

    // Base binaire (IEC)
    /// <summary>Définit une règle de taille de fichier en kibioctets (base binaire, 1 Kio = 1 024 octets).</summary>
    public static FileSize FromKibibytes(double kibibytes) => new((long)(kibibytes * 1_024));
    /// <summary>Définit une règle de taille de fichier en mébioctets (base binaire, 1 Mio = 1 048 576 octets).</summary>
    public static FileSize FromMebibytes(double mebibytes) => new((long)(mebibytes * 1_048_576));
    /// <summary>Définit une règle de taille de fichier en gibioctets (base binaire, 1 Gio = 1 073 741 824 octets).</summary>
    public static FileSize FromGibibytes(double gibibytes) => new((long)(gibibytes * 1_073_741_824));

    // Conversions implicites et explicites
    /// <summary>Convertit implicitement un nombre d'octets en règle de taille <see cref="FileSize"/>.</summary>
    public static implicit operator FileSize(long bytes) => new(bytes);
    /// <summary>Convertit explicitement une règle <see cref="FileSize"/> en nombre d'octets.</summary>
    public static explicit operator long(FileSize size) => size.Bytes;

    // Opérateurs de comparaison
    /// <summary>Compare cette taille à une autre instance de <see cref="FileSize"/>.</summary>
    public int CompareTo(FileSize other) => Bytes.CompareTo(other.Bytes);
    /// <summary>Détermine si une taille est strictement inférieure à une autre.</summary>
    public static bool operator <(FileSize left, FileSize right) => left.Bytes < right.Bytes;
    /// <summary>Détermine si une taille est strictement supérieure à une autre.</summary>
    public static bool operator >(FileSize left, FileSize right) => left.Bytes > right.Bytes;
    /// <summary>Détermine si une taille est inférieure ou égale à une autre.</summary>
    public static bool operator <=(FileSize left, FileSize right) => left.Bytes <= right.Bytes;
    /// <summary>Détermine si une taille est supérieure ou égale à une autre.</summary>
    public static bool operator >=(FileSize left, FileSize right) => left.Bytes >= right.Bytes;

    /// <summary>Retourne une représentation textuelle de la taille en octets.</summary>
    public override string ToString() => $"{Bytes} B";
}
