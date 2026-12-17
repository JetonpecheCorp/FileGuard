using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;
using FileGuard.Abstractions;

namespace FileGuard.Internal;

/// <summary>
/// Métriques natives OpenTelemetry (<see cref="Meter"/>) sans dépendance externe.
/// N'ajoute aucun surcoût ni aucune allocation lorsqu'aucun collecteur n'écoute le compteur <c>FileGuard</c>.
/// </summary>
internal static class FileGuardMetrics
{
    internal const string MeterName = "FileGuard";
    internal const string ValidationsCounterName = "fileguard.validations";
    internal const string ValidationDurationHistogramName = "fileguard.validation.duration";

    private static readonly Meter Meter = new(MeterName, "1.0.0");

    private static readonly Counter<long> ValidationsCounter = Meter.CreateCounter<long>(
        name: ValidationsCounterName,
        unit: "{validation}",
        description: "Nombre total de validations de fichiers effectuées par FileGuard, ventilées par statut.");

    private static readonly Histogram<double> ValidationDurationHistogram = Meter.CreateHistogram<double>(
        name: ValidationDurationHistogramName,
        unit: "ms",
        description: "Durée des validations de fichiers FileGuard en millisecondes, ventilée par statut.");

    // Table de chaînes pré-allouées pour éviter toute allocation Enum.ToString() lorsque les métriques sont activées
    private static readonly string[] StatusNames =
    [
        nameof(FileValidationStatus.Valid),
        nameof(FileValidationStatus.EmptyFile),
        nameof(FileValidationStatus.FileTooLarge),
        nameof(FileValidationStatus.ExtensionNotAllowed),
        nameof(FileValidationStatus.InvalidSignature),
        nameof(FileValidationStatus.InvalidContentStructure),
        nameof(FileValidationStatus.DangerousContentDetected),
        nameof(FileValidationStatus.ExternalEntityDetected),
        nameof(FileValidationStatus.ZipBomb),
        nameof(FileValidationStatus.FormulaInjectionDetected),
        nameof(FileValidationStatus.PolicyNotFound),
        nameof(FileValidationStatus.UnreadableStream),
        nameof(FileValidationStatus.InvalidFileName),
        nameof(FileValidationStatus.ImageDimensionsTooLarge),
        nameof(FileValidationStatus.EncryptedFileNotAllowed),
        nameof(FileValidationStatus.BatchLimitExceeded)
    ];

    internal static bool IsEnabled
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => ValidationsCounter.Enabled || ValidationDurationHistogram.Enabled;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static long StartTimestamp()
        => ValidationDurationHistogram.Enabled ? Stopwatch.GetTimestamp() : 0;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static FileValidationStatus Record(FileValidationStatus status, long startTimestamp = 0)
    {
        if (IsEnabled)
        {
            RecordSlow(status, startTimestamp);
        }

        return status;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static StreamValidationResult Record(StreamValidationResult result, long startTimestamp = 0)
    {
        if (IsEnabled)
        {
            RecordSlow(result.Status, startTimestamp);
        }

        return result;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void RecordSlow(FileValidationStatus status, long startTimestamp)
    {
        int idx = (int)status;
        string statusName = (uint)idx < (uint)StatusNames.Length ? StatusNames[idx] : "Unknown";
        var tags = new TagList { { "status", statusName } };

        if (ValidationsCounter.Enabled)
            ValidationsCounter.Add(1, tags);

        if (ValidationDurationHistogram.Enabled && startTimestamp != 0)
            ValidationDurationHistogram.Record(Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds, tags);
    }
}
