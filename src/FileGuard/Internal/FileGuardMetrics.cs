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

    private static readonly Meter Meter = new(MeterName, "1.0.0");

    private static readonly Counter<long> ValidationsCounter = Meter.CreateCounter<long>(
        name: ValidationsCounterName,
        unit: "{validation}",
        description: "Nombre total de validations de fichiers effectuées par FileGuard, ventilées par statut.");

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
        nameof(FileValidationStatus.ImageDimensionsTooLarge)
    ];

    internal static bool IsEnabled
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => ValidationsCounter.Enabled;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static FileValidationStatus Record(FileValidationStatus status)
    {
        if (ValidationsCounter.Enabled)
        {
            RecordSlow(status);
        }

        return status;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static StreamValidationResult Record(StreamValidationResult result)
    {
        if (ValidationsCounter.Enabled)
        {
            RecordSlow(result.Status);
        }

        return result;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void RecordSlow(FileValidationStatus status)
    {
        int idx = (int)status;
        string statusName = (uint)idx < (uint)StatusNames.Length ? StatusNames[idx] : "Unknown";
        ValidationsCounter.Add(1, new TagList { { "status", statusName } });
    }
}
