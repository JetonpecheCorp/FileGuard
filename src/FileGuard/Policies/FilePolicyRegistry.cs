using System.Collections.Frozen;
using System.Runtime.CompilerServices;

namespace FileGuard.Policies;

/// <summary>
/// Magasin immuable de politiques enregistré dans le conteneur DI (isole les instances <c>WebApplicationFactory</c> en tests parallèles).
/// </summary>
internal sealed class FilePolicyStore
{
    private readonly FrozenDictionary<string, FileValidationPolicy> _policies;
    private readonly FileValidationPolicy? _defaultPolicy;
    internal bool UseProblemDetails { get; }

    internal FilePolicyStore(
        IDictionary<string, FileValidationPolicy> policies,
        FileValidationPolicy? defaultPolicy = null,
        bool useProblemDetails = false)
    {
        _policies = policies.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
        _defaultPolicy = defaultPolicy;
        UseProblemDetails = useProblemDetails;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool TryGetPolicy(string name, out FileValidationPolicy? policy)
        => _policies.TryGetValue(name, out policy);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool TryGetDefaultPolicy(out FileValidationPolicy? policy)
    {
        policy = _defaultPolicy;
        return policy is not null;
    }
}

/// <summary>
/// Registre statique immuable des politiques configurées au démarrage de l'application.
/// </summary>
internal static class FilePolicyRegistry
{
    private static FrozenDictionary<string, FileValidationPolicy> _policies =
        FrozenDictionary<string, FileValidationPolicy>.Empty;

    private static FileValidationPolicy? _defaultPolicy;
    internal static bool UseProblemDetails { get; private set; }

    internal static void Initialize(
        IDictionary<string, FileValidationPolicy> policies,
        FileValidationPolicy? defaultPolicy = null,
        bool useProblemDetails = false)
    {
        _policies = policies.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
        _defaultPolicy = defaultPolicy;
        UseProblemDetails = useProblemDetails;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool TryGetPolicy(string name, out FileValidationPolicy? policy)
    {
        return _policies.TryGetValue(name, out policy);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool TryGetDefaultPolicy(out FileValidationPolicy? policy)
    {
        policy = _defaultPolicy;
        return policy is not null;
    }

    /// <summary>
    /// Réinitialise le registre (utile pour l'isolation des tests unitaires).
    /// </summary>
    internal static void Reset()
    {
        _policies = FrozenDictionary<string, FileValidationPolicy>.Empty;
        _defaultPolicy = null;
        UseProblemDetails = false;
    }
}
