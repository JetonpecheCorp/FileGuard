namespace FileGuard.Policies;

/// <summary>
/// Options de configuration globale des politiques de validation de fichiers.
/// </summary>
public sealed class FileGuardOptions
{
    internal Dictionary<string, FileValidationPolicy> Policies { get; } = new(StringComparer.OrdinalIgnoreCase);
    internal FileValidationPolicy? DefaultPolicy { get; private set; }

    /// <summary>
    /// Définit la politique de validation par défaut utilisée lorsque ValidateWithPolicy() est appelé sans nom.
    /// </summary>
    public FileGuardOptions AddDefaultPolicy(Action<FilePolicyBuilder> configurePolicy)
    {
        ArgumentNullException.ThrowIfNull(configurePolicy);

        var builder = new FilePolicyBuilder();
        configurePolicy(builder);
        DefaultPolicy = builder.Build();

        return this;
    }

    /// <summary>
    /// Définit directement une instance de politique pré-construite comme politique par défaut.
    /// </summary>
    public FileGuardOptions AddDefaultPolicy(FileValidationPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        DefaultPolicy = policy;
        return this;
    }

    /// <summary>
    /// Enregistre une politique de validation nommée via le builder.
    /// </summary>
    public FileGuardOptions AddPolicy(string name, Action<FilePolicyBuilder> configurePolicy)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(configurePolicy);

        var builder = new FilePolicyBuilder();
        configurePolicy(builder);
        Policies[name] = builder.Build();

        return this;
    }

    /// <summary>
    /// Enregistre directement une instance de politique pré-construite sous un nom donné.
    /// </summary>
    public FileGuardOptions AddPolicy(string name, FileValidationPolicy policy)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(policy);

        Policies[name] = policy;
        return this;
    }
}