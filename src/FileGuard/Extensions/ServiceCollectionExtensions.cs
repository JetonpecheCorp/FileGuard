using FileGuard.Internal;
using FileGuard.Policies;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes d'extension pour enregistrer FileGuard dans le conteneur d'injection de dépendances.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Enregistre vos règles de sécurité de fichiers au démarrage de l'application.
    /// </summary>
    public static IServiceCollection AddFileGuard(
        this IServiceCollection services,
        Action<FileGuardOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new FileGuardOptions();
        configure(options);

        FilePolicyRegistry.Initialize(options.Policies, options.DefaultPolicy, options.ProblemDetailsEnabled);
        services.AddSingleton(new FilePolicyStore(options.Policies, options.DefaultPolicy, options.ProblemDetailsEnabled));

        services.ConfigureHttpJsonOptions(jsonOptions => jsonOptions.SerializerOptions.TypeInfoResolverChain.Insert(0, FileGuardJsonContext.Default));

        return services;
    }

    /// <summary>
    /// Charge vos règles de sécurité de fichiers depuis votre fichier de configuration (ex. <c>appsettings.json</c>),
    /// avec la possibilité de les compléter par code.
    /// </summary>
    /// <param name="services">Les services de votre application.</param>
    /// <param name="configurationSection">La section de configuration contenant vos règles.</param>
    /// <param name="configure">Optionnel : permet d'ajouter ou modifier des règles par code.</param>
    public static IServiceCollection AddFileGuard(
        this IServiceCollection services,
        IConfigurationSection configurationSection,
        Action<FileGuardOptions>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configurationSection);

        return services.AddFileGuard(options =>
        {
            options.AddPoliciesFromConfiguration(configurationSection);
            configure?.Invoke(options);
        });
    }
}
