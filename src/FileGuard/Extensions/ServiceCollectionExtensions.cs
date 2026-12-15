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
    /// Configure et fige les politiques de validation de fichiers pour l'application,
    /// et enregistre le contexte de sérialisation JSON compatible Native AOT.
    /// </summary>
    public static IServiceCollection AddFileGuard(
        this IServiceCollection services,
        Action<FileGuardOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        var options = new FileGuardOptions();
        configure(options);

        FilePolicyRegistry.Initialize(options.Policies, options.DefaultPolicy);
        services.AddSingleton(new FilePolicyStore(options.Policies, options.DefaultPolicy));

        services.ConfigureHttpJsonOptions(jsonOptions => jsonOptions.SerializerOptions.TypeInfoResolverChain.Insert(0, FileGuardJsonContext.Default));

        return services;
    }

    /// <summary>
    /// Charge les politiques de validation depuis une section de configuration (ex. <c>appsettings.json</c>)
    /// sans réflexion (100 % Native AOT), avec possibilité de les compléter par code.
    /// </summary>
    /// <param name="services">La collection de services ASP.NET Core.</param>
    /// <param name="configurationSection">La section de configuration FileGuard.</param>
    /// <param name="configure">Action optionnelle permettant d'ajouter ou surcharger des politiques par code.</param>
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
