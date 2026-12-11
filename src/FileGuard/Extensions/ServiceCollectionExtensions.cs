using FileGuard.Internal;
using FileGuard.Policies;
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

        services.ConfigureHttpJsonOptions(jsonOptions => jsonOptions.SerializerOptions.TypeInfoResolverChain.Insert(0, FileGuardJsonContext.Default));

        return services;
    }
}
