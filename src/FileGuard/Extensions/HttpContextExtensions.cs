using Microsoft.AspNetCore.Http;

namespace FileGuard.Extensions;

/// <summary>
/// Méthodes d'extension sur <see cref="HttpContext"/> pour récupérer les fichiers nettoyés
/// et les empreintes SHA-256 produits automatiquement par le filtre Minimal API <c>.AddFileGuard()</c>.
/// </summary>
public static class HttpContextExtensions
{
    internal const string SanitizedFilesKey = "__FileGuard_SanitizedFiles";
    internal const string FileHashesKey = "__FileGuard_Sha256Hashes";
    internal const string RandomFileNamesKey = "__FileGuard_RandomFileNames";

    /// <summary>
    /// Récupère le flux déjà nettoyé par <c>.AddFileGuard()</c> lorsque la politique active <c>WithSanitization()</c>.
    /// Si <paramref name="fieldName"/> n'est pas précisé, renvoie le premier fichier nettoyé de la requête.
    /// Le flux est automatiquement libéré en fin de requête HTTP.
    /// </summary>
    /// <param name="httpContext">Le contexte HTTP de la requête en cours.</param>
    /// <param name="fieldName">Nom optionnel du champ formulaire (ex. <c>"avatar"</c>) ou nom du fichier.</param>
    public static Stream? GetSanitizedFile(this HttpContext httpContext, string? fieldName = null)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        if (!httpContext.Items.TryGetValue(SanitizedFilesKey, out var value)
            || value is not Dictionary<string, Stream> map
            || map.Count == 0)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(fieldName))
        {
            foreach (var entry in map)
                return entry.Value;
        }

        return map.TryGetValue(fieldName!, out var stream) ? stream : null;
    }

    /// <summary>
    /// Récupère l'ensemble des fichiers nettoyés par <c>.AddFileGuard()</c> dans la requête en cours
    /// (clé : nom du champ ou nom du fichier, valeur : flux propre prêt à être enregistré).
    /// </summary>
    public static IReadOnlyDictionary<string, Stream> GetSanitizedFiles(this HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        if (httpContext.Items.TryGetValue(SanitizedFilesKey, out var value)
            && value is IReadOnlyDictionary<string, Stream> map)
        {
            return map;
        }

        return EmptyStreams;
    }

    /// <summary>
    /// Récupère l'empreinte unique SHA-256 calculée automatiquement par <c>.AddFileGuard()</c>
    /// lorsque la politique active <c>WithSha256Hash()</c>.
    /// </summary>
    /// <param name="httpContext">Le contexte HTTP de la requête en cours.</param>
    /// <param name="fieldName">Nom optionnel du champ formulaire ou nom du fichier (premier fichier par défaut).</param>
    public static string? GetFileSha256(this HttpContext httpContext, string? fieldName = null)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        if (!httpContext.Items.TryGetValue(FileHashesKey, out var value)
            || value is not Dictionary<string, string> map
            || map.Count == 0)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(fieldName))
        {
            foreach (var entry in map)
                return entry.Value;
        }

        return map.TryGetValue(fieldName!, out var hash) ? hash : null;
    }

    /// <summary>
    /// Récupère l'ensemble des empreintes SHA-256 calculées automatiquement par <c>.AddFileGuard()</c>
    /// dans la requête en cours lorsque la politique active <c>WithSha256Hash()</c>.
    /// </summary>
    public static IReadOnlyDictionary<string, string> GetFileSha256Hashes(this HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        if (httpContext.Items.TryGetValue(FileHashesKey, out var value)
            && value is IReadOnlyDictionary<string, string> map)
        {
            return map;
        }

        return EmptyHashes;
    }

    /// <summary>
    /// Récupère le nom de fichier aléatoire sûr généré automatiquement par <c>.AddFileGuard()</c>
    /// lorsque la politique active <c>WithRandomFileName()</c>.
    /// </summary>
    /// <param name="httpContext">Le contexte HTTP de la requête en cours.</param>
    /// <param name="fieldName">Nom optionnel du champ formulaire ou nom du fichier (premier fichier par défaut).</param>
    public static string? GetRandomFileName(this HttpContext httpContext, string? fieldName = null)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        if (!httpContext.Items.TryGetValue(RandomFileNamesKey, out var value)
            || value is not Dictionary<string, string> map
            || map.Count == 0)
        {
            return null;
        }

        if (string.IsNullOrWhiteSpace(fieldName))
        {
            foreach (var entry in map)
                return entry.Value;
        }

        return map.TryGetValue(fieldName!, out var name) ? name : null;
    }

    /// <summary>
    /// Récupère l'ensemble des noms de fichiers aléatoires sûrs générés automatiquement par <c>.AddFileGuard()</c>
    /// dans la requête en cours lorsque la politique active <c>WithRandomFileName()</c>.
    /// </summary>
    public static IReadOnlyDictionary<string, string> GetRandomFileNames(this HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        if (httpContext.Items.TryGetValue(RandomFileNamesKey, out var value)
            && value is IReadOnlyDictionary<string, string> map)
        {
            return map;
        }

        return EmptyHashes;
    }

    private static readonly IReadOnlyDictionary<string, Stream> EmptyStreams =
        System.Collections.Frozen.FrozenDictionary<string, Stream>.Empty;

    private static readonly IReadOnlyDictionary<string, string> EmptyHashes =
        System.Collections.Frozen.FrozenDictionary<string, string>.Empty;
}
