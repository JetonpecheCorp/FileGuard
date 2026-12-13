namespace FileGuard.Abstractions;

/// <summary>
/// Mode de validation utilisé lors de l'envoi de plusieurs fichiers en même temps.
/// </summary>
public enum BatchValidationMode
{
    /// <summary>
    /// S'arrête immédiatement dès le premier fichier invalide (le plus rapide, mode par défaut).
    /// </summary>
    StopOnFirstFailure = 0,

    /// <summary>
    /// Vérifie tous les fichiers du lot même si certains échouent, afin de renvoyer la liste complète des erreurs.
    /// </summary>
    ValidateAll = 1
}
