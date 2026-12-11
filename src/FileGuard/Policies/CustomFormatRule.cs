using FileGuard.Internal;

namespace FileGuard.Policies;

internal sealed class CustomFormatRule(string extension, byte[] magicBytes, int offset = 0, byte[]? mask = null)
{
    public string NormalizedExtension => extension.TrimStart('.').ToLowerInvariant();
    public MagicSignature Signature => new(magicBytes, offset, mask);
}
