namespace ThreatInventory.Core.Secrets;

public static class McpBearerTokenFormat
{
    public const int MaxLength = 512;

    public static bool IsValid(string token) => token.Length is >= 32 and <= MaxLength &&
        token.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~' or '+' or '/' or '=');
}
