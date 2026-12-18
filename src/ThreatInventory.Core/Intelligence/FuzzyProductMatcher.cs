using System.Text.RegularExpressions;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

internal static partial class FuzzyProductMatcher
{
    private static readonly HashSet<string> Generic = new(StringComparer.Ordinal)
    {
        "agent", "app", "application", "cli", "client", "code", "core", "desktop", "driver", "editor",
        "helper", "launcher", "manager", "player", "runtime", "sdk", "server", "service", "studio",
        "sync", "tool", "tools", "update", "updater", "utility"
    };

    private static readonly HashSet<string> Editions = new(StringComparer.Ordinal)
    {
        "beta", "canary", "developer", "esr", "lts", "nightly", "preview"
    };

    private const int MaxPlatformSuffixInputLength = 512;
    private static readonly string[] CompactPublisherSuffixes = ["foundation", "project"];

    internal static string Name(string value) => ProductIdentity.CanonicalName(value.Length <= MaxPlatformSuffixInputLength
        ? PlatformSuffix().Replace(value.Trim(), "") : value);

    internal static bool IsGeneric(string name) =>
        name.Length <= 3 || Tokens(name).All(token => Generic.Contains(token) || token.All(char.IsAsciiDigit));

    internal static string Publisher(string? value)
    {
        var tokens = Tokens(ProductIdentity.CanonicalName(value ?? "")).ToList();
        while (tokens.Count > 0 &&
            tokens[^1] is "inc" or "incorporated" or "corp" or "corporation" or "llc" or "ltd" or "limited"
                or "company" or "gmbh" or "co" or "foundation" or "project")
            tokens.RemoveAt(tokens.Count - 1);
        return string.Concat(tokens);
    }

    internal static string WinGetPublisher(string? value)
    {
        var publisher = Publisher(value);
        foreach (var suffix in CompactPublisherSuffixes)
            if (publisher.Length >= suffix.Length + 4 && publisher.EndsWith(suffix, StringComparison.Ordinal))
                return publisher[..^suffix.Length];
        return publisher;
    }

    internal static int PublisherScore(InstalledApp app, IReadOnlyList<string> publishers)
    {
        if (publishers.Count == 0)
            return 0;
        var vendor = Publisher(app.Vendor);
        if (vendor.Length != 0)
            return publishers.Contains(vendor, StringComparer.Ordinal) ? 1 : -1;
        var signer = Publisher(app.Signer);
        return signer.Length == 0 ? 0 : publishers.Contains(signer, StringComparer.Ordinal) ? 1 : -1;
    }

    internal static double Similarity(string left, string right)
    {
        if (left.Length == 0 || right.Length == 0)
            return 0;
        if (left == right)
            return 1;
        var a = Tokens(left).ToHashSet(StringComparer.Ordinal);
        var b = Tokens(right).ToHashSet(StringComparer.Ordinal);
        if (!a.Where(Editions.Contains).ToHashSet(StringComparer.Ordinal).SetEquals(b.Where(Editions.Contains)))
            return 0;
        var shared = a.Count(b.Contains);
        return (double)shared / (a.Count + b.Count - shared);
    }

    private static string[] Tokens(string name) => name.Split('-', StringSplitOptions.RemoveEmptyEntries);

    [GeneratedRegex(@"(?:[\s_-]*(?:\d+(?:\.\d+)+\s*)?\((?:(?:x86|x64|arm64|amd64)(?:\s+[a-z]{2}(?:-[a-z]{2})?)?|[a-z]{2}-[a-z]{2})\)|[\s_-]+(?:x86|x64|arm64|amd64|[a-z]{2}-[a-z]{2}))+$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PlatformSuffix();
}
