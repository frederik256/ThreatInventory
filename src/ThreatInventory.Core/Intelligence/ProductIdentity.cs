using System.Globalization;
using System.Text.RegularExpressions;
using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

public static partial class ProductIdentity
{
    public static string CanonicalName(string name)
    {
        var normalized = Separators().Replace(name.Trim().ToLowerInvariant(), "-").Trim('-');
        return normalized switch
        {
            "mozilla-firefox" => "firefox",
            "mozilla-firefox-esr" => "firefox-esr",
            "google-chrome" => "chrome",
            "node-js" or "nodejs" => "nodejs",
            "microsoft-net" or "net" or "dotnetcore" => "dotnet",
            _ => normalized
        };
    }

    internal static string Key(InstalledApp app) => app.IntelligenceProductKey ?? RawKey(app);

    internal static string RawKey(InstalledApp app)
    {
        var product = FuzzyProductMatcher.Name(app.ProductName);
        return product == "firefox" && app.InstalledVersion.EndsWith("esr", StringComparison.OrdinalIgnoreCase)
            ? "firefox-esr" : product;
    }

    internal static string VersionKey(string version)
    {
        version = version.Trim();
        return version.Length > 1 && (version[0] == 'v' || version[0] == 'V') && char.IsAsciiDigit(version[1])
            ? version[1..] : version;
    }

    internal static IEnumerable<string> Versions(InstalledApp app) => app.Evidence.Select(evidence => evidence.Version)
        .Prepend(app.InstalledVersion).Where(version => !string.IsNullOrWhiteSpace(version))
        .DistinctBy(VersionKey, StringComparer.Ordinal);

    internal static int? CompareVersions(string first, string second)
    {
        var a = NumericVersion(first);
        var b = NumericVersion(second);
        if (a is null || b is null)
            return null;
        for (var i = 0; i < Math.Max(a.Length, b.Length); i++)
        {
            var result = (i < a.Length ? a[i] : 0).CompareTo(i < b.Length ? b[i] : 0);
            if (result != 0)
                return result;
        }
        return 0;
    }

    private static int[]? NumericVersion(string value)
    {
        value = VersionKey(value);
        if (value.EndsWith("esr", StringComparison.OrdinalIgnoreCase))
            value = value[..^3];
        var parts = value.Split('.');
        if (parts.Length > 8)
            return null;
        var result = new int[parts.Length];
        for (var i = 0; i < parts.Length; i++)
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out result[i]))
                return null;
        return result;
    }

    [GeneratedRegex("[^a-z0-9]+", RegexOptions.CultureInvariant)]
    private static partial Regex Separators();

}
