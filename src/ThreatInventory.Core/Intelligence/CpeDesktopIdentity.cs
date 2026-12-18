using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

internal sealed record CpeDesktopIdentity(string Vendor, string Product, string Version, string? Update,
    string? SoftwareEdition = null)
{
    internal const int MappingRevision = 2;

    internal string? ProductAlias => Vendor == "mozilla" && Product == "firefox" && SoftwareEdition == "esr"
        ? "firefox_esr" : null;

    internal static CpeDesktopIdentity? Resolve(InstalledApp app)
    {
        var name = ProductIdentity.RawKey(app);
        var publisher = FuzzyProductMatcher.Publisher(app.Vendor);
        var signer = FuzzyProductMatcher.Publisher(app.Signer);
        var version = ProductIdentity.VersionKey(app.InstalledVersion);
        return CatalogKey(app) switch
        {
            "chrome" when name == "chrome" && Verified("google") => Numeric("google", "chrome", version),
            "firefox" when name == "firefox" && Verified("mozilla") => Numeric("mozilla", "firefox", version, "-"),
            "firefox-esr" when name is "firefox" or "firefox-esr" && Verified("mozilla") =>
                Numeric("mozilla", "firefox", version.EndsWith("esr", StringComparison.OrdinalIgnoreCase)
                    ? version[..^3] : version, "esr"),
            "blender" when name == "blender" && Verified("blender") => Numeric("blender", "blender", version),
            "libreoffice" when (name == "libreoffice" || HasLibreOfficeVersionSuffix(app.ProductName)) && Verified("thedocument") =>
                Numeric("libreoffice", "libreoffice", version),
            _ => null
        };

        bool Verified(params string[] expected) =>
            (expected.Contains(publisher) || expected.Contains(signer)) &&
            (publisher.Length == 0 || expected.Contains(publisher)) &&
            (signer.Length == 0 || expected.Contains(signer));
    }

    internal static string? CatalogKey(InstalledApp app) =>
        app.IntelligenceProductKey is { } key && key == ProductIdentity.RawKey(app) &&
        HasLibreOfficeVersionSuffix(app.ProductName) ? "libreoffice" : app.IntelligenceProductKey;

    private static bool HasLibreOfficeVersionSuffix(string displayName)
    {
        const string prefix = "LibreOffice ";
        var name = displayName.Trim();
        return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            CpeApplicability.IsNumericVersion(name[prefix.Length..]);
    }

    private static CpeDesktopIdentity? Numeric(string vendor, string product, string version, string? softwareEdition = null) =>
        CpeApplicability.IsNumericVersion(version) ? new(vendor, product, version, null, softwareEdition) : null;

    internal static IReadOnlyList<(string Vendor, string Product)> Products { get; } =
        [("google", "chrome"), ("mozilla", "firefox"), ("mozilla", "firefox_esr"),
            ("blender", "blender"), ("libreoffice", "libreoffice")];
}
