using ThreatInventory.Core.Models;

namespace ThreatInventory.Core.Intelligence;

internal sealed record CpeDesktopIdentity(string Vendor, string Product, string Version, string? Update)
{
    internal const int MappingRevision = 1;

    internal static CpeDesktopIdentity? Resolve(InstalledApp app)
    {
        var key = app.IntelligenceProductKey;
        var name = ProductIdentity.RawKey(app);
        var publisher = FuzzyProductMatcher.Publisher(app.Vendor);
        var signer = FuzzyProductMatcher.Publisher(app.Signer);
        var version = ProductIdentity.VersionKey(app.InstalledVersion);
        return key switch
        {
            "chrome" when name == "chrome" && Verified("google") => Numeric("google", "chrome", version),
            "firefox" when name == "firefox" && Verified("mozilla") => Numeric("mozilla", "firefox", version),
            "firefox-esr" when name is "firefox" or "firefox-esr" && Verified("mozilla") =>
                Numeric("mozilla", "firefox", version.EndsWith("esr", StringComparison.OrdinalIgnoreCase)
                    ? version[..^3] : version, "esr"),
            "blender" when name == "blender" && Verified("blender") => Numeric("blender", "blender", version),
            "libreoffice" when name == "libreoffice" && Verified("thedocument") =>
                Numeric("libreoffice", "libreoffice", version),
            _ => null
        };

        bool Verified(params string[] expected) =>
            (expected.Contains(publisher) || expected.Contains(signer)) &&
            (publisher.Length == 0 || expected.Contains(publisher)) &&
            (signer.Length == 0 || expected.Contains(signer));
    }

    private static CpeDesktopIdentity? Numeric(string vendor, string product, string version, string? update = null) =>
        CpeApplicability.IsNumericVersion(version) ? new(vendor, product, version, update) : null;

    internal static IReadOnlyList<(string Vendor, string Product)> Products { get; } =
        [("google", "chrome"), ("mozilla", "firefox"), ("blender", "blender"), ("libreoffice", "libreoffice")];
}
