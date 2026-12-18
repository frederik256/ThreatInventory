using System.Text.Json;
using ThreatInventory.Core.Intelligence;
using ThreatInventory.Core.Models;
using Xunit;

namespace ThreatInventory.UnitTests;

public sealed class CpeApplicabilityTests
{
    private static readonly CpeDesktopIdentity Firefox = new("mozilla", "firefox", "128.2", "esr");
    private const string Target = "cpe:2.3:a:mozilla:firefox:*:esr:*:*:*:*:*:*";

    [Theory]
    [InlineData("chrome", "Google Chrome", "Google LLC", "140.0", "chrome")]
    [InlineData("firefox", "Mozilla Firefox (x64 en-US)", "Mozilla", "144.1", "firefox")]
    [InlineData("firefox-esr", "Mozilla Firefox ESR", "Mozilla Corporation", "128.2esr", "firefox")]
    [InlineData("blender", "Blender", "Blender Foundation", "4.2.1", "blender")]
    [InlineData("libreoffice", "LibreOffice", "The Document Foundation", "25.8.0.1", "libreoffice")]
    [InlineData("libreoffice", "LibreOffice 7.6.4.1", "The Document Foundation", "7.6.4.1", "libreoffice")]
    [InlineData("libreoffice", "LibreOffice 7.6.4.1", "Other", "7.6.4.1", null)]
    [InlineData("libreoffice", "LibreOffice Help Pack", "The Document Foundation", "7.6.4.1", null)]
    [InlineData("libreoffice", "LibreOffice 7-6-4-1", "The Document Foundation", "7.6.4.1", null)]
    [InlineData("chrome", "Google Chrome", "Other", "140.0", null)]
    [InlineData("chrome", "Chrome Beta", "Google LLC", "140.0", null)]
    [InlineData("chrome", "Google Chrome", "Google LLC", "140.0-beta", null)]
    [InlineData(null, "Google Chrome", "Google LLC", "140.0", null)]
    public void OnlyCuratedResolvedIdentitiesWithMatchingEvidenceAreUsed(string? key, string name,
        string vendor, string version, string? expected)
    {
        var resolved = CpeDesktopIdentity.Resolve(new InstalledApp("app", name, version)
        {
            IntelligenceProductKey = key, Vendor = vendor
        });
        Assert.Equal(expected, resolved?.Product);
        if (key == "firefox-esr")
        {
            Assert.Null(resolved?.Update);
            Assert.Equal("esr", resolved?.SoftwareEdition);
            Assert.Equal("128.2", resolved?.Version);
        }
    }

    [Fact]
    public void RecognizesTheVersionedLibreOfficeNameWhenCatalogLookupReturnsTheRawKey()
    {
        var app = new InstalledApp("app", "LibreOffice 7.6.4.1", "7.6.4.1") { Vendor = "The Document Foundation" };
        var catalog = new ProductCatalog.Lookup([new ProductCatalog.Product("libreoffice", [])], []);
        var raw = ProductIdentity.RawKey(app);
        Assert.Equal("libreoffice-7-6-4-1", raw);
        Assert.Equal(raw, catalog.Resolve(app));

        var evaluated = app with { IntelligenceProductKey = raw };
        Assert.Equal("libreoffice", CpeDesktopIdentity.CatalogKey(evaluated));
        Assert.Equal("libreoffice", CpeDesktopIdentity.Resolve(evaluated)?.Product);
        Assert.Null(CpeDesktopIdentity.Resolve(app with { IntelligenceProductKey = "another-product" }));
    }

    [Theory]
    [InlineData("firefox", "131.0.1", "Applicable")]
    [InlineData("firefox", "131.0.2", "NotApplicable")]
    [InlineData("firefox-esr", "115.16.0esr", "Applicable")]
    [InlineData("firefox-esr", "115.16.1esr", "NotApplicable")]
    [InlineData("firefox-esr", "128.3.0esr", "Applicable")]
    [InlineData("firefox-esr", "128.3.1esr", "NotApplicable")]
    public void MatchesNvdFirefoxCriteriaForCve20249680(string key, string version, string expected)
    {
        using var fixture = JsonDocument.Parse("""
            [{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
              {"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*","versionEndExcluding":"115.16.1"},
              {"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*","versionEndExcluding":"131.0.2"},
              {"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*","versionStartIncluding":"128.1.0","versionEndExcluding":"128.3.1"},
              {"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:thunderbird:*:*:*:*:*:*:*:*","versionEndExcluding":"115.16.0"},
              {"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:thunderbird:*:*:*:*:*:*:*:*","versionStartIncluding":"128.0.1","versionEndExcluding":"128.3.1"},
              {"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:thunderbird:131.0:*:*:*:*:*:*:*"}
            ]}]},{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
              {"vulnerable":true,"criteria":"cpe:2.3:o:debian:debian_linux:11.0:*:*:*:*:*:*:*"}
            ]}]}]
            """);
        Assert.Equal(expected, CpeApplicability.Assess(fixture.RootElement, ResolveFirefox(key, version)).ToString());
    }

    [Theory]
    [InlineData("cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*")]
    [InlineData("cpe:2.3:a:mozilla:firefox_esr:*:*:*:*:*:*:*:*")]
    public void EsrOnlyCriteriaExcludeStandardFirefox(string criteria)
    {
        using var fixture = JsonDocument.Parse($"[{Node("OR", Leaf(criteria))}]");
        Assert.True(CpeApplicability.MightContainCuratedProduct(criteria));
        Assert.Equal(CpeAssessment.Applicable,
            CpeApplicability.Assess(fixture.RootElement, ResolveFirefox("firefox-esr", "128.2esr")));
        Assert.Equal(CpeAssessment.NotApplicable,
            CpeApplicability.Assess(fixture.RootElement, ResolveFirefox("firefox", "128.2")));
    }

    private static CpeDesktopIdentity ResolveFirefox(string key, string version) =>
        Assert.IsType<CpeDesktopIdentity>(CpeDesktopIdentity.Resolve(new("firefox", "Mozilla Firefox", version)
        {
            IntelligenceProductKey = key, Vendor = "Mozilla"
        }));

    [Theory]
    [InlineData("versionStartIncluding", "128.2", "Applicable")]
    [InlineData("versionStartExcluding", "128.2", "NotApplicable")]
    [InlineData("versionEndIncluding", "128.2", "Applicable")]
    [InlineData("versionEndExcluding", "128.2", "NotApplicable")]
    [InlineData("versionEndExcluding", "128.10", "Applicable")]
    [InlineData("versionEndExcluding", "128.1", "NotApplicable")]
    [InlineData("versionEndIncluding", "128.2rc1", "Unknown")]
    public void ComparesNumericBoundsAndPreservesUnknown(string bound, string value, string expected) =>
        Assert.Equal(expected, Assess(Node("OR", Leaf(Target, extra: $",\"{bound}\":\"{value}\""))).ToString());

    [Theory]
    [InlineData("128.2:esr:*:*:*:*:*:*", "Applicable")]
    [InlineData("128.1:esr:*:*:*:*:*:*", "NotApplicable")]
    [InlineData("128.*:esr:*:*:*:*:*:*", "Applicable")]
    [InlineData("128.2:esr:*:*:*:windows:*:*", "Unknown")]
    [InlineData("128.2:-:*:*:*:*:*:*", "NotApplicable")]
    [InlineData("128.2:e\\*sr:*:*:*:*:*:*", "NotApplicable")]
    public void TestsExactVersionAttributesAndEscaping(string attributes, string expected) =>
        Assert.Equal(expected, Assess(Node("OR", Leaf("cpe:2.3:a:mozilla:firefox:" + attributes))).ToString());

    [Fact]
    public void CombinesLogicalBranchesWithoutPromotingPrerequisitesOrNegatedTargets()
    {
        var positive = Node("OR", Leaf(Target));
        var os = Node("OR", Leaf("cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*", vulnerable: false));
        var negative = Node("OR", Leaf(Target), negate: true);
        Assert.Equal(CpeAssessment.Unknown, Assess(Configuration("AND", positive, os)));
        Assert.Equal(CpeAssessment.Applicable, Assess(Configuration("OR", positive, os)));
        Assert.Equal(CpeAssessment.NotApplicable, Assess(Configuration("AND", positive, negative)));
        Assert.Equal(CpeAssessment.NotApplicable, Assess(Configuration("OR", negative, os)));
        Assert.Equal(CpeAssessment.Applicable, Assess(Configuration("AND", [negative], negate: true)));
        Assert.Equal(CpeAssessment.NotApplicable, Assess(Node("OR", Leaf(Target, vulnerable: false))));
        Assert.Equal(CpeAssessment.Unknown, Assess(Node("OR", Leaf("cpe:2.3:a:mozilla:firefox"))));
    }

    private static CpeAssessment Assess(string configuration)
    {
        using var document = JsonDocument.Parse($"[{configuration}]");
        return CpeApplicability.Assess(document.RootElement, Firefox);
    }

    private static string Node(string op, string leaf, bool negate = false) =>
        $$"""{"operator":"{{op}}","negate":{{JsonSerializer.Serialize(negate)}},"cpeMatch":[{{leaf}}]}""";

    private static string Leaf(string criteria, bool vulnerable = true, string extra = "") =>
        $$"""{"criteria":{{JsonSerializer.Serialize(criteria)}},"vulnerable":{{JsonSerializer.Serialize(vulnerable)}}{{extra}}}""";

    private static string Configuration(string op, params string[] nodes) => Configuration(op, nodes, false);

    private static string Configuration(string op, string[] nodes, bool negate) =>
        $$"""{"operator":"{{op}}","negate":{{JsonSerializer.Serialize(negate)}},"nodes":[{{string.Join(",", nodes)}}]}""";
}
