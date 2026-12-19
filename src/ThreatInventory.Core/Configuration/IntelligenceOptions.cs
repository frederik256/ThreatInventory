using System.Runtime.InteropServices;

namespace ThreatInventory.Core.Configuration;

public sealed class IntelligenceOptions
{
    public string MozillaUrl { get; set; } = "https://product-details.mozilla.org/1.0/firefox_versions.json";
    public string ChromeUrl { get; set; } = $"https://versionhistory.googleapis.com/v1/chrome/platforms/{ChromePlatform}/channels/stable/versions/all/releases?filter=endtime%3Dnone&order_by=version%20desc&page_size=50";
    public string EndOfLifeUrl { get; set; } = "https://endoflife.date/api/v1/products/full";
    public string WingetCatalogUrl { get; set; } = "https://cdn.winget.microsoft.com/cache/source.msix";
    public string OsvBaseUrl { get; set; } = "https://api.osv.dev/v1/";
    public string KevUrl { get; set; } = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(20);
    public int MaxResponseBytes { get; set; } = 8 * 1024 * 1024;
    public int EndOfLifeWarningDays { get; set; } = 90;
    public bool EnableNvd { get; set; }
    public Dictionary<string, OsvPackageOptions> OsvPackages { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    private static string ChromePlatform => OperatingSystem.IsLinux() ? "linux"
        : OperatingSystem.IsMacOS() ? (RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "mac_arm64" : "mac")
        : RuntimeInformation.OSArchitecture switch
        {
            Architecture.Arm64 => "win_arm64",
            Architecture.X64 => "win64",
            _ => "win"
        };
}

public sealed class OsvPackageOptions
{
    public string Ecosystem { get; set; } = "";
    public string Name { get; set; } = "";
}
