using System.Text.Json.Serialization;

namespace ThreatInventory.Core.Models;

public enum DiscoverySource
{
    Registry,
    Msix,
    Winget,
    FileSystem,
    PackageManager
}

public sealed record VersionEvidence(DiscoverySource Source, string Version)
{
    public string? Location { get; init; }
    public bool IsFileVersion { get; init; }
}

public sealed record InstalledApp(string Id, string ProductName, string InstalledVersion)
{
    public string? Vendor { get; init; }
    public string? Signer { get; init; }
    public string? InstallDirectory { get; init; }
    public IReadOnlyList<VersionEvidence> Evidence { get; init; } = [];
    [JsonIgnore]
    internal string? IntelligenceProductKey { get; init; }
}
