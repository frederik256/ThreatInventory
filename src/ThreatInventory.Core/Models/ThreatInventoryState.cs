using System.Text.Json.Serialization;

namespace ThreatInventory.Core.Models;

public sealed record ThreatInventoryState
{
    public const int CurrentSchemaVersion = 1;

    [JsonRequired]
    public int SchemaVersion { get; init; } = CurrentSchemaVersion;

    public DateTimeOffset? LastDiscoveryScanUtc { get; init; }
    [JsonConverter(typeof(ScanManifestJsonConverter))]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public ScanManifest? DiscoveryManifest { get; init; }
    public DateTimeOffset? LastIntelScanUtc { get; init; }
    public IReadOnlyList<InstalledApp> Apps { get; init; } = [];
    public IReadOnlyList<Finding> Findings { get; init; } = [];
    public IReadOnlyList<FindingSnooze> Snoozes { get; init; } = [];
    public IReadOnlyList<FeedCacheEntry> FeedCache { get; init; } = [];
    public IReadOnlyList<EmailAlertReceipt> EmailAlerts { get; init; } = [];
}

public sealed record EmailAlertReceipt(string FindingId, FindingSeverity HighestSeverity, bool KnownExploited);
